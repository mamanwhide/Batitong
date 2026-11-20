#!/usr/bin/env node
'use strict';

// Read-only inventory: never execute a Markdown command or install its dependencies.
const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const root = path.resolve(__dirname, '..');
const roots = ['conf/agents', 'conf/skills', 'batitong-settings/agents',
  'batitong-settings/skills', 'docs', 'mcp', 'workflows', 'frontend/README.md', 'README.md'];
const excluded = new Set(['node_modules', '.git', '.venv', '__pycache__', 'data',
  'storage', 'sessions', 'reports', 'log', 'logs', 'tool-output', 'repos', 'dist']);
const roles = {
  batitong: ['bash', 'curl', 'jq', 'git', 'node', 'java', 'adb', 'jadx', 'apktool',
    'frida', 'aws', 'kubectl', 'nmap', 'openssl', 'semgrep', 'codeql', 'az', 'ibmcloud',
    'docker', 'pwsh', 'psql', 'mysql', 'sqlcmd', 'sqlplus', 'dotnet'],
  opencode: ['bash', 'docker', 'opencode', 'inotifywait'],
  'batitong-web-api': ['docker', 'uvicorn'],
  'batitong-web-ui': ['nginx'],
};
const known = new Set(Object.values(roles).flat());
const serviceOnly = new Set(['nginx', 'opencode', 'uvicorn', 'inotifywait']);
// Parse only string literals in the existing set; do NOT evaluate Python.
const executor = fs.readFileSync(path.join(root, 'mcp/src/tools/core/executor.py'), 'utf8');
const allowSet = executor.match(/self\.allowed_tools\s*=\s*\{([\s\S]*?)\n\s*\}/);
if (!allowSet) throw Error('Cannot locate executor allowlist; update the static parser');
const allowed = new Set([...allowSet[1].matchAll(/^\s*["']([^"']+)["']/gm)].map(m => m[1]));
for (const name of allowed) known.add(name);
const external = new Set(['burp', 'burpsuite', 'sonarqube', 'snyk', 'nessus', 'cobalt-strike']);
const mentions = new Map();
let fileCount = 0;

function record(name, file, line, evidence) {
  name = name.replace(/\(\)$/, '').replace(/^.*\//, '');
  if (!/^[a-zA-Z][a-zA-Z0-9_.+-]{1,79}$/.test(name)) return;
  const key = `${name}\0${file}\0${line}`;
  if (!mentions.has(key)) mentions.set(key, { name, file, line, evidence });
}

function scanFile(file) {
  fileCount++;
  let fence = null;
  fs.readFileSync(path.join(root, file), 'utf8').split(/\r?\n/).forEach((line, index) => {
    const delimiter = line.match(/^\s*(`{3,}|~{3,})([^\s]*)/);
    if (delimiter) {
      if (!fence) fence = { char: delimiter[1][0], length: delimiter[1].length,
        shell: /^(sh|bash|shell|shellscript|console|zsh|powershell|ps1)$/i.test(delimiter[2]) };
      else if (delimiter[1][0] === fence.char && delimiter[1].length >= fence.length) fence = null;
      return;
    }
    for (const match of line.matchAll(/`([^`\s]+)`/g)) record(match[1], file, index + 1, 'inline-token');
    if (fence?.shell) {
      const match = line.match(/^\s*(?:[$>]\s+)?(?:sudo\s+)?([a-zA-Z][\w./+-]*)/);
      if (match && !/^(if|then|else|fi|for|do|done|export|return)$/.test(match[1]))
        record(match[1], file, index + 1, 'shell-line-head');
    }
    // Also cover known names in ordinary prose. No request bodies or values emitted.
    for (const token of line.match(/[a-zA-Z][a-zA-Z0-9_.+-]*/g) || [])
      if (known.has(token)) record(token, file, index + 1, 'known-tool-mention');
  });
}

function walk(relative) {
  const absolute = path.join(root, relative);
  if (!fs.existsSync(absolute)) return;
  const stat = fs.lstatSync(absolute);
  if (stat.isSymbolicLink()) return;
  if (stat.isDirectory()) {
    for (const entry of fs.readdirSync(absolute).sort())
      if (!excluded.has(entry)) walk(path.posix.join(relative, entry));
  } else if (/\.md$/i.test(relative)) scanFile(relative);
}

function classify(name) {
  if (/^(batitong_|dashboard_|mobile_|offsec_)/.test(name)) return 'mcp-name-candidate';
  if (/\.(exe|ps1|msc)$/i.test(name) || /^(Get|Set|New|Remove|Invoke|Add|Import|Export)-/.test(name))
    return 'windows-or-powershell-reference';
  if (external.has(name.toLowerCase())) return 'external-or-gui-reference';
  if (known.has(name)) return 'executable-candidate';
  return 'unresolved-token'; // Includes identifiers/flags; never call this a missing binary.
}

function probe(container, names) {
  // Names arrive as argv, not shell source. command -v does not run the named tool.
  const result = spawnSync('docker', ['exec', container, 'sh', '-c',
    'for name do if p=$(command -v "$name" 2>/dev/null); then printf "%s\\tpresent\\t%s\\n" "$name" "$p"; else printf "%s\\tmissing-on-path\\t\\n" "$name"; fi; done',
    'markdown-tool-audit', ...names], { encoding: 'utf8', timeout: 30000, maxBuffer: 1024 * 1024 });
  if (result.error || result.status !== 0)
    return { container, status: 'probe-failed', error: result.error?.code || `docker-exit-${result.status}` };
  const entries = result.stdout.trim().split('\n').filter(Boolean).map(line => {
    const [name, status, executablePath] = line.split('\t');
    return { name, status, executablePath: executablePath || null };
  });
  if (entries.length !== names.length) return { container, status: 'probe-failed', error: 'incomplete-output' };
  return { container, status: 'checked', entries };
}

function audit({ runtime = false } = {}) {
  mentions.clear(); fileCount = 0;
  roots.forEach(walk);
  const grouped = new Map();
  for (const mention of mentions.values()) {
    if (!grouped.has(mention.name)) grouped.set(mention.name, { name: mention.name,
      classification: classify(mention.name), executorTopLevelListed: allowed.has(mention.name), references: [] });
    grouped.get(mention.name).references.push({ file: mention.file, line: mention.line, evidence: mention.evidence });
  }
  const candidates = [...grouped.values()].sort((a, b) => a.name.localeCompare(b.name));
  const counts = {};
  for (const row of candidates) counts[row.classification] = (counts[row.classification] || 0) + 1;
  return {
    schemaVersion: 1, scannedMarkdownFiles: fileCount, roots, excludedDirectories: [...excluded],
    limits: ['Authored documentation only; private/generated history is excluded.',
      'Heuristic extraction is not exhaustive shell parsing or a required-dependency declaration.',
      'An allowlist literal is not effective authorization, including shell wrappers and skip-validation paths.',
      'PATH presence is not version compatibility, successful invocation, credentials, hardware or target readiness.',
      'No Markdown snippets executed; no credentials read; no packages installed.'],
    counts, candidates,
    runtime: runtime ? Object.entries(roles).map(([container, baseline]) => probe(container,
      [...new Set([...baseline, ...(container === 'batitong' ? candidates
        .filter(row => row.classification === 'executable-candidate' && !serviceOnly.has(row.name))
        .map(row => row.name) : [])])].sort())) : [],
  };
}

if (require.main === module) {
  const args = process.argv.slice(2);
  if (args.some(arg => !['--probe', '--json'].includes(arg))) {
    console.error('Usage: node scripts/audit-markdown-tools.cjs [--probe] [--json]'); process.exitCode = 2;
  } else {
    const report = audit({ runtime: args.includes('--probe') });
    if (args.includes('--json')) console.log(JSON.stringify(report, null, 2));
    else {
      console.log(JSON.stringify({ scannedMarkdownFiles: report.scannedMarkdownFiles, counts: report.counts,
        limits: report.limits, runtime: report.runtime.map(row => ({ container: row.container, status: row.status,
          error: row.error, present: row.entries?.filter(e => e.status === 'present').length,
          missingOnPath: row.entries?.filter(e => e.status !== 'present').map(e => e.name) })) }, null, 2));
    }
    if (report.runtime.some(row => row.status !== 'checked')) process.exitCode = 1;
  }
}

module.exports = { audit, classify };