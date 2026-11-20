#!/usr/bin/env node
'use strict';

// Offline resource-contract checks. No network, target execution, or file writes.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const root = path.resolve(__dirname, '..');
const skills = [
  'internal-all-the-things', 'azure-token-access', 'iatt-methodology',
  'iatt-redteam-controls', 'iatt-cloud-review', 'iatt-platform-review',
  'iatt-directory-review',
];
const agents = ['_common-harness', 'pentest', 'redteam', 'bugbounty', 'planner', 'azure', 'entra-id'];
const read = p => fs.readFileSync(p, 'utf8');
// Some existing editor buffers have no final LF; only that difference is ignored.
const normalized = s => s.replace(/\n$/, '');
const walk = dir => fs.readdirSync(dir).sort().flatMap(name => {
  const file = path.join(dir, name);
  assert(!fs.lstatSync(file).isSymbolicLink(), `Nonportable symlink: ${file}`);
  return fs.statSync(file).isDirectory() ? walk(file) : [file];
});
let files = 0;
let newlineOnly = 0;
for (const skill of skills) {
  const source = path.join(root, 'conf/skills', skill);
  const mirror = path.join(root, 'batitong-settings/skills', skill);
  const sourceFiles = walk(source);
  assert.deepEqual(sourceFiles.map(p => path.relative(source, p)),
    walk(mirror).map(p => path.relative(mirror, p)), `File inventory mismatch: ${skill}`);
  for (const file of sourceFiles) {
    const other = path.join(mirror, path.relative(source, file));
    const a = read(file), b = read(other);
    assert.equal(normalized(a), normalized(b), `Content mismatch: ${file}`);
    if (a !== b) newlineOnly++;
    if (file.endsWith('.md')) {
      for (const [, href] of a.matchAll(/\]\(([^)\s]+)\)/g)) {
        if (/^(?:[a-z][a-z\d+.-]*:|#)/i.test(href)) continue;
        const relative = decodeURIComponent(href.split('#')[0]);
        for (const location of [file, other]) {
          assert(fs.existsSync(path.resolve(path.dirname(location), relative)),
            `Broken relative link: ${location} -> ${href}`);
        }
      }
    }
    files++;
  }
  const text = read(path.join(source, 'SKILL.md'));
  const header = text.match(/^---\r?\n([\s\S]*?)\r?\n---\r?\n/);
  assert(header, `Missing frontmatter: ${skill}`);
  // These new resources intentionally use only flat scalars supported by Batitong.
  const fields = Object.fromEntries(header[1].split(/\r?\n/).map(line => {
    const match = line.match(/^([a-z_]+): (.+)$/);
    assert(match, `Invalid flat frontmatter: ${skill}: ${line}`);
    return [match[1], match[2]];
  }));
  assert.equal(fields.name, skill);
  assert(JSON.parse(fields.description).length > 40, `Missing discovery description: ${skill}`);
  assert(fields.sources.startsWith('https://'), `Missing provenance: ${skill}`);
  assert(!fields.capability && !fields.axis, `Reference must not add execution chips: ${skill}`);
}
const opencodeJsonPath = path.join(root, 'batitong-settings/opencode.json');
const config = fs.existsSync(opencodeJsonPath)
  ? JSON.parse(read(opencodeJsonPath))
  : {
    agent: Object.fromEntries(
      [...read(path.join(root, 'conf/apply-settings.sh'))
        .split('"agent": {')[1]
        .split('\n  }\n}')[0]
        .matchAll(/^\s{4}"([^"]+)":\s*\{/gm)].map(m => [m[1], true]),
    ),
  };
const coverage = JSON.parse(read(path.join(root,
  'conf/skills/internal-all-the-things/references/coverage.json')));
const requested = [
  'methodology/android-applications/', 'methodology/bug-hunting-methodology/',
  'methodology/source-code-analysis/', 'redteam/access/', 'redteam/escalation',
  'redteam/evasion', 'redteam', 'redteam/pivoting', 'cloud/aws', 'cloud/azure',
  'cloud/ibm/', 'command-control/', 'containers/docker/', 'containers/kubernetes/',
  'databases/', 'devops/', 'cheatsheets/', 'active-directory/',
];
assert.equal(coverage.schema_version, 1);
assert.deepEqual(coverage.entries.map(e => e.requested_path).sort(), requested.sort());
assert.equal(new Set(coverage.entries.map(e => e.requested_path)).size, 18);
const reviewed = new Set();
for (const entry of coverage.entries) {
  assert(['article', 'category_404'].includes(entry.availability));
  assert(skills.includes(entry.skill), `Unknown guide: ${entry.skill}`);
  assert(entry.agents.length && entry.reviewed_articles.length);
  for (const id of entry.agents) assert(config.agent[id], `Unconfigured owner: ${id}`);
  for (const name of entry.companion_skills || []) assert(skills.includes(name));
  for (const article of entry.reviewed_articles) {
    assert(!article.startsWith('/') && !article.includes('..') && article.endsWith('/'));
    assert.equal(new URL(article, coverage.base_url).origin, new URL(coverage.base_url).origin);
    reviewed.add(article);
  }
}
for (const agent of agents) {
  const source = read(path.join(root, 'conf/agents', `${agent}.md`));
  const mirror = read(path.join(root, 'batitong-settings/agents', `${agent}.md`));
  assert.equal(source, mirror, `Agent mirror mismatch: ${agent}`);
  assert(source.includes(agent === 'azure' || agent === 'entra-id'
    ? 'azure-token-access' : 'internal-all-the-things'), `Missing integration: ${agent}`);
}
const router = read(path.join(root, 'conf/skills/internal-all-the-things/SKILL.md'));
for (const skill of skills.slice(1)) assert(router.includes(`\`${skill}\``));
console.log(`PASS: ${skills.length} discoverable skill files, ${files} mirrored resources, ${agents.length} identical agent pairs.`);
console.log(`PASS: all 18 requested paths mapped; ${reviewed.size} selected source articles recorded; local links and configured owners resolve.`);
console.log(`INFO: ${newlineOnly} resource pairs differ only by one final LF; normalized content matches.`);
console.log('LIMIT: offline structure checks only; no OpenCode skill invocation, HTTP availability recheck or security procedure execution.');