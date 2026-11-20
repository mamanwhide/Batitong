'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { audit, classify } = require('./audit-markdown-tools.cjs');

test('classifies references without treating identifiers as missing executables', () => {
  assert.equal(classify('Get-ADUser'), 'windows-or-powershell-reference');
  assert.equal(classify('certutil.exe'), 'windows-or-powershell-reference');
  assert.equal(classify('dashboard_get_access'), 'mcp-name-candidate');
  assert.equal(classify('psql'), 'executable-candidate');
  assert.equal(classify('GenericWrite'), 'unresolved-token');
  assert.equal(classify('sonarqube'), 'external-or-gui-reference');
});

test('offline audit reports locations but never command bodies or private history', () => {
  const result = audit();
  assert.ok(result.scannedMarkdownFiles > 0);
  assert.deepEqual(result.runtime, []);
  const psql = result.candidates.find(row => row.name === 'psql');
  assert.ok(psql.references.some(row => row.file === 'conf/agents/sql-databases.md'));
  for (const row of result.candidates) for (const ref of row.references) {
    assert.deepEqual(Object.keys(ref).sort(), ['evidence', 'file', 'line']);
    assert.ok(ref.line >= 1);
    assert.doesNotMatch(ref.file, /(^|\/)(node_modules|reports|sessions|storage|data|logs)\//);
  }
});

test('repeated scans do not accumulate stale counts', () => {
  const first = audit();
  const second = audit();
  assert.equal(first.scannedMarkdownFiles, second.scannedMarkdownFiles);
  assert.deepEqual(first.counts, second.counts);
});