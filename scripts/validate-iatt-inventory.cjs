'use strict';

// Offline documentation checks only: Node built-ins, local reads, in-memory fixtures.
// No network, subprocesses, dependency installation, source-example execution or writes.
const assert = require('node:assert/strict');
const { createHash } = require('node:crypto');
const { readFileSync } = require('node:fs');
const path = require('node:path');

const ROOT = path.resolve(__dirname, '..');
const INVENTORY = 'docs/iatt-article-inventory.json';
const LEDGER = 'docs/iatt-source-review-status.md';
const SELECTION = 'conf/skills/internal-all-the-things/references/coverage.json';
const BASE = 'https://swisskyrepo.github.io/InternalAllTheThings/';
const REVISION = '203bb0c0b290bf7c9158c32d43523b8d66f292c1';
// Independently computed from the recovered saved survey, not the new inventory.
const URL_DIGEST = 'ef34ca171a47a12f399b91224860d54788fcfe04d42acb8f090b3efd12e67602';
const SITEMAP_DIGEST = 'd909493d0ea7c4df19bc15d172199dc98a56c3e252c66e2c822fb54a114931e5';
const DOMAIN_COUNTS = Object.freeze({
  redteam: 23, aws: 13, azure: 22, ibm: 2, 'command-control': 5,
  containers: 2, databases: 5, devops: 9, cheatsheets: 10,
  'active-directory': 72, methodology: 3,
});
const STATUS_COUNTS = Object.freeze({
  'initial-selected': 18, 'bounded-extract': 98, 'headings-only': 1,
  'non-fenced-reviewed': 32, 'service-review': 17,
});
const GUIDE_PATHS = Object.freeze(Object.fromEntries(
  ['methodology', 'redteam', 'cloud', 'platform', 'directory'].map(name => [
    name, `conf/skills/iatt-${name === 'redteam' ? 'redteam-controls' :
      name === 'methodology' ? name : `${name}-review`}/SKILL.md`,
  ]),
));
const EVIDENCE_PATHS = Object.freeze({
  survey: LEDGER,
  ...Object.fromEntries(Object.entries(GUIDE_PATHS).map(([name, file]) => [`initial-${name}`, file])),
  'cloud-services': GUIDE_PATHS.cloud,
  'platform-non-fenced': GUIDE_PATHS.platform,
  'directory-non-fenced': GUIDE_PATHS.directory,
});

function readLocal(file) {
  return readFileSync(path.join(ROOT, file), 'utf8');
}

function articleLinks(text) {
  return new Set([...text.matchAll(/\]\((https:\/\/swisskyrepo\.github\.io\/InternalAllTheThings\/[^)\s]*)\)/g)]
    .map(match => match[1].split('#')[0]));
}

function section(text, heading) {
  const marker = `### ${heading}\n`;
  const start = text.indexOf(marker);
  assert(start >= 0, `Missing canonical guide section: ${heading}`);
  const remainder = text.slice(start + marker.length);
  const end = remainder.search(/^#{1,3} /m);
  return end < 0 ? remainder : remainder.slice(0, end);
}

function countBy(entries, key, expected) {
  const counts = Object.fromEntries(Object.keys(expected).map(name => [name, 0]));
  for (const entry of entries) {
    assert(Object.hasOwn(counts, entry[key]), `Unknown ${key}: ${entry[key]}`);
    counts[entry[key]]++;
  }
  return counts;
}

function loadEvidence() {
  const guides = Object.fromEntries(Object.entries(GUIDE_PATHS).map(([name, file]) => [name, readLocal(file)]));
  const selection = JSON.parse(readLocal(SELECTION));
  const initial = new Map();
  for (const row of selection.entries) {
    const guide = Object.entries(GUIDE_PATHS).find(([, file]) => file === `conf/skills/${row.skill}/SKILL.md`);
    assert(guide, `Unrecognized initial guide: ${row.skill}`);
    const links = articleLinks(guides[guide[0]]);
    for (const relative of row.reviewed_articles) {
      const url = BASE + relative;
      assert(links.has(url), `Initial selection lacks canonical guide citation: ${url}`);
      initial.set(url, `initial-${guide[0]}`);
    }
  }
  assert.equal(initial.size, 24, 'Initial selection must remain 24 unique pages');

  const reviewed = new Map();
  function add(text, expectedCount, status, evidence, filter = () => true) {
    const urls = [...articleLinks(text)].filter(filter);
    assert.equal(urls.length, expectedCount, `Canonical guide review count: ${evidence}`);
    for (const url of urls) {
      assert(!reviewed.has(url), `Duplicate per-page review evidence: ${url}`);
      reviewed.set(url, { status, evidence });
    }
  }
  // Only the named gap matrices, NOT the full cloud catalog, support these upgrades.
  for (const [heading, size] of [
    ['AWS gap matrix — seven selected source reviews', 7],
    ['Azure service gap matrix — eight selected source reviews', 8],
    ['Hybrid identity and Conditional Access gaps — two selected source reviews', 2],
  ]) add(section(guides.cloud, heading), size, 'service-review', 'cloud-services');
  for (const [heading, size] of [
    ['Database assessment matrix — exact reviewed inventory (5)', 5],
    ['CI/provider assessment matrix — exact reviewed inventory (9)', 9],
  ]) add(section(guides.platform, heading), size, 'non-fenced-reviewed', 'platform-non-fenced');
  add(guides.directory, 18, 'non-fenced-reviewed', 'directory-non-fenced',
    url => url.startsWith(`${BASE}active-directory/ad-adcs-`));
  for (const name of ['cloud', 'platform', 'directory']) {
    assert(guides[name].includes(REVISION), `Missing pinned revision in ${name} guide`);
  }
  assert.equal(reviewed.size, 49, 'Persisted per-page reviews must cover 49 unique URLs');
  return { initial, reviewed };
}

function expectedReview(url, evidence) {
  // Persisted per-page evidence supersedes initial-selection and survey labels.
  if (evidence.reviewed.has(url)) return evidence.reviewed.get(url);
  if (evidence.initial.has(url)) return { status: 'initial-selected', evidence: evidence.initial.get(url) };
  return { status: url === `${BASE}cloud/aws/aws-training/` ? 'headings-only' : 'bounded-extract', evidence: 'survey' };
}

function digestURLs(entries) {
  return createHash('sha256').update(entries.map(entry => entry.url).sort().join('\n') + '\n').digest('hex');
}

function validateInventory(data, evidence = loadEvidence()) {
  assert(data && typeof data === 'object' && !Array.isArray(data), 'Inventory must be an object');
  assert.equal(data.schema_version, 1, 'Unsupported schema version');
  assert.equal(data.revision, REVISION, 'Incorrect revision');
  assert.equal(data.base_url, BASE, 'Incorrect canonical base');
  assert.equal(data.source_reviewed_on, '2026-09-09', 'Incorrect source review date');
  assert.equal(data.inventory_updated_on, '2026-09-10', 'Incorrect reconciliation date');
  assert.equal(data.sitemap_sha256, SITEMAP_DIGEST, 'Incorrect sitemap digest');
  assert.equal(data.canonical_url_set_sha256, URL_DIGEST, 'Incorrect saved URL-set digest');
  assert.equal(data.ledger, LEDGER, 'Incorrect ledger reference');
  for (const key of ['digest_convention', 'status_precedence']) {
    assert(typeof data[key] === 'string' && data[key].trim(), `Missing ${key}`);
  }
  assert(Array.isArray(data.limitations) && data.limitations.length > 0 &&
    data.limitations.every(value => typeof value === 'string' && value.trim()), 'Missing limitations');
  for (const key of ['original_resource', 'recovered_from', 'archive_result_key', 'recovery', 'availability']) {
    assert(typeof data.provenance?.[key] === 'string' && data.provenance[key].trim(), `Missing provenance: ${key}`);
  }
  assert.deepEqual(Object.keys(data.status_definitions || {}).sort(), Object.keys(STATUS_COUNTS).sort(),
    'Status definitions must match allowed statuses');
  for (const [status, definition] of Object.entries(data.status_definitions)) {
    assert(typeof definition === 'string' && definition.trim(), `Missing definition: ${status}`);
  }
  assert.deepEqual(Object.keys(data.evidence_sources || {}).sort(), Object.keys(EVIDENCE_PATHS).sort(),
    'Evidence source IDs must match canonical evidence');
  for (const [id, file] of Object.entries(EVIDENCE_PATHS)) {
    assert.equal(data.evidence_sources[id].path, file, `Incorrect evidence path: ${id}`);
    if (id.startsWith('initial-')) assert.equal(data.evidence_sources[id].selection, SELECTION);
  }

  assert(Array.isArray(data.entries), 'Entries must be an array');
  assert.equal(data.entries.length, 166, 'Expected exactly 166 entries');
  const seen = new Set();
  for (const entry of data.entries) {
    assert(entry && typeof entry === 'object' && !Array.isArray(entry), 'Entry must be an object');
    assert.equal(typeof entry.url, 'string', 'URL must be a string');
    let url;
    try { url = new URL(entry.url); } catch { assert.fail(`Invalid URL: ${entry.url}`); }
    assert(entry.url.startsWith(BASE) && url.origin === 'https://swisskyrepo.github.io' &&
      url.href === entry.url && !url.username && !url.password && !url.port && !url.search && !url.hash &&
      /^\/InternalAllTheThings\/(?:[A-Za-z0-9-]+\/)+$/.test(url.pathname),
    `Non-canonical URL: ${entry.url}`);
    assert(!seen.has(entry.url), `Duplicate URL: ${entry.url}`);
    seen.add(entry.url);
    const parts = entry.url.slice(BASE.length).split('/');
    const domain = parts[0] === 'cloud' ? parts[1] : parts[0];
    assert(Object.hasOwn(DOMAIN_COUNTS, entry.domain), `Unknown domain: ${entry.domain}`);
    assert.equal(entry.domain, domain, `Domain/path mismatch: ${entry.url}`);
    assert(Object.hasOwn(STATUS_COUNTS, entry.status), `Unknown status: ${entry.status}`);
    const expected = expectedReview(entry.url, evidence);
    assert.equal(entry.status, expected.status, `Per-page status mismatch: ${entry.url}`);
    assert.equal(entry.evidence, expected.evidence, `Per-page evidence mismatch: ${entry.url}`);
  }
  const domains = countBy(data.entries, 'domain', DOMAIN_COUNTS);
  const statuses = countBy(data.entries, 'status', STATUS_COUNTS);
  assert.deepEqual(domains, DOMAIN_COUNTS, 'Exact domain counts differ');
  assert.deepEqual(statuses, STATUS_COUNTS, 'Exact status counts differ');
  assert.deepEqual(data.domain_counts, domains, 'Declared domain counts differ');
  assert.deepEqual(data.status_counts, statuses, 'Declared status counts differ');
  // Detect same-domain substitutions, missing trailing slash or CVE case changes.
  assert.equal(digestURLs(data.entries), URL_DIGEST, 'Exact saved canonical URL set differs');
  return { total: seen.size, domains, statuses, canonical_url_set_sha256: URL_DIGEST };
}

function runTests() {
  const { test } = require('node:test');
  const original = JSON.parse(readLocal(INVENTORY));
  const evidence = loadEvidence();
  const find = (data, suffix) => {
    const entry = data.entries.find(row => row.url.endsWith(suffix));
    assert(entry, `Missing test fixture: ${suffix}`);
    return entry;
  };
  function reject(name, mutate, pattern) {
    test(name, () => {
      const fixture = structuredClone(original);
      mutate(fixture);
      assert.throws(() => validateInventory(fixture, evidence), pattern);
    });
  }
  test('real inventory: exact 166 URLs, domains, statuses and canonical guide evidence', () => {
    assert.equal(validateInventory(original, evidence).total, 166);
  });
  test('entry order does not affect exact URL-set validation', () => {
    const fixture = structuredClone(original);
    fixture.entries.reverse();
    assert.equal(validateInventory(fixture, evidence).total, 166);
  });
  test('six initial selections are superseded; Lambda upgraded; Training still headings-only', () => {
    assert.equal([...evidence.initial.keys()].filter(url => evidence.reviewed.has(url)).length, 6);
    assert.equal(find(original, '/aws-lambda/').status, 'service-review');
    assert.equal(find(original, '/aws-training/').status, 'headings-only');
    assert.equal(find(original, '/ad-adcs-esc/').status, 'non-fenced-reviewed');
  });
  reject('missing entry', d => d.entries.pop(), /exactly 166/);
  reject('extra entry', d => d.entries.push({ ...d.entries[0] }), /exactly 166/);
  reject('duplicate URL', d => { d.entries[1] = { ...d.entries[0] }; }, /Duplicate URL/);
  for (const [name, change] of [
    ['malformed URL', () => 'not a URL'],
    ['HTTP URL', url => url.replace('https:', 'http:')],
    ['wrong host', url => url.replace('swisskyrepo.github.io', 'example.invalid')],
    ['query string', url => url + '?test=1'],
    ['fragment', url => url + '#section'],
    ['missing trailing slash', url => url.slice(0, -1)],
    ['URL credentials', url => url.replace('https://', 'https://user@')],
    ['normalized dot segment', url => url.replace('/clickfix/', '/x/../clickfix/')],
    ['percent-encoded path', url => url.replace('clickfix', '%63lickfix')],
    ['leading whitespace', url => ' ' + url],
  ]) reject(name, d => { d.entries[0].url = change(d.entries[0].url); }, /Invalid URL|Non-canonical URL/);
  reject('same-domain invented URL', d => { d.entries[0].url = `${BASE}redteam/access/not-in-survey/`; }, /canonical URL set differs/);
  reject('CVE capitalization must be preserved', d => {
    const entry = find(d, '/CVE/NoPAC/');
    entry.url = entry.url.replace('NoPAC', 'nopac');
  }, /canonical URL set differs/);
  reject('domain/path mismatch', d => { d.entries[0].domain = 'aws'; }, /Domain\/path mismatch/);
  reject('unknown domain', d => { d.entries[0].domain = 'unknown'; }, /Unknown domain/);
  reject('unknown status', d => { d.entries[0].status = 'fully-reviewed'; }, /Unknown status/);
  reject('cloud catalog reference is not a service review', d => {
    find(d, '/aws-cli/').status = 'service-review';
  }, /Per-page status mismatch/);
  reject('Lambda cannot retain superseded headings-only status', d => {
    find(d, '/aws-lambda/').status = 'headings-only';
  }, /Per-page status mismatch/);
  reject('initial AD catalog status cannot override persisted review', d => {
    find(d, '/ad-adcs-esc/').status = 'initial-selected';
  }, /Per-page status mismatch/);
  reject('unpersisted redteam attempt cannot upgrade survey', d => {
    d.entries[0].status = 'non-fenced-reviewed';
  }, /Per-page status mismatch/);
  reject('incorrect per-page evidence', d => { d.entries[0].evidence = 'cloud-services'; }, /Per-page evidence mismatch/);
  reject('incorrect declared domain count', d => { d.domain_counts.aws++; }, /Declared domain counts/);
  reject('incorrect declared status count', d => { d.status_counts['initial-selected']++; }, /Declared status counts/);
  reject('revision mismatch', d => { d.revision = '0'.repeat(40); }, /Incorrect revision/);
  reject('digest cannot be replaced to accept invented URLs', d => {
    d.entries[0].url = `${BASE}redteam/access/invented/`;
    d.canonical_url_set_sha256 = digestURLs(d.entries);
  }, /Incorrect saved URL-set digest/);
  reject('limitations are required', d => { d.limitations = []; }, /Missing limitations/);
  reject('status definitions are required', d => { delete d.status_definitions['bounded-extract']; }, /Status definitions/);
  reject('canonical evidence cannot point to a mirror', d => {
    d.evidence_sources['cloud-services'].path = 'batitong-settings/skills/iatt-cloud-review/SKILL.md';
  }, /Incorrect evidence path/);
  test('ledger links inventory and documents all five statuses', () => {
    const ledger = readLocal(LEDGER);
    assert(ledger.includes('(iatt-article-inventory.json)'));
    assert(ledger.includes('(../scripts/validate-iatt-inventory.cjs)'));
    for (const status of Object.keys(STATUS_COUNTS)) assert(ledger.includes(`\`${status}\``));
  });
}

if (require.main === module) {
  try {
    const args = process.argv.slice(2);
    assert(args.length === 0 || (args.length === 1 && args[0] === '--test'),
      'Usage: node scripts/validate-iatt-inventory.cjs [--test]');
    if (args[0] === '--test') runTests();
    else console.log(JSON.stringify(validateInventory(JSON.parse(readLocal(INVENTORY))), null, 2));
  } catch (error) {
    console.error(`IATT inventory validation failed: ${error.message}`);
    process.exitCode = 1;
  }
}

module.exports = { validateInventory, loadEvidence, digestURLs };