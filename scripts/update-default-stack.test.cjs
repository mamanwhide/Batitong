'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

// Read source as text, never require the self-executing deployment script.
// Its entire filesystem/process interface is replaced inside each fresh VM.
const source = readFileSync(path.join(__dirname, 'update-default-stack.cjs'), 'utf8');
const root = '/offline/default-stack';
const directory = path.join(root, 'mcp/data/campaigns');
const services = ['batitong', 'opencode', 'web-api', 'web-ui'];
const containers = ['batitong', 'opencode', 'batitong-web-api', 'batitong-web-ui'];
const healthy = { healthy: true, data_dir_exists: true, launch_script_available: true };

function command(label, executable, args, stdout = '', capture = false) {
  return { label, operation: 'spawnSync', args: [executable, args], capture,
    result: { status: 0, stdout, stderr: '' } };
}

function campaignSteps(label, records = [{ status: 'completed' }]) {
  return [
    { label: `${label}:list`, operation: 'readdirSync', args: [directory],
      result: [...records.map((_, i) => `${i}.json`), 'ignored.txt'] },
    ...records.map((record, i) => ({ label: `${label}:read:${i}`, operation: 'readFileSync',
      args: [path.join(directory, `${i}.json`), 'utf8'], result: JSON.stringify(record) })),
  ];
}

function sequence({ before = [{ status: 'completed' }], after = before } = {}) {
  return [
    command('prune:before', 'ps', ['-eo', 'args'], 'node unrelated.cjs', true),
    ...campaignSteps('campaigns:before', before),
    command('validate:before', 'node', ['scripts/validate-iatt-resources.cjs']),
    command('audit:test', 'node', ['--test', 'scripts/audit-markdown-tools.test.cjs']),
    ...containers.map((container, i) => command(`old:${i}`, 'docker',
      ['inspect', '--format', '{{.Image}}', container], `sha256:old-${i}`, true)),
    command('build', 'docker', ['compose', '--progress', 'plain', 'build', ...services]),
    command('prune:after', 'ps', ['-eo', 'args'], 'node unrelated.cjs', true),
    ...campaignSteps('campaigns:after', after),
    command('up', 'docker', ['compose', 'up', '-d', '--no-build', '--force-recreate',
      '--wait', '--wait-timeout', '120', ...services]),
    ...services.flatMap((service, i) => [
      command(`expected:${i}`, 'docker', ['image', 'inspect', '--format', '{{.Id}}',
        `batitong-stack-${service}`], `sha256:new-${i}`, true),
      command(`current:${i}`, 'docker', ['inspect', '--format',
        '{{.Image}} {{.State.Running}} {{.RestartCount}}', containers[i]],
      `sha256:new-${i} true 0`, true),
    ]),
    command('nginx', 'docker', ['exec', 'batitong-web-ui', 'nginx', '-t']),
    command('health', 'curl', ['--fail', '--silent', '--show-error', '--max-time', '15',
      '--retry', '8', '--retry-all-errors', '--retry-max-time', '120',
      'http://127.0.0.1:8080/api/v1/health'], JSON.stringify(healthy), true),
    command('index', 'docker', ['exec', 'batitong-web-ui', 'cat',
      '/usr/share/nginx/html/index.html'], '<script src="/assets/index.js"></script>', true),
    command('audit:probe', 'node', ['scripts/audit-markdown-tools.cjs', '--probe']),
    command('validate:after', 'node', ['scripts/validate-iatt-resources.cjs']),
  ];
}

function through(steps, label) {
  const index = steps.findIndex(step => step.label === label);
  assert.notEqual(index, -1, `Unknown step ${label}`);
  return steps.slice(0, index + 1);
}

async function sandbox(steps, argv = ['--confirm-recreate']) {
  const remaining = [...steps];
  const calls = [];
  const logs = [];
  const errors = [];
  const violations = [];
  const fakeProcess = { argv: ['node', '/offline/default-stack/scripts/update-default-stack.cjs', ...argv] };

  // Assertions inside mocks can be caught by main().catch(). Save them outside
  // the VM too, so an unexpected operation can never masquerade as a safe stop.
  function guard(fn) {
    return (...args) => {
      try { return fn(...args); }
      catch (error) { violations.push(error); throw error; }
    };
  }
  const consume = guard((operation, args, options) => {
    const step = remaining.shift();
    assert.ok(step, `Unexpected ${operation}: ${JSON.stringify(args)}`);
    assert.equal(operation, step.operation, step.label);
    assert.deepEqual(JSON.parse(JSON.stringify(args)), step.args, step.label);
    if (operation === 'spawnSync') {
      assert.deepEqual(JSON.parse(JSON.stringify(options)), {
        cwd: root, encoding: 'utf8',
        stdio: step.capture ? ['ignore', 'pipe', 'pipe'] : 'inherit',
        maxBuffer: 16 * 1024 * 1024,
      }, step.label);
    }
    calls.push(step.label);
    return step;
  });
  function invoke(operation, args, options) {
    const step = consume(operation, args, options);
    if (step.error) throw step.error;
    return step.result;
  }
  const mocks = {
    'node:fs': Object.freeze({
      readdirSync: (...args) => invoke('readdirSync', args),
      readFileSync: (...args) => invoke('readFileSync', args),
    }),
    'node:path': path,
    'node:child_process': Object.freeze({
      spawnSync: (executable, args, options) => invoke('spawnSync', [executable, args], options),
    }),
  };
  const context = vm.createContext({
    __dirname: path.join(root, 'scripts'),
    require: guard(name => {
      assert.ok(Object.hasOwn(mocks, name), `Unmocked import ${name}`);
      return mocks[name];
    }),
    process: fakeProcess,
    console: { log: (...args) => logs.push(args), error: (...args) => errors.push(args) },
  }, { codeGeneration: { strings: false, wasm: false } });
  // The final expression is main().catch(...). Await it without rewriting the
  // source so rejected async main calls finish before assertions are evaluated.
  await new vm.Script(source, { filename: 'update-default-stack.cjs' })
    .runInContext(context, { timeout: 1000 });
  assert.deepEqual(violations, [], 'Mock contract violations');
  assert.equal(remaining.length, 0, `Unconsumed steps: ${remaining.map(step => step.label)}`);
  return { calls, logs, errors, exitCode: fakeProcess.exitCode };
}

function assertFailure(result, message) {
  assert.equal(result.exitCode, 1);
  assert.equal(result.errors.length, 2);
  assert.equal(result.errors[0][0], 'DEPLOYMENT_INCOMPLETE:');
  assert.match(result.errors[0][1], message);
  assert.match(result.errors[1][0], /No automatic volume cleanup or destructive rollback/);
  assert.ok(!result.logs.some(row => String(row[0]).startsWith('DEPLOYMENT_PASS')));
}

for (const argv of [[], ['--help'], ['--confirm-recreate', '--extra'],
  ['--confirm-recreate', '--confirm-recreate'], ['--confirm-recreate=true']]) {
  test(`confirmation required before any filesystem or process call: ${JSON.stringify(argv)}`, async () => {
    const result = await sandbox([], argv);
    assertFailure(result, /Requires --confirm-recreate/);
    assert.deepEqual(result.calls, []);
  });
}

for (const status of ['running', 'pending', 'paused', 'unknown', '', null, undefined]) {
  test(`active/unknown campaign blocks before validation or build: ${String(status)}`, async () => {
    const steps = through(sequence({ before: [{ status }] }), 'campaigns:before:read:0');
    const result = await sandbox(steps);
    assertFailure(result, /1 campaign\(s\) have active or unknown status/);
    assert.ok(!result.calls.includes('build'));
    assert.ok(!result.calls.includes('up'));
  });
}

test('all recognized terminal states pass both campaign gates; non-JSON files are ignored', async () => {
  const before = ['completed', 'partial', 'failed', 'aborted', 'cancelled', 'canceled', 'stopped']
    .map(status => ({ status }));
  const result = await sandbox(sequence({ before }));
  assert.equal(result.exitCode, undefined);
  assert.deepEqual(result.errors, []);
});

test('empty campaign directory passes both campaign gates', async () => {
  const result = await sandbox(sequence({ before: [] }));
  assert.equal(result.exitCode, undefined);
  assert.deepEqual(result.errors, []);
});

for (const phase of ['before', 'after']) {
  for (const [label, error] of [['list', 'ENOENT'], ['read:0', 'EACCES']]) {
    test(`campaign filesystem failure is fail-closed: ${phase} ${error}`, async () => {
      const steps = through(sequence(), `campaigns:${phase}:${label}`);
      steps.at(-1).error = new Error(error);
      const result = await sandbox(steps);
      assertFailure(result, new RegExp(error));
      assert.ok(!result.calls.includes('up'));
    });
  }
  test(`malformed campaign JSON is fail-closed: ${phase}`, async () => {
    const steps = through(sequence(), `campaigns:${phase}:read:0`);
    steps.at(-1).result = '{invalid';
    const result = await sandbox(steps);
    assertFailure(result, /JSON|property name/i);
    assert.ok(!result.calls.includes('up'));
  });
  for (const prune of ['docker system prune -af', '/usr/bin/docker image prune',
    '  docker builder prune --all', 'docker buildx prune --force']) {
    test(`prune blocks ${phase} build: ${prune.trim()}`, async () => {
      const steps = through(sequence(), `prune:${phase}`);
      steps.at(-1).result.stdout = `node other.cjs\n${prune}\n`;
      const result = await sandbox(steps);
      assertFailure(result, /Docker prune is running/);
      assert.ok(!result.calls.includes('up'));
      assert.equal(result.calls.includes('build'), phase === 'after');
    });
  }
}

test('prune detection does not match command mentions or different subcommands', async () => {
  const steps = sequence();
  for (const step of steps.filter(step => step.label.startsWith('prune:'))) {
    step.result.stdout = 'grep docker system prune\ndocker image inspect example\ndocker buildx prune-helper\n';
  }
  const result = await sandbox(steps);
  assert.equal(result.exitCode, undefined);
  assert.deepEqual(result.errors, []);
});

for (const label of ['prune:before', 'validate:before', 'audit:test', 'old:0', 'prune:after', 'up',
  'expected:0', 'current:0', 'nginx', 'health', 'index', 'audit:probe', 'validate:after']) {
  test(`command failure stops immediately without success or rollback: ${label}`, async () => {
    const steps = through(sequence(), label);
    steps.at(-1).result.status = 2;
    const result = await sandbox(steps);
    assertFailure(result, /failed \(2\)/);
    assert.equal(result.calls.at(-1), label);
  });
}

for (const [name, failure, message] of [
  ['nonzero exit', { status: 1 }, /failed \(1\)/],
  ['signal termination', { status: null, signal: 'SIGTERM' }, /DEPLOYMENT|code|failed/i],
  ['spawn error', { status: null, error: Object.assign(new Error('not found'), { code: 'ENOENT' }) }, /failed \(ENOENT\)/],
]) {
  test(`build failure never recreates: ${name}`, async () => {
    const steps = through(sequence(), 'build');
    Object.assign(steps.at(-1).result, failure);
    const result = await sandbox(steps);
    assertFailure(result, message);
    assert.ok(!result.calls.includes('up'));
    assert.equal(result.calls.at(-1), 'build');
  });
}

for (const status of ['running', 'unrecognized']) {
  test(`campaign becoming ${status} during build blocks recreation`, async () => {
    const steps = through(sequence({ after: [{ status }] }), 'campaigns:after:read:0');
    const result = await sandbox(steps);
    assertFailure(result, /active or unknown status/);
    assert.ok(result.calls.includes('build'));
    assert.ok(!result.calls.includes('up'));
  });
}

test('new active campaign added during build is also checked', async () => {
  const steps = through(sequence({ after: [{ status: 'completed' }, { status: 'running' }] }),
    'campaigns:after:read:1');
  const result = await sandbox(steps);
  assertFailure(result, /1 campaign\(s\) have active or unknown status/);
  assert.ok(!result.calls.includes('up'));
});

for (let i = 0; i < services.length; i++) {
  for (const [name, current] of [['wrong image', 'sha256:other true 0'],
    ['stopped', `sha256:new-${i} false 0`], ['restarted', `sha256:new-${i} true 1`]]) {
    test(`${containers[i]} detects ${name} and stops postflight`, async () => {
      const steps = through(sequence(), `current:${i}`);
      steps.at(-1).result.stdout = current;
      const result = await sandbox(steps);
      assertFailure(result, new RegExp(`${containers[i]} image/state mismatch`));
      assert.ok(result.calls.includes('up'));
      assert.ok(!result.calls.includes('health'));
    });
  }
}

for (const field of Object.keys(healthy)) {
  for (const value of [false, undefined]) {
    test(`API health rejects ${field}=${String(value)}`, async () => {
      const steps = through(sequence(), 'health');
      steps.at(-1).result.stdout = JSON.stringify({ ...healthy, [field]: value });
      const result = await sandbox(steps);
      assertFailure(result, /API health\/storage\/launch-script check failed/);
      assert.ok(!result.calls.includes('index'));
    });
  }
}

test('API malformed JSON cannot produce deployment success', async () => {
  const steps = through(sequence(), 'health');
  steps.at(-1).result.stdout = '<html>not JSON</html>';
  assertFailure(await sandbox(steps), /JSON|Unexpected token/i);
});

test('UI without compiled assets blocks final audits and success', async () => {
  const steps = through(sequence(), 'index');
  steps.at(-1).result.stdout = '<html>placeholder</html>';
  assertFailure(await sandbox(steps), /UI index has no compiled assets/);
});

test('success follows the exact guarded build/recreate/postflight sequence', async () => {
  const steps = sequence();
  // Captured command output may include ordinary surrounding whitespace.
  for (const step of steps.filter(step => step.capture)) {
    step.result.stdout = `\n${step.result.stdout}\n`;
  }
  const result = await sandbox(steps);
  assert.equal(result.exitCode, undefined);
  assert.deepEqual(result.errors, []);
  assert.deepEqual(result.calls, steps.map(step => step.label));
  assert.equal(result.calls.filter(label => label === 'build').length, 1);
  assert.equal(result.calls.filter(label => label === 'up').length, 1);
  assert.equal(result.logs[0][0], 'PREVIOUS_IMAGE_IDS');
  assert.deepEqual(JSON.parse(result.logs[0][1]), containers.map((container, i) => ({
    container, image: `sha256:old-${i}`,
  })));
  assert.deepEqual(result.logs.slice(1, 5), containers.map((container, i) =>
    ['DEPLOYED', container, `sha256:new-${i}`]));
  assert.equal(result.logs[5][0], 'API_HEALTH_PASS');
  assert.deepEqual(JSON.parse(result.logs[5][1]), healthy);
  assert.match(result.logs[6][0], /^DEPLOYMENT_PASS:/);
  assert.match(result.logs[7][0], /^LIMIT:/);
  assert.equal(result.logs.length, 8);
});