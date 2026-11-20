#!/usr/bin/env node
'use strict';

// Explicit operator action only. No volume deletion, pruning or target testing.
const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const root = path.resolve(__dirname, '..');
const services = ['batitong', 'opencode', 'web-api', 'web-ui'];
const containers = ['batitong', 'opencode', 'batitong-web-api', 'batitong-web-ui'];

function run(command, args, capture = false) {
  const result = spawnSync(command, args, { cwd: root, encoding: 'utf8',
    stdio: capture ? ['ignore', 'pipe', 'pipe'] : 'inherit', maxBuffer: 16 * 1024 * 1024 });
  if (result.error || result.status !== 0)
    throw new Error(`${command} ${args.slice(0, 3).join(' ')} failed (${result.status ?? result.error.code})`);
  return result.stdout?.trim();
}

function checkCampaigns() {
  const directory = path.join(root, 'mcp/data/campaigns');
  const terminal = new Set(['completed', 'partial', 'failed', 'aborted', 'cancelled', 'canceled', 'stopped']);
  let active = 0;
  for (const file of fs.readdirSync(directory).filter(file => file.endsWith('.json'))) {
    const campaign = JSON.parse(fs.readFileSync(path.join(directory, file), 'utf8'));
    if (!terminal.has(campaign.status)) active++;
  }
  if (active) throw new Error(`${active} campaign(s) have active or unknown status; refusing recreation`);
}

function checkPrune() {
  const processes = run('ps', ['-eo', 'args'], true);
  if (processes.split('\n').some(line => /^\s*(?:\S*\/)?docker\s+(?:system|image|builder|buildx)\s+prune(?:\s|$)/.test(line)))
    throw new Error('Docker prune is running; refusing build/recreation');
}

async function main() {
  if (process.argv.slice(2).join(' ') !== '--confirm-recreate')
    throw new Error('Requires --confirm-recreate: interrupts default-stack sessions; does not delete mounted data');
  checkPrune();
  checkCampaigns();
  run('node', ['scripts/validate-iatt-resources.cjs']);
  run('node', ['--test', 'scripts/audit-markdown-tools.test.cjs']);
  // Keep previous image references for operator rollback; never prune them here.
  const oldImages = containers.map(container => ({ container,
    image: run('docker', ['inspect', '--format', '{{.Image}}', container], true) }));
  console.log('PREVIOUS_IMAGE_IDS', JSON.stringify(oldImages));
  run('docker', ['compose', '--progress', 'plain', 'build', ...services]);
  checkPrune();
  checkCampaigns();
  // Build alone is not deployment. Keep this dependent on a successful build.
  run('docker', ['compose', 'up', '-d', '--no-build', '--force-recreate',
    '--wait', '--wait-timeout', '120', ...services]);
  for (let index = 0; index < services.length; index++) {
    const expected = run('docker', ['image', 'inspect', '--format', '{{.Id}}', `batitong-stack-${services[index]}`], true);
    const current = run('docker', ['inspect', '--format', '{{.Image}} {{.State.Running}} {{.RestartCount}}', containers[index]], true);
    if (current !== `${expected} true 0`) throw new Error(`${containers[index]} image/state mismatch: ${current}`);
    console.log('DEPLOYED', containers[index], expected);
  }
  run('docker', ['exec', 'batitong-web-ui', 'nginx', '-t']);
  // Public health only; no auth tokens or campaign launch.
  const body = run('curl', ['--fail', '--silent', '--show-error', '--max-time', '15',
    '--retry', '8', '--retry-all-errors', '--retry-max-time', '120',
    'http://127.0.0.1:8080/api/v1/health'], true);
  const health = JSON.parse(body);
  if (!health.healthy || !health.data_dir_exists || !health.launch_script_available)
    throw new Error('API health/storage/launch-script check failed');
  console.log('API_HEALTH_PASS', JSON.stringify(health));
  const index = run('docker', ['exec', 'batitong-web-ui', 'cat', '/usr/share/nginx/html/index.html'], true);
  if (!index.includes('/assets/')) throw new Error('UI index has no compiled assets');
  run('node', ['scripts/audit-markdown-tools.cjs', '--probe']);
  run('node', ['scripts/validate-iatt-resources.cjs']);
  console.log('DEPLOYMENT_PASS: all four default containers use built images; nginx/API pass.');
  console.log('LIMIT: PATH audit is not all-tools-ready, authenticated UI testing or target execution.');
}

main().catch(error => {
  console.error('DEPLOYMENT_INCOMPLETE:', error.message);
  console.error('No automatic volume cleanup or destructive rollback is performed. Inspect current service state.');
  process.exitCode = 1;
});