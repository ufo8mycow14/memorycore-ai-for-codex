const assert = require('node:assert/strict');
const { execFile } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { performance } = require('node:perf_hooks');

assert.equal(process.argv.length, 3, 'Usage: node stress.cjs PATH_TO_MC');
const binary = fs.realpathSync(process.argv[2]);
const root = fs.mkdtempSync(path.join(os.tmpdir(), 'memorycore-stress-'));
const home = path.join(root, 'store');
const projects = ['north', 'south'].map(name => {
  const directory = path.join(root, name);
  fs.mkdirSync(directory);
  fs.writeFileSync(path.join(directory, 'AGENTS.md'), 'Synthetic test project');
  return directory;
});

function run(project, args, input = '') {
  return new Promise((resolve, reject) => {
    const child = execFile(binary, ['--home', home, ...args], {
      cwd: project, maxBuffer: 4 * 1024 * 1024, windowsHide: true, timeout: 120000,
      env: { ...process.env, MEMORYCORE_HOME: home },
    }, (error, stdout) => error ? reject(error) : resolve(stdout.trim()));
    child.stdin.on('error', reject);
    child.stdin.end(input);
  });
}

async function main() {
  const frames = 10000;
  const requests = Array.from({ length: frames }, (_, id) => JSON.stringify({ jsonrpc: '2.0', method: 'ping', id }));
  const start = performance.now();
  const responses = await run(projects[0], ['mcp'], requests.join('\n') + '\n');
  const pingMs = Math.round(performance.now() - start);
  const rows = responses.split('\n');
  assert.equal(rows.length, frames);
  rows.forEach((row, id) => assert.deepEqual(JSON.parse(row), { jsonrpc: '2.0', id, result: {} }));

  const writers = 6;
  const rounds = 6;
  const writeStart = performance.now();
  await Promise.all(Array.from({ length: writers }, async (_, worker) => {
    const project = projects[worker % projects.length];
    for (let round = 0; round < rounds; round++) {
      const label = `worker-${worker}-round-${round}`;
      await run(project, ['save', '-s', label, '-m', `Synthetic record for ${label}`]);
    }
  }));
  const writeMs = Math.round(performance.now() - writeStart);
  for (const [index, project] of projects.entries()) {
    const records = await run(project, ['list', '--limit', String(writers * rounds)]);
    const counts = JSON.parse(await run(project, ['review', '--check', '--summary', '--json']));
    assert.equal(counts.checked, writers * rounds / projects.length);
    assert.equal(counts.unlinked, counts.checked);
    assert.equal(counts.needs_review, 0);
    for (let worker = 0; worker < writers; worker++) {
      for (let round = 0; round < rounds; round++) {
        assert.equal(records.includes(`worker-${worker}-round-${round}`), worker % projects.length === index);
      }
    }
  }
  console.log(JSON.stringify({ frames, pingMs, writers, saves: rounds * writers, writeMs, scopes: projects.length, root }));
}

main().catch(error => { console.error(error); process.exitCode = 1; });
