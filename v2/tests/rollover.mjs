import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { memoryCoreRouter, openCodeRouter } from '../scripts/rollover.mjs';

const target = process.env.CARGO_TARGET_DIR || fileURLToPath(new URL('../target/', import.meta.url));
const binary = join(target, 'release', 'mc.exe');

function setup(suite) {
  const fixture = mkdtempSync(join(tmpdir(), 'mc-router-'));
  suite.after(() => rmSync(fixture, { recursive: true, force: true }));
  const project = join(fixture, 'sample-editor');
  const home = join(fixture, 'store');
  mkdirSync(project);
  execFileSync(binary, ['--home', home, 'init', '--pointer-only'], { cwd: project });
  return { binary, project, home, client: 'sample' };
}

test('turn nine is sent once to a new OpenCode session and the next turn stays there', async suite => {
  const options = setup(suite);
  const sent = [];
  const events = [];
  const sdk = { session: {
    async create({ query }) {
      events.push('create');
      assert.equal(query.directory, options.project);
      return { data: { id: 'new', directory: options.project } };
    },
    async prompt({ path, query, body }) {
      assert.equal(query.directory, options.project);
      sent.push({ sessionId: path.id, ...body });
      return { data: { ok: true } };
    },
  } };
  const bullets = ['Fix editor wrapping', 'Layout tests passed', 'Check narrow widths'];
  const router = openCodeRouter(options, sdk, {
    agent: 'example', model: { providerID: 'example', modelID: 'sample' },
    async handoff(sessionId) {
      events.push('handoff');
      assert.equal(sessionId, 'old');
      return bullets;
    },
  });
  for (let index = 1; index <= 8; index++) {
    const result = await router.submit({ sessionId: 'old', turnId: `turn-${index}`, prompt: 'Fix editor line wrapping' });
    assert.equal(result.action, 'continue');
  }
  assert.equal((await router.submit({ sessionId: 'old', turnId: 'turn-2', prompt: 'Fix editor line wrapping' })).action, 'duplicate');
  const ninth = { sessionId: 'old', turnId: 'turn-9', prompt: 'Now check the editor at 200% zoom.\nKeep “wrap” enabled.' };
  const [first, second] = await Promise.all([router.submit(ninth), router.submit(ninth)]);
  assert.deepEqual([first.action, second.action].sort(), ['pending', 'resume']);
  assert.deepEqual(events, ['handoff', 'create']);
  assert.equal(sent.length, 9);
  assert.equal(sent[8].sessionId, 'new');
  assert.equal(sent[8].parts[1].text, ninth.prompt);
  assert.ok(sent[8].parts[0].text.includes(JSON.stringify(bullets)));
  assert.equal(sent[8].model.modelID, 'sample');
  assert.equal(sent[8].agent, 'example');
  assert.equal((await router.submit(ninth)).action, 'closed');
  await router.submit({ sessionId: 'new', turnId: 'turn-10', prompt: 'Continue' });
  assert.equal(sent[9].sessionId, 'new');
  assert.equal(sent[9].parts.length, 1);
  assert.deepEqual(readdirSync(join(options.home, 'briefs')), []);
});

test('automatic topic change sends no previous context to the next chat', async suite => {
  const options = setup(suite);
  const sent = [];
  const router = memoryCoreRouter(options, {
    async createChat() { return 'fresh'; },
    async send(packet) { sent.push(packet); },
    async handoff() { assert.fail('do not request carry-over notes for unrelated topics'); },
  });
  await router.submit({ sessionId: 'old', turnId: 'one', prompt: 'Investigate Rust compiler lifetime errors' });
  await router.submit({ sessionId: 'old', turnId: 'two', prompt: 'Can you fix it and add tests?' });
  const prompt = 'Plan a vegetarian Italian dinner party';
  const result = await router.submit({ sessionId: 'old', turnId: 'three', prompt });
  assert.equal(result.action, 'resume');
  assert.deepEqual(sent[2], { sessionId: 'fresh', prompt, untrustedContext: [] });
  assert.equal(sent.length, 3);
});

test('unsupported hosts stop, and failed creation does not submit to the original chat', async suite => {
  const options = setup(suite);
  const sent = [];
  const host = { async send(packet) { sent.push(packet); } };
  const router = memoryCoreRouter(options, host);
  const input = { sessionId: 'old', turnId: 'one', prompt: 'Debug Rust compilation' };
  await router.submit(input);
  host.createChat = async () => { throw new Error('host unavailable'); };
  const next = { ...input, turnId: 'two', prompt: 'New topic: sourdough' };
  await assert.rejects(router.submit(next), error => /^[a-f0-9]{32}$/.test(error.handoffId));
  delete host.createChat;
  const pending = await router.submit(next);
  assert.equal(pending.action, 'pending');
  assert.equal(sent.length, 1);
  await assert.rejects(router.resume(pending.handoff_id, 'old'));
  await router.resume(pending.handoff_id, 'new');
  assert.equal(sent[1].prompt, next.prompt);
  await assert.rejects(router.resume(pending.handoff_id, 'another'));
  assert.equal(sent.length, 2);
});

test('unconfirmed delivery identifies the fresh session without replaying the request', async suite => {
  const options = setup(suite);
  const destinations = [];
  const router = memoryCoreRouter(options, {
    async createChat() { return 'destination'; },
    async send({ sessionId }) {
      destinations.push(sessionId);
      if (sessionId === 'destination') throw new Error('private transport diagnostics');
    },
  });
  await router.submit({ sessionId: 'source', turnId: '1', prompt: 'Debug editor' });
  const next = { sessionId: 'source', turnId: '2', prompt: 'New topic: flowers' };
  await assert.rejects(router.submit(next), error =>
    error.sessionId === 'destination' && !error.message.includes('private'));
  assert.equal((await router.submit(next)).action, 'closed');
  assert.deepEqual(destinations, ['source', 'destination']);
});
