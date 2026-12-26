import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { createServer } from 'node:http';
import { mkdtemp, readFile, readdir, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { ASSETS, checkRelease, fetchPrograms, fleetctlArgs, main } from '../lib/fleet.mjs';
import { stage } from '../scripts/stage.mjs';

const TAG = 'v0.1.0-abcdef0';
const digest = (text) => createHash('sha256').update(text).digest('hex');
const release = {
  tag: TAG,
  sha256: Object.fromEntries(Object.keys(ASSETS).map((asset) => [asset, digest(asset)])),
};

async function serve(t, body) {
  const server = createServer((request, response) => {
    response.end(body(request.url.split('/').pop()));
  }).listen(0, '127.0.0.1');
  await new Promise((resolve) => server.once('listening', resolve));
  t.after(() => server.close());
  const directory = await mkdtemp(join(tmpdir(), 'fleet-test-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  return { base: `http://127.0.0.1:${server.address().port}`, directory };
}

test('command lines map to fleetctl node', () => {
  assert.deepEqual(fleetctlArgs(['join', 'http://bergen:18080', '--name', 'pc']), [
    '--url', 'http://bergen:18080', 'node', 'install', '--name', 'pc',
  ]);
  assert.deepEqual(fleetctlArgs(['join']), ['node', 'install']);
  assert.deepEqual(fleetctlArgs(['status']), ['node', 'status']);
  for (const bad of [[], ['format'], ['join', 'bergen'], ['join', 'https://bergen']]) {
    assert.throws(() => fleetctlArgs(bad), `${bad}`);
  }
});

test('verified programs are placed under the names fleetctl expects', async (t) => {
  const { base, directory } = await serve(t, (asset) => asset);
  await fetchPrograms(release, directory, base);
  assert.deepEqual((await readdir(directory)).sort(), Object.values(ASSETS).sort());
});

test('a program that does not match its digest is refused', async (t) => {
  const { base, directory } = await serve(t, (asset) => (asset.startsWith('fleetd-w') ? 'evil' : asset));
  await assert.rejects(fetchPrograms(release, directory, base), /does not match/);
  assert.ok(!(await readdir(directory)).includes('fleetd.exe'));
});

test('an unstaged package and another platform refuse before downloading', async () => {
  assert.throws(() => checkRelease(null), /names no release/);
  assert.throws(() => checkRelease({ tag: TAG, sha256: {} }), /no digest/);
  await assert.rejects(main(['status'], release, { platform: 'linux', base: 'http://127.0.0.1:1' }), /Windows x64/);
});

test('staging embeds the digests and drops the private flag', async (t) => {
  const { directory } = await serve(t, () => '');
  const sums = Object.keys(ASSETS).map((asset) => `${digest(asset)}  ${asset}`).join('\n');
  await stage(TAG, sums, '0.1.0', directory);
  const manifest = JSON.parse(await readFile(join(directory, 'package.json'), 'utf8'));
  assert.equal(manifest.private, undefined);
  assert.equal(manifest.version, '0.1.0');
  assert.deepEqual(JSON.parse(await readFile(join(directory, 'release.json'), 'utf8')), release);
  await assert.rejects(stage(TAG, 'no sums', '0.1.0', directory), /no digest/);
});
