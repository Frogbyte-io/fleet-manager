// End to end on Windows, with the real programs and a mock controller:
//
//   node packages/fleet/test/windows-e2e.mjs <dir with the three .exe files>
//
// Proves the whole local path (download, digests, protected state, enrollment
// over standard input, the logon entry, the background program, update and
// uninstall). The gateway itself is covered by the controller's Linux tests,
// so the mock reports `connected` once the node presents its credential.
import assert from 'node:assert/strict';
import { execFile, execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { join } from 'node:path';
import { promisify } from 'node:util';
import { ASSETS, main } from '../lib/fleet.mjs';

const programs = process.argv[2];
const tag = 'v0.1.0-abcdef0';
const bytes = Object.fromEntries(
  Object.entries(ASSETS).map(([asset, file]) => [asset, readFileSync(join(programs, file))]),
);
const release = {
  tag,
  sha256: Object.fromEntries(
    Object.entries(bytes).map(([asset, body]) => [asset, createHash('sha256').update(body).digest('hex')]),
  ),
};

const seen = { registered: 0, enrolled: 0, challenges: 0, revoked: 0, inventories: 0, os: null };
const server = createServer(async (request, response) => {
  let text = '';
  for await (const chunk of request) text += chunk;
  const route = `${request.method} ${request.url}`;
  const answer = (status, data) => {
    const body = JSON.stringify(status < 300 ? { data } : { code: 'refused', message: 'mock' });
    // As the controller answers; fleetd's client does not read chunks.
    response.writeHead(status, {
      'content-type': 'application/json',
      'content-length': Buffer.byteLength(body),
      connection: 'close',
    });
    response.end(body);
  };
  const asset = request.url.split('/').pop();
  if (bytes[asset]) return response.end(bytes[asset]);
  if (route === 'POST /api/v1/machines/node') {
    seen.registered += 1;
    return answer(201, { id: 'm-1' });
  }
  if (route === 'POST /api/v1/machines/m-1/node/enrollments') return answer(201, { token: 'one-time' });
  if (route === 'POST /api/node/v1/enroll') {
    const body = JSON.parse(text);
    assert.equal(body.token, 'one-time');
    seen.enrolled += 1;
    seen.os = body.os;
    return answer(201, { machineId: 'm-1', credential: 'credential' });
  }
  if (route === 'POST /api/node/v1/challenge') {
    seen.challenges += 1;
    return answer(401);
  }
  if (route === 'POST /api/v1/machines/m-1/node/revoke') {
    seen.revoked += 1;
    return answer(200, {});
  }
  if (route === 'GET /api/v1/machines/m-1/node') {
    return answer(200, { identity: seen.enrolled ? { status: 'active' } : null });
  }
  if (route === 'GET /api/v1/machines/m-1') {
    return answer(200, { machineStatus: seen.challenges ? 'connected' : 'offline' });
  }
  if (route === 'POST /api/v1/operations') {
    assert.deepEqual(JSON.parse(text), {
      kind: 'node.inventory',
      payloadJson: '{"machineId":"m-1"}',
    });
    seen.inventories += 1;
    return answer(201, { id: 'op-1' });
  }
  if (route === 'GET /api/v1/operations/op-1') return answer(200, { state: 'succeeded' });
  return answer(404);
}).listen(0, '127.0.0.1');
await new Promise((resolve) => server.once('listening', resolve));
const base = `http://127.0.0.1:${server.address().port}`;
const fleet = (...argv) => main(argv, release, { base });

const state = join(process.env.LOCALAPPDATA, 'fleet', 'node');
const runKey = ['query', 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run', '/v', 'Fleet'];

// The user's PATH as stored: its type and its unexpanded text.
const userPath = () => {
  try {
    const text = execFileSync('reg', ['query', 'HKCU\\Environment', '/v', 'Path'], { encoding: 'utf8', stdio: 'pipe' });
    return /Path\s+(REG_\w+)\s+(.*)/.exec(text).slice(1).map((part) => part.trim());
  } catch {
    return null;
  }
};
if (process.env.CI) {
  // A value the edit must not expand, on a machine that is thrown away.
  const value = 'C:\\Tools;%USERPROFILE%\\own bin';
  execFileSync('reg', ['add', 'HKCU\\Environment', '/v', 'Path', '/t', 'REG_EXPAND_SZ', '/d', value, '/f']);
  assert.deepEqual(userPath(), ['REG_EXPAND_SZ', value]);
}
const pathBefore = userPath();
const bin = join(process.env.LOCALAPPDATA, 'fleet', 'bin');
const pathJoined = pathBefore ? [pathBefore[0], `${pathBefore[1].replace(/;+$/, '')};${bin}`] : ['REG_EXPAND_SZ', bin];

assert.equal(await fleet('join', base, '--name', 'ci'), 0);
assert.deepEqual(userPath(), pathJoined);
assert.deepEqual([seen.registered, seen.enrolled, seen.inventories, seen.os], [1, 1, 1, 'windows']);
assert.match(execFileSync('reg', runKey, { encoding: 'utf8' }), /fleetd-background\.exe/);
// Protected: nothing inherited, and exactly the user, SYSTEM, Administrators.
const acl = execFileSync('icacls', [state], { encoding: 'utf8' });
assert.equal(acl.match(/\(OI\)\(CI\)\(F\)/g)?.length, 3, acl);
assert.ok(!acl.includes('(I)'), acl);
const key = readFileSync(join(state, 'node.key'), 'utf8');

assert.equal(await fleet('--help').catch(() => 'usage'), 'usage');
assert.equal(await fleet('status'), 0);
// What the fleet skill runs first, with the installed program.
const plain = await promisify(execFile)(join(bin, 'fleetctl.exe'), ['--output', 'json', 'status'], {
  env: { ...process.env, FLEET_URL: base },
});
const local = JSON.parse(plain.stdout);
assert.deepEqual([local.route, local.status.running, local.status.connected], ['local', true, true]);

// Again: updated while running, same identity, the program is back.
const before = seen.challenges;
assert.equal(await fleet('join', base), 0);
assert.deepEqual([seen.registered, seen.enrolled], [1, 1]);
assert.deepEqual(userPath(), pathJoined, 'a second join adds nothing');
assert.equal(readFileSync(join(state, 'node.key'), 'utf8'), key);
const deadline = Date.now() + 30_000;
while (seen.challenges <= before && Date.now() < deadline) await new Promise((r) => setTimeout(r, 200));
assert.ok(seen.challenges > before, 'the node did not come back after the update');

assert.equal(await fleet('uninstall'), 0);
assert.equal(seen.revoked, 1);
assert.ok(!existsSync(state));
assert.deepEqual(userPath(), pathBefore && [pathBefore[0], pathBefore[1].replace(/;+$/, '')]);
assert.throws(() => execFileSync('reg', runKey, { stdio: 'pipe' }));
const tasks = execFileSync('tasklist', { encoding: 'utf8' });
assert.ok(!/fleetd/i.test(tasks), 'a fleetd process is still running');
server.close();
console.log('windows end to end: ok');
