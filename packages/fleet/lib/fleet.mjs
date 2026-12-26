// Downloads one Fleet release's Windows programs, verifies them against the
// digests shipped in this package, and hands over to `fleetctl node`. All
// installation logic is in fleetctl; nothing here changes the machine.
import { createHash } from 'node:crypto';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { spawn } from 'node:child_process';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const REPOSITORY = 'https://github.com/Frogbyte-io/fleet-manager';
const MAX_BYTES = 128 * 1024 * 1024;

/** Release asset name -> the file name fleetctl expects beside it. */
export const ASSETS = {
  'fleetctl-windows-x86_64.exe': 'fleetctl.exe',
  'fleetd-windows-x86_64.exe': 'fleetd.exe',
  'fleetd-background-windows-x86_64.exe': 'fleetd-background.exe',
};

export const USAGE = `Usage:
  npx @frogbyte-io/fleet join http://<controller>:<port> [--name <name>] [--tag <tag>]...
  npx @frogbyte-io/fleet status
  npx @frogbyte-io/fleet uninstall`;

/** The fleetctl arguments for this command line; throws on a bad one. */
export function fleetctlArgs(argv) {
  const [command, ...rest] = argv;
  if (command === 'status' || command === 'uninstall') return ['node', command, ...rest];
  if (command !== 'join') throw new Error(USAGE);
  // Without a URL, fleetctl uses FLEET_URL or its config file.
  if (rest[0] === undefined || rest[0].startsWith('--')) return ['node', 'install', ...rest];
  const url = URL.canParse(rest[0]) ? new URL(rest[0]) : null;
  if (url?.protocol !== 'http:') {
    throw new Error(`the controller must be an http://<host>:<port> address, not ${rest[0]}`);
  }
  return ['--url', rest[0], 'node', 'install', ...rest.slice(1)];
}

/** Refuses a release description that does not name every program once. */
export function checkRelease(release) {
  if (!/^v\d+\.\d+\.\d+-[0-9a-f]{7}$/.test(release?.tag ?? '')) {
    throw new Error('this package names no release; it was not built for publishing');
  }
  for (const asset of Object.keys(ASSETS)) {
    if (!/^[0-9a-f]{64}$/.test(release.sha256?.[asset] ?? '')) {
      throw new Error(`this package has no digest for ${asset}`);
    }
  }
  return release;
}

async function download(url) {
  const response = await fetch(url, { signal: AbortSignal.timeout(300_000) });
  if (!response.ok) throw new Error(`${url} answered ${response.status}`);
  const chunks = [];
  let size = 0;
  for await (const chunk of response.body) {
    size += chunk.length;
    if (size > MAX_BYTES) throw new Error(`${url} is larger than expected`);
    chunks.push(chunk);
  }
  return Buffer.concat(chunks);
}

/** Downloads and verifies every program into `directory`. */
export async function fetchPrograms(release, directory, base = `${REPOSITORY}/releases/download`) {
  checkRelease(release);
  await Promise.all(
    Object.entries(ASSETS).map(async ([asset, file]) => {
      const bytes = await download(`${base}/${release.tag}/${asset}`);
      const digest = createHash('sha256').update(bytes).digest('hex');
      if (digest !== release.sha256[asset]) {
        throw new Error(`${asset} does not match its published checksum; nothing was run`);
      }
      await writeFile(join(directory, file), bytes, { mode: 0o755 });
    }),
  );
}

function runProgram(program, args) {
  return new Promise((resolve, reject) => {
    const child = spawn(program, args, { stdio: 'inherit', windowsHide: true });
    child.on('error', (error) =>
      reject(
        new Error(
          `Windows did not start fleetctl (${error.message}); Smart App Control or an antivirus may have blocked it`,
        ),
      ),
    );
    child.on('exit', (code) => resolve(code ?? 1));
  });
}

/** Runs one command line; answers the exit code. */
export async function main(argv, release, { platform = process.platform, arch = process.arch, base } = {}) {
  const args = fleetctlArgs(argv);
  if (platform !== 'win32' || arch !== 'x64') {
    throw new Error('this command sets up a Windows x64 machine; on Linux use `fleetctl machines join`');
  }
  const directory = await mkdtemp(join(tmpdir(), 'fleet-'));
  try {
    console.error(`fleet: downloading Fleet ${release?.tag ?? ''}`);
    await fetchPrograms(release, directory, base);
    return await runProgram(join(directory, 'fleetctl.exe'), args);
  } finally {
    await rm(directory, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
  }
}
