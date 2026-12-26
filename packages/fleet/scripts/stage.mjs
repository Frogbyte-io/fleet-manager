#!/usr/bin/env node
// Stages the publishable package for one release:
//
//   node packages/fleet/scripts/stage.mjs <tag> <SHA256SUMS> <version> <out-dir>
//
// It embeds the digests of that release and never publishes anything.
import { cp, mkdir, readFile, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { ASSETS, checkRelease } from '../lib/fleet.mjs';

const root = fileURLToPath(new URL('..', import.meta.url));

export async function stage(tag, sums, version, out) {
  const digests = Object.fromEntries(
    sums
      .split('\n')
      .map((line) => line.trim().split(/\s+\*?/))
      .filter(([digest, name]) => digest && name)
      .map(([digest, name]) => [name, digest]),
  );
  const release = checkRelease({
    tag,
    sha256: Object.fromEntries(Object.keys(ASSETS).map((asset) => [asset, digests[asset]])),
  });
  const manifest = JSON.parse(await readFile(join(root, 'package.json'), 'utf8'));
  delete manifest.private;
  delete manifest.scripts;
  manifest.version = version;
  await mkdir(out, { recursive: true });
  for (const entry of ['bin', 'lib', 'README.md']) {
    await cp(join(root, entry), join(out, entry), { recursive: true });
  }
  await writeFile(join(out, 'package.json'), `${JSON.stringify(manifest, null, 2)}\n`);
  await writeFile(join(out, 'release.json'), `${JSON.stringify(release, null, 2)}\n`);
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const [tag, sums, version, out] = process.argv.slice(2);
  if (!out) {
    console.error('usage: stage.mjs <tag> <SHA256SUMS> <version> <out-dir>');
    process.exit(2);
  }
  await stage(tag, await readFile(sums, 'utf8'), version, out);
}
