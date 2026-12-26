#!/usr/bin/env node
import { readFile } from 'node:fs/promises';
import { main } from '../lib/fleet.mjs';

try {
  const release = await readFile(new URL('../release.json', import.meta.url), 'utf8').then(
    JSON.parse,
    () => null,
  );
  process.exitCode = await main(process.argv.slice(2), release);
} catch (error) {
  console.error(error.message);
  process.exitCode = 1;
}
