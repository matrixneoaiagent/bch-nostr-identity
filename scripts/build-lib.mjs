#!/usr/bin/env node
/** Build the reusable ESM library (dependencies left external). */
import { build } from 'esbuild';
import { join } from 'node:path';

const root = new URL('..', import.meta.url).pathname;

await build({
  entryPoints: [join(root, 'src/core/index.js')],
  bundle: true,
  format: 'esm',
  platform: 'neutral',
  target: ['es2022'],
  packages: 'external',
  outfile: join(root, 'dist/lib/bch-nostr-identity.mjs'),
  logLevel: 'info',
  legalComments: 'none',
});

console.log('Built dist/lib/bch-nostr-identity.mjs');
