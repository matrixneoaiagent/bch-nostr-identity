#!/usr/bin/env node
/**
 * Bundle the static web app into dist/. No backend, no CDN, no inline script.
 *
 *   node scripts/build.mjs
 */
import { cp, mkdir, readFile, writeFile, access } from 'node:fs/promises';
import { constants } from 'node:fs';
import { build } from 'esbuild';
import { join } from 'node:path';

const root = new URL('..', import.meta.url).pathname;
const dist = join(root, 'dist');

await mkdir(dist, { recursive: true });

await build({
  entryPoints: [join(root, 'src/web/app.js')],
  bundle: true,
  format: 'esm',
  platform: 'browser',
  target: ['es2022'],
  outfile: join(dist, 'bundle.js'),
  minify: false,
  sourcemap: false,
  legalComments: 'none',
  logLevel: 'info',
  define: {
    'process.env.NODE_ENV': '"production"',
  },
});

await cp(join(root, 'src/web/index.html'), join(dist, 'index.html'));
await cp(join(root, 'src/web/styles.css'), join(dist, 'styles.css'));
await cp(join(root, 'src/web/favicon.svg'), join(dist, 'favicon.svg'));

const demoPath = join(root, 'fixtures/demo-event.json');
try {
  await access(demoPath, constants.R_OK);
  await cp(demoPath, join(dist, 'demo-event.json'));
  console.log('Copied fixtures/demo-event.json to dist/');
} catch {
  console.warn('No fixtures/demo-event.json yet; the demo button will report a missing file.');
}

// A build stamp helps distinguish screenshots from different revisions.
const pkg = JSON.parse(await readFile(join(root, 'package.json'), 'utf8'));
await writeFile(join(dist, 'build.json'), `${JSON.stringify({
  name: pkg.name,
  version: pkg.version,
  builtAt: new Date().toISOString(),
}, null, 2)}\n`);

console.log(`Built ${dist}`);
