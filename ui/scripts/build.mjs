#!/usr/bin/env node
// Zero-dependency "build": validate sources and copy the static site to dist/.
// Fails if any CDN/external asset reference sneaks in (Freenet gateway CSP
// blocks them — everything must be vendored/local).
import { cp, mkdir, readFile, rm, stat } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { join } from 'node:path';

const root = fileURLToPath(new URL('..', import.meta.url));
const dist = join(root, 'dist');
const FILES = ['index.html', 'styles.css', 'seed.json', 'src/app.js', 'src/lib.js', 'src/freenet.js',
  'src/publish.js', 'src/social.js', 'src/curator.js', 'src/dataset.js', 'src/space-demo.js'];

for (const f of FILES) {
  const text = await readFile(join(root, f), 'utf8');
  if (f.endsWith('.json')) JSON.parse(text); // must be valid JSON
  // External assets: src=/href=/url() pointing at http(s). Plain links in
  // markdown/seed data and the localhost CLI fallback are not assets.
  const bad = text.match(/(?:src|href)\s*=\s*["']https?:\/\/(?!127\.0\.0\.1|localhost)[^"']+|url\(\s*["']?https?:\/\//gi);
  if (bad) { console.error(`build: external asset reference in ${f}: ${bad.join(', ')}`); process.exit(1); }
}
// Syntax-check the JS modules.
const { execFileSync } = await import('node:child_process');
for (const f of FILES.filter((f) => f.endsWith('.js'))) {
  execFileSync(process.execPath, ['--check', join(root, f)], { stdio: 'inherit' });
}

await rm(dist, { recursive: true, force: true });
await mkdir(join(dist, 'src'), { recursive: true });
for (const f of FILES) await cp(join(root, f), join(dist, f));
const sizes = await Promise.all(FILES.map(async (f) => `${f} ${(await stat(join(dist, f))).size}B`));
console.log(`build ok → dist/ (${sizes.join(', ')})`);
