import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import {
  escapeHtml, renderMarkdown, formatSize, listingsFromRegistry,
  filterListings, downloadUrl, pullCommand,
} from '../src/lib.js';

const seed = JSON.parse(readFileSync(new URL('../seed.json', import.meta.url), 'utf8'));
const listings = listingsFromRegistry(seed);

test('seed.json has 6 listings in RegistryState shape', () => {
  assert.equal(listings.length, 6);
  for (const l of listings) {
    assert.match(l.repo_id, /^[0-9a-f]{16}\/.+/);
    assert.ok(['model', 'dataset', 'space'].includes(l.kind));
    assert.ok(l.card.licence && Array.isArray(l.manifest.files) && l.manifest.files.length > 0);
    for (const f of l.manifest.files) assert.match(f.sha256, /^[0-9a-f]{64}$/);
  }
});

test('search filter matches slug, tags and owner; ANDs tokens', () => {
  assert.equal(filterListings(listings, { query: 'harbour-7b' }).length, 1);
  assert.ok(filterListings(listings, { query: 'gguf' }).length >= 1);
  assert.equal(filterListings(listings, { query: 'harbour nonexistenttoken' }).length, 0);
  assert.equal(filterListings(listings, { query: '' }).length, 6);
});

test('kind / licence / pipeline filters and sorts', () => {
  assert.equal(filterListings(listings, { kind: 'dataset' }).length, 2);
  assert.ok(filterListings(listings, { licence: 'apache-2.0' }).every((l) => l.card.licence === 'apache-2.0'));
  assert.ok(filterListings(listings, { pipeline: 'text-generation' }).length >= 1);
  const byName = filterListings(listings, { sort: 'name' }).map((l) => l.slug);
  assert.deepEqual(byName, [...byName].sort());
  const bySize = filterListings(listings, { sort: 'size' });
  const sizes = bySize.map((l) => l.manifest.files.reduce((a, f) => a + f.size, 0));
  assert.deepEqual(sizes, [...sizes].sort((a, b) => b - a));
  const recent = filterListings(listings, { sort: 'recent' }).map((l) => l.updated_unix);
  assert.deepEqual(recent, [...recent].sort((a, b) => b - a));
});

test('markdown escapes raw HTML (no injection)', () => {
  const html = renderMarkdown('# Hi <script>alert(1)</script>\n\n<img src=x onerror=alert(1)>');
  assert.ok(!html.includes('<script>') && !html.includes('<img'));
  assert.ok(html.includes('&lt;script&gt;') && html.includes('<h1>'));
  assert.equal(escapeHtml('<a href="x">'), '&lt;a href=&quot;x&quot;&gt;');
});

test('markdown renders headings, bold, code, lists, safe links only', () => {
  const html = renderMarkdown('## Title\n\nSome **bold** and `code` and [ok](https://example.org) and [bad](javascript:alert(1))\n\n- one\n- two\n\n```\n<b>literal</b>\n```');
  assert.ok(html.includes('<h2>Title</h2>'));
  assert.ok(html.includes('<strong>bold</strong>') && html.includes('<code>code</code>'));
  assert.ok(html.includes('<a href="https://example.org"'));
  assert.ok(!html.includes('javascript:'));
  assert.ok(html.includes('<ul>') && html.includes('<li>one</li>'));
  assert.ok(html.includes('<pre><code>&lt;b&gt;literal&lt;/b&gt;</code></pre>'));
});

test('formatSize', () => {
  assert.equal(formatSize(0), '0 B');
  assert.equal(formatSize(512), '512 B');
  assert.equal(formatSize(1024), '1.00 KB');
  assert.equal(formatSize(1536), '1.50 KB');
  assert.equal(formatSize(5 * 1024 ** 3), '5.00 GB');
});

test('downloadUrl prefers https locator, else blob route; pull command', () => {
  const withHttps = { sha256: 'a'.repeat(64), locators: [{ type: 'https', ref_: 'https://example.org/x.gguf' }] };
  assert.equal(downloadUrl(withHttps), 'https://example.org/x.gguf');
  assert.equal(downloadUrl({ sha256: 'b'.repeat(64), locators: [] }), `/blobs/${'b'.repeat(64)}`);
  assert.equal(pullCommand(listings[0]), `freeharbour pull ${listings[0].repo_id}`);
});
