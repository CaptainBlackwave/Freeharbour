#!/usr/bin/env node
// Zero-dependency static server (node stdlib only).
// Serves ui/ on PORT (default 5173) and proxies /registry.json + /blobs/*
// to the Freeharbour CLI on 127.0.0.1:8787 when it is running; otherwise
// returns 502 so the UI falls back to seed.json demo data.
import { createServer } from 'node:http';
import { readFile, stat } from 'node:fs/promises';
import { extname, join, normalize } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('..', import.meta.url));
const port = Number(process.env.PORT || 5173);
const cli = process.env.FREEHARBOUR_CLI || 'http://127.0.0.1:8787';
const MIME = { '.html': 'text/html; charset=utf-8', '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8', '.mjs': 'text/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8', '.svg': 'image/svg+xml',
  '.png': 'image/png', '.ico': 'image/x-icon', '.md': 'text/markdown; charset=utf-8' };

async function proxy(req, res) {
  try {
    // Forward method + body so POST /api/publish and /api/social/* reach the CLI.
    const hasBody = !['GET', 'HEAD'].includes(req.method);
    const chunks = [];
    if (hasBody) for await (const chunk of req) chunks.push(chunk);
    const upstream = await fetch(`${cli}${req.url}`, {
      method: req.method,
      headers: hasBody ? { 'content-type': req.headers['content-type'] || 'application/json' } : undefined,
      body: hasBody ? Buffer.concat(chunks) : undefined,
      signal: AbortSignal.timeout(5000),
    });
    const body = Buffer.from(await upstream.arrayBuffer());
    res.writeHead(upstream.status, {
      'content-type': upstream.headers.get('content-type') || 'application/octet-stream',
      'content-length': body.length,
    });
    res.end(body);
  } catch {
    const body = JSON.stringify({ error: 'CLI registry unreachable', cli });
    res.writeHead(502, { 'content-type': 'application/json', 'content-length': Buffer.byteLength(body) });
    res.end(body);
  }
}

const server = createServer(async (req, res) => {
  const url = new URL(req.url, 'http://localhost');
  if (url.pathname === '/registry.json' || url.pathname.startsWith('/blobs/')
      || url.pathname.startsWith('/api/')) return proxy(req, res);
  let path = decodeURIComponent(url.pathname);
  if (path === '/') path = '/index.html';
  const file = normalize(join(root, path));
  if (!file.startsWith(root)) { res.writeHead(403); return res.end('forbidden'); }
  try {
    const info = await stat(file);
    if (!info.isFile()) throw new Error('not a file');
    const body = await readFile(file);
    res.writeHead(200, { 'content-type': MIME[extname(file)] || 'application/octet-stream',
      'content-length': body.length, 'cache-control': 'no-cache' });
    res.end(req.method === 'HEAD' ? undefined : body);
  } catch {
    res.writeHead(404, { 'content-type': 'text/plain' });
    res.end('not found');
  }
});

server.listen(port, () => console.log(`Freeharbour UI at http://127.0.0.1:${port}/ (proxying registry to ${cli})`));
