// Publish flow — pure draft validation / payload building / transport.
// No DOM. The owner identity is never typed into the form: signing would happen
// in the Freenet delegate or CLI (browser publish is not wired yet; see
// freenet.js signAndPublish), which derives owner_id
// from the signing key. This module only composes an unsigned draft.

export const PUBLISH_KINDS = ['model', 'dataset', 'space'];
export const PUBLISH_ENDPOINTS = ['/api/publish', 'http://127.0.0.1:8787/api/publish'];

const SLUG_RE = /^[a-z0-9][a-z0-9._-]{1,63}$/;
const SHA256_RE = /^[0-9a-f]{64}$/i;

/** "a, b  c" -> ['a','b','c'] (deduped, lowercased, capped). */
export function parseList(value, max = 12) {
  const items = (Array.isArray(value) ? value : String(value ?? '').split(/[\s,]+/))
    .map((s) => String(s).trim().toLowerCase()).filter(Boolean);
  return [...new Set(items)].slice(0, max);
}

/** One file per line: `path | size_bytes | sha256 | https://locator (optional)`. */
export function parseFileLines(text) {
  const files = []; const errors = [];
  String(text ?? '').split(/\r?\n/).map((l) => l.trim()).filter(Boolean).forEach((line, i) => {
    const [path = '', size = '', sha256 = '', locator = ''] = line.split('|').map((s) => s.trim());
    const where = `file line ${i + 1}`;
    if (!path || path.includes('..') || path.startsWith('/')) errors.push(`${where}: path must be relative and contain no ".."`);
    const sizeNum = Number(size);
    if (!Number.isInteger(sizeNum) || sizeNum < 0) errors.push(`${where}: size must be a non-negative integer (bytes)`);
    if (!SHA256_RE.test(sha256)) errors.push(`${where}: sha256 must be 64 hex characters`);
    if (locator && !/^https:\/\//i.test(locator)) errors.push(`${where}: locator must be an https:// URL`);
    if (path && Number.isInteger(sizeNum) && sizeNum >= 0 && SHA256_RE.test(sha256)
        && (!locator || /^https:\/\//i.test(locator))) {
      files.push({
        path, size: sizeNum, sha256: sha256.toLowerCase(),
        locators: locator ? [{ kind: 'https', ref_: locator }] : [],
      });
    }
  });
  return { files, errors };
}

/** Validate + normalise form input. Returns { ok, errors: string[], draft }. */
export function validatePublishDraft(input = {}) {
  const errors = [];
  const kind = String(input.kind ?? 'model').trim().toLowerCase();
  const slug = String(input.slug ?? '').trim().toLowerCase();
  const licence = String(input.licence ?? '').trim().toLowerCase();
  const pipelineTag = String(input.pipeline_tag ?? '').trim().toLowerCase();
  const cardMarkdown = String(input.card_markdown ?? '').trim();
  const message = String(input.message ?? '').trim().slice(0, 200);

  if (!PUBLISH_KINDS.includes(kind)) errors.push(`kind must be one of ${PUBLISH_KINDS.join(', ')}`);
  if (!SLUG_RE.test(slug) || slug.includes('..')) {
    errors.push('slug must be 2–64 chars: lowercase letters, digits, ".", "_" or "-", starting alphanumeric');
  }
  if (!licence) errors.push('licence is required (e.g. apache-2.0, mit, cc-by-4.0)');
  if (cardMarkdown.length > 20000) errors.push('card markdown is too long (20,000 chars max)');

  let files = [];
  if (typeof input.files === 'string') {
    const parsed = parseFileLines(input.files);
    files = parsed.files; errors.push(...parsed.errors);
  } else if (Array.isArray(input.files)) {
    files = input.files;
    for (const f of files) if (!SHA256_RE.test(f?.sha256 ?? '')) errors.push(`file ${f?.path ?? '?'}: bad sha256`);
  }
  if (!files.length && !errors.some((e) => e.startsWith('file'))) {
    errors.push('add at least one file (path | size | sha256 | optional https locator)');
  }

  const draft = {
    kind, slug,
    card: {
      licence,
      pipeline_tag: pipelineTag || null,
      base_model: String(input.base_model ?? '').trim() || null,
      tags: parseList(input.tags),
      language: parseList(input.language, 8),
    },
    card_markdown: cardMarkdown,
    message: message || 'Initial publish',
    files,
  };
  return { ok: errors.length === 0, errors, draft };
}

/** Unsigned payload handed to the delegate / CLI proxy for signing. */
export function buildPublishPayload(draft, nowUnix = Math.floor(Date.now() / 1000)) {
  return {
    type: 'freeharbour.publish',
    version: 1,
    sign_via: 'delegate', // delegate/CLI derives owner_id + signature; never sent from the page
    created_unix: nowUnix,
    listing: {
      kind: draft.kind,
      slug: draft.slug,
      card: draft.card,
      manifest: {
        message: draft.message,
        created_unix: nowUnix,
        card_markdown: draft.card_markdown,
        files: draft.files,
      },
    },
  };
}

export function publishCliCommand(draft) {
  // The real CLI publishes a directory of files; there is no
  // `freeharbour publish --draft` command. The downloaded draft JSON is a
  // record of the form, not CLI input.
  return `freeharbour push <dir-with-your-files> --slug ${draft?.slug ?? '<slug>'} --kind ${draft?.kind ?? 'model'} --licence ${draft?.card?.licence ?? '<licence>'}`;
}

/**
 * Try each endpoint (same-origin CLI proxy first, then the CLI directly).
 * Never throws: offline is a normal outcome the UI reports gracefully.
 * fetchFn is injectable for tests.
 */
export async function attemptPublish(payload, { fetchFn = globalThis.fetch, endpoints = PUBLISH_ENDPOINTS, timeoutMs = 5000 } = {}) {
  const attempts = [];
  if (typeof fetchFn !== 'function') return { ok: false, offline: true, attempts: ['no fetch available'] };
  for (const url of endpoints) {
    try {
      const ctl = typeof AbortController !== 'undefined' ? new AbortController() : null;
      const timer = ctl ? setTimeout(() => ctl.abort(), timeoutMs) : null;
      let res;
      try {
        res = await fetchFn(url, {
          method: 'POST',
          headers: { 'content-type': 'application/json', accept: 'application/json' },
          body: JSON.stringify(payload),
          ...(ctl ? { signal: ctl.signal } : {}),
        });
      } finally { if (timer) clearTimeout(timer); }
      let body = null;
      try { body = await res.json(); } catch { /* non-JSON response is fine */ }
      if (res.ok) return { ok: true, offline: false, endpoint: url, response: body, attempts };
      attempts.push(`${url} → HTTP ${res.status}${body?.error ? `: ${body.error}` : ''}`);
      // A 4xx from a live endpoint is a real rejection, not "offline" — stop.
      if (res.status >= 400 && res.status < 500 && res.status !== 404) {
        return { ok: false, offline: false, endpoint: url, response: body, attempts };
      }
    } catch (e) {
      attempts.push(`${url} → ${e?.name === 'AbortError' ? 'timed out' : 'unreachable'}`);
    }
  }
  return { ok: false, offline: true, attempts };
}
