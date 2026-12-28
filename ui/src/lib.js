// Freeharbour UI — pure helpers (no DOM). Unit-tested in test/lib.test.mjs.

export function escapeHtml(s) {
  return String(s ?? '')
    .replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;').replaceAll("'", '&#39;');
}

const SAFE_URL = /^(https?:\/\/|mailto:|#|\/)/i;

/** Minimal, safe markdown: HTML is escaped FIRST, then a small subset is
 *  rendered — headings, bold, italic, inline/fenced code, lists, links,
 *  blockquotes, hr, paragraphs. Raw HTML in a card can never inject markup. */
export function renderMarkdown(md) {
  const src = String(md ?? '').replace(/\r\n?/g, '\n');
  const blocks = [];
  // Pull fenced code out before escaping/inline processing.
  const noFences = src.replace(/```[^\n]*\n([\s\S]*?)(?:```|$)/g, (_, code) => {
    blocks.push(`<pre><code>${escapeHtml(code.replace(/\n$/, ''))}</code></pre>`);
    return `\u0000${blocks.length - 1}\u0000`;
  });

  const inline = (line) => {
    let out = escapeHtml(line);
    // Inline code first; its content stays literal (already escaped).
    const codes = [];
    out = out.replace(/`([^`]+)`/g, (_, c) => { codes.push(`<code>${c}</code>`); return `\u0001${codes.length - 1}\u0001`; });
    out = out.replace(/\[([^\]]+)\]\(([^)\s]+)\)/g, (m, text, url) =>
      SAFE_URL.test(url) ? `<a href="${url}" rel="noopener noreferrer">${text}</a>` : text);
    out = out.replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>');
    out = out.replace(/(^|[^*])\*([^*\n]+)\*/g, '$1<em>$2</em>');
    out = out.replace(/\u0001(\d+)\u0001/g, (_, i) => codes[Number(i)]);
    return out;
  };

  const html = [];
  let list = null; // 'ul' | 'ol'
  const closeList = () => { if (list) { html.push(`</${list}>`); list = null; } };
  for (const raw of noFences.split('\n')) {
    const line = raw.trimEnd();
    const fence = line.trim().match(/^\u0000(\d+)\u0000$/);
    if (fence) { closeList(); html.push(blocks[Number(fence[1])]); continue; }
    if (!line.trim()) { closeList(); continue; }
    const h = line.match(/^(#{1,6})\s+(.*)$/);
    if (h) { closeList(); const n = h[1].length; html.push(`<h${n}>${inline(h[2])}</h${n}>`); continue; }
    if (/^\s*(-{3,}|\*{3,})\s*$/.test(line)) { closeList(); html.push('<hr>'); continue; }
    const ul = line.match(/^\s*[-*]\s+(.*)$/);
    const ol = line.match(/^\s*\d+[.)]\s+(.*)$/);
    if (ul || ol) {
      const want = ul ? 'ul' : 'ol';
      if (list !== want) { closeList(); html.push(`<${want}>`); list = want; }
      html.push(`<li>${inline((ul || ol)[1])}</li>`); continue;
    }
    closeList();
    const q = line.match(/^>\s?(.*)$/);
    if (q) { html.push(`<blockquote>${inline(q[1])}</blockquote>`); continue; }
    html.push(`<p>${inline(line.trim())}</p>`);
  }
  closeList();
  return html.join('\n');
}

export function formatSize(bytes) {
  const n = Number(bytes) || 0;
  if (n < 1024) return `${n} B`;
  const units = ['KB', 'MB', 'GB', 'TB', 'PB'];
  let v = n / 1024, i = 0;
  while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
  return `${v >= 100 ? v.toFixed(0) : v >= 10 ? v.toFixed(1) : v.toFixed(2)} ${units[i]}`;
}

export function formatDate(unix) {
  const n = Number(unix);
  if (!n) return 'unknown date';
  return new Date(n * 1000).toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' });
}

export function totalSize(listing) {
  return (listing?.manifest?.files ?? []).reduce((a, f) => a + (Number(f.size) || 0), 0);
}
export function updatedUnix(listing) {
  return Number(listing?.updated_unix ?? listing?.manifest?.created_unix ?? 0);
}

/** Normalise RegistryState {listings:{id:Listing}} (or a bare array) to an array. */
export function listingsFromRegistry(data) {
  if (Array.isArray(data)) return data.filter(Boolean);
  if (data && typeof data.listings === 'object' && data.listings) return Object.values(data.listings).filter(Boolean);
  return [];
}

export function matchesSearch(listing, query) {
  const q = String(query ?? '').trim().toLowerCase();
  if (!q) return true;
  const card = listing.card ?? listing.manifest?.card ?? {};
  const hay = [listing.repo_id, listing.slug, listing.owner_id, listing.kind,
    card.licence, card.pipeline_tag, card.base_model,
    ...(card.tags ?? []), ...(card.language ?? [])]
    .filter(Boolean).join(' ').toLowerCase();
  return q.split(/\s+/).every((tok) => hay.includes(tok));
}

/** filters: {query, kind, licence, pipeline, sort: 'recent'|'name'|'size'} */
export function filterListings(listings, filters = {}) {
  const { query = '', kind = 'all', licence = 'all', pipeline = 'all', sort = 'recent' } = filters;
  const out = (listings ?? []).filter((l) => {
    const card = l.card ?? l.manifest?.card ?? {};
    if (kind !== 'all' && l.kind !== kind) return false;
    if (licence !== 'all' && card.licence !== licence) return false;
    if (pipeline !== 'all' && (card.pipeline_tag ?? '') !== pipeline) return false;
    return matchesSearch(l, query);
  });
  const by = {
    recent: (a, b) => updatedUnix(b) - updatedUnix(a),
    name: (a, b) => String(a.slug).localeCompare(String(b.slug)),
    size: (a, b) => totalSize(b) - totalSize(a),
  };
  return out.sort(by[sort] ?? by.recent);
}

export function facetValues(listings, pick) {
  return [...new Set((listings ?? []).map(pick).filter(Boolean))].sort((a, b) => String(a).localeCompare(String(b)));
}

/** Download URL for a file: prefer an https locator, else the CLI blob route.
 *  Locator JSON uses `ref_` (Rust field name); tolerate `ref` too. */
export function downloadUrl(file, blobBase = '') {
  const https = (file?.locators ?? []).find((l) => l && (l.kind === 'https' || l.type === 'https'));
  const ref = https?.ref_ ?? https?.ref;
  if (ref && /^https:\/\//i.test(ref)) return ref;
  return `${blobBase}/blobs/${file?.sha256 ?? ''}`;
}
export function blobUrl(file, blobBase = '') { return `${blobBase}/blobs/${file?.sha256 ?? ''}`; }
export function shortHash(h, n = 12) { return String(h ?? '').slice(0, n); }
export function pullCommand(listing) { return `freeharbour pull ${listing?.repo_id ?? ''}`; }
