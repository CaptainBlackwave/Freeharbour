import {
  escapeHtml, renderMarkdown, formatSize, formatDate, totalSize, updatedUnix,
  listingsFromRegistry, filterListings, facetValues, downloadUrl, blobUrl,
  shortHash, pullCommand,
} from './lib.js';
import { FreenetClient } from './freenet.js';

const $ = (id) => document.getElementById(id);
const state = { listings: [], source: 'loading', filters: { query: '', kind: 'all', licence: 'all', pipeline: 'all', sort: 'recent' } };

const KIND_ICON = {
  model: '<svg viewBox="0 0 24 24" width="15" height="15" aria-hidden="true"><path d="M12 3 4 7v10l8 4 8-4V7zM4 7l8 4 8-4M12 11v10" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linejoin="round"/></svg>',
  dataset: '<svg viewBox="0 0 24 24" width="15" height="15" aria-hidden="true"><ellipse cx="12" cy="5.5" rx="7.5" ry="2.8" fill="none" stroke="currentColor" stroke-width="1.8"/><path d="M4.5 5.5v13c0 1.6 3.4 2.8 7.5 2.8s7.5-1.2 7.5-2.8v-13M4.5 12c0 1.6 3.4 2.8 7.5 2.8s7.5-1.2 7.5-2.8" fill="none" stroke="currentColor" stroke-width="1.8"/></svg>',
  space: '<svg viewBox="0 0 24 24" width="15" height="15" aria-hidden="true"><path d="M12 3c3 2.2 4.5 6 4.5 10L12 21l-4.5-8C7.5 9 9 5.2 12 3zM12 21c-2 0-4.5.5-6.5 2M12 21c2 0 4.5.5 6.5 2" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/><circle cx="12" cy="10" r="2.2" fill="none" stroke="currentColor" stroke-width="1.8"/></svg>',
};

async function fetchJson(url, timeoutMs = 4000) {
  const ctl = new AbortController();
  const t = setTimeout(() => ctl.abort(), timeoutMs);
  try {
    const res = await fetch(url, { signal: ctl.signal, headers: { accept: 'application/json' } });
    if (!res.ok) throw new Error(`${url} → HTTP ${res.status}`);
    return await res.json();
  } finally { clearTimeout(t); }
}

/** Registry sources, in order: same origin (CLI/gateway), CLI on :8787, seed demo data. */
async function loadRegistry() {
  const attempts = [
    ['live', '/registry.json'],
    ['live', 'http://127.0.0.1:8787/registry.json'],
    ['seed', 'seed.json'],
  ];
  const errors = [];
  for (const [source, url] of attempts) {
    try {
      const listings = listingsFromRegistry(await fetchJson(url));
      if (listings.length || source === 'seed') return { listings, source };
      errors.push(`${url}: empty registry`);
    } catch (e) { errors.push(String(e.message ?? e)); }
  }
  throw new Error(errors.join(' · '));
}

function cardOf(l) { return l.card ?? l.manifest?.card ?? {}; }

function renderCard(l) {
  const card = cardOf(l);
  const files = l.manifest?.files ?? [];
  const tags = (card.tags ?? []).slice(0, 4).map((t) => `<span class="badge">${escapeHtml(t)}</span>`).join('');
  return `<a class="card" href="#/repo/${encodeURIComponent(l.repo_id)}">
    <div class="card-top"><span class="kind">${KIND_ICON[l.kind] ?? ''}${escapeHtml(l.kind)}</span>
      <span>updated ${escapeHtml(formatDate(updatedUnix(l)))}</span></div>
    <h2>${escapeHtml(l.slug)}</h2>
    <div class="owner">${escapeHtml(l.owner_id)}</div>
    <div class="badges">
      ${card.licence ? `<span class="badge licence">${escapeHtml(card.licence)}</span>` : ''}
      ${card.pipeline_tag ? `<span class="badge pipeline">${escapeHtml(card.pipeline_tag)}</span>` : ''}
      ${tags}
    </div>
    <div class="card-meta"><span>${files.length} file${files.length === 1 ? '' : 's'} · ${formatSize(totalSize(l))}</span>
      <span>${escapeHtml(l.manifest?.message ?? '')}</span></div>
  </a>`;
}

function renderBrowse() {
  const out = filterListings(state.listings, state.filters);
  $('grid').innerHTML = out.map(renderCard).join('');
  $('empty').hidden = out.length > 0 || state.source === 'error';
  $('result-count').textContent = state.source === 'loading'
    ? 'Loading registry…'
    : `${out.length} of ${state.listings.length} listing${state.listings.length === 1 ? '' : 's'}`;
}

function fillFacets() {
  const fill = (id, values, allLabel) => {
    const el = $(id); const cur = el.value;
    el.innerHTML = `<option value="all">${allLabel}</option>` +
      values.map((v) => `<option value="${escapeHtml(v)}">${escapeHtml(v)}</option>`).join('');
    el.value = values.includes(cur) ? cur : 'all';
  };
  fill('licence-filter', facetValues(state.listings, (l) => cardOf(l).licence), 'All licences');
  fill('pipeline-filter', facetValues(state.listings, (l) => cardOf(l).pipeline_tag), 'All tasks');
}

function showBanner() {
  const b = $('source-banner');
  if (state.source === 'seed') {
    b.hidden = false; b.className = 'banner';
    b.textContent = 'Demo data — no registry reachable at /registry.json or the CLI on port 8787, so you are browsing the bundled seed listings.';
  } else if (state.source === 'live') {
    b.hidden = false; b.className = 'banner live';
    b.textContent = 'Live registry loaded.';
  } else b.hidden = true;
}

async function copyText(text, btn) {
  try { await navigator.clipboard.writeText(text); }
  catch {
    const ta = document.createElement('textarea');
    ta.value = text; document.body.appendChild(ta); ta.select();
    document.execCommand('copy'); ta.remove();
  }
  const old = btn.textContent; btn.textContent = 'Copied';
  setTimeout(() => { btn.textContent = old; }, 1600);
}

function renderDetail(repoId) {
  const l = state.listings.find((x) => x.repo_id === repoId);
  const view = $('detail-view');
  $('browse-view').hidden = true; view.hidden = false;
  if (!l) {
    view.innerHTML = `<a class="back" href="#/">← All listings</a>
      <div class="state"><h2>Listing not found</h2><p><code>${escapeHtml(repoId)}</code> is not in this registry.</p></div>`;
    return;
  }
  const card = cardOf(l); const m = l.manifest ?? {}; const files = m.files ?? [];
  const rows = files.map((f) => {
    const primary = downloadUrl(f); const blob = blobUrl(f);
    const alt = primary !== blob ? ` <a class="dl alt" href="${escapeHtml(blob)}">via blob</a>` : '';
    return `<tr><td class="path">${escapeHtml(f.path)}</td><td>${formatSize(f.size)}</td>
      <td class="sha" title="${escapeHtml(f.sha256)}"><code>${escapeHtml(shortHash(f.sha256))}…</code></td>
      <td><a class="dl" href="${escapeHtml(primary)}" download>Download</a>${alt}</td></tr>`;
  }).join('');
  const meta = [
    ['Kind', l.kind], ['Owner', l.owner_id], ['Licence', card.licence],
    ['Task', card.pipeline_tag], ['Base model', card.base_model],
    ['Languages', (card.language ?? []).join(', ')],
    ['Tags', (card.tags ?? []).join(', ')],
    ['Files', `${files.length} · ${formatSize(totalSize(l))}`],
    ['Updated', formatDate(updatedUnix(l))],
    ['Revision', shortHash(l.latest_rev, 16)],
    ['Message', m.message],
  ].filter(([, v]) => v).map(([k, v]) => `<div><dt>${escapeHtml(k)}</dt><dd>${escapeHtml(v)}</dd></div>`).join('');

  view.innerHTML = `
    <a class="back" href="#/">← All listings</a>
    <div class="detail-head">
      <span class="kind">${KIND_ICON[l.kind] ?? ''}${escapeHtml(l.kind)}</span>
      <h1>${escapeHtml(l.slug)}</h1>
      <div class="owner">${escapeHtml(l.repo_id)}</div>
      <div class="badges" style="margin-top:10px">
        ${card.licence ? `<span class="badge licence">${escapeHtml(card.licence)}</span>` : ''}
        ${card.pipeline_tag ? `<span class="badge pipeline">${escapeHtml(card.pipeline_tag)}</span>` : ''}
      </div>
    </div>
    <div class="detail-grid">
      <div>
        <section class="panel markdown">${renderMarkdown(m.card_markdown || '_No card provided._')}</section>
        <section class="panel" style="margin-top:18px"><h2>Files</h2>
          ${files.length ? `<div class="tablewrap"><table><thead><tr><th>Path</th><th>Size</th><th>SHA-256</th><th></th></tr></thead><tbody>${rows}</tbody></table></div>`
            : '<p>No files in this manifest.</p>'}
        </section>
      </div>
      <aside>
        <section class="panel"><h2>Pull with the CLI</h2>
          <div class="pull"><code id="pull-cmd">${escapeHtml(pullCommand(l))}</code>
          <button class="btn" id="copy-pull" type="button">Copy</button></div>
          <p style="color:var(--muted);font-size:.9rem">Verifies every file against its signed manifest hash before writing it.</p>
        </section>
        <section class="panel" style="margin-top:18px"><h2>Details</h2><dl class="meta-list">${meta}</dl></section>
      </aside>
    </div>`;
  $('copy-pull').addEventListener('click', (e) => copyText(pullCommand(l), e.currentTarget));
  window.scrollTo(0, 0);
}

function route() {
  const m = location.hash.match(/^#\/repo\/(.+)$/);
  if (m) renderDetail(decodeURIComponent(m[1]));
  else { $('detail-view').hidden = true; $('browse-view').hidden = false; renderBrowse(); }
}

async function init() {
  $('grid').innerHTML = '<div class="skeleton"></div>'.repeat(6);
  renderBrowse();
  try {
    const { listings, source } = await loadRegistry();
    state.listings = listings; state.source = source;
    $('error').hidden = true;
  } catch (e) {
    state.source = 'error'; state.listings = [];
    $('error').hidden = false;
    $('error-detail').textContent = `Tried /registry.json, the CLI on port 8787, and seed.json. ${e.message ?? e}`;
  }
  showBanner(); fillFacets(); route();
}

// Controls
$('search').addEventListener('input', (e) => { state.filters.query = e.target.value; if (location.hash.startsWith('#/repo/')) location.hash = '#/'; renderBrowse(); });
$('kind-tabs').addEventListener('click', (e) => {
  const btn = e.target.closest('[data-kind]'); if (!btn) return;
  state.filters.kind = btn.dataset.kind;
  for (const b of $('kind-tabs').children) { b.classList.toggle('active', b === btn); b.setAttribute('aria-selected', String(b === btn)); }
  renderBrowse();
});
$('licence-filter').addEventListener('change', (e) => { state.filters.licence = e.target.value; renderBrowse(); });
$('pipeline-filter').addEventListener('change', (e) => { state.filters.pipeline = e.target.value; renderBrowse(); });
$('sort').addEventListener('change', (e) => { state.filters.sort = e.target.value; renderBrowse(); });
$('clear-filters').addEventListener('click', () => {
  state.filters = { query: '', kind: 'all', licence: 'all', pipeline: 'all', sort: 'recent' };
  $('search').value = ''; $('licence-filter').value = 'all'; $('pipeline-filter').value = 'all'; $('sort').value = 'recent';
  for (const b of $('kind-tabs').children) { const on = b.dataset.kind === 'all'; b.classList.toggle('active', on); b.setAttribute('aria-selected', String(on)); }
  renderBrowse();
});
$('retry').addEventListener('click', init);
window.addEventListener('hashchange', route);

// Freenet node probe — informational only, never blocks the UI.
const freenet = new FreenetClient();
freenet.onStatus((on) => {
  const el = $('node-status');
  el.className = `node-status ${on ? 'on' : 'off'}`;
  $('node-status-text').textContent = on ? 'node: connected' : 'node: offline (HTTP/demo)';
});
freenet.connect().catch(() => {});

init();
