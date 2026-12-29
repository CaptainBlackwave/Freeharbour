import {
  escapeHtml, renderMarkdown, formatSize, formatDate, totalSize, updatedUnix,
  listingsFromRegistry, filterListings, facetValues, downloadUrl, blobUrl,
  shortHash, pullCommand,
} from './lib.js';
import { FreenetClient, loadConfig } from './freenet.js';
import {
  CURATOR_STORAGE_KEY, normalizeCurator, applyCurators, selectedCurators,
  parseStoredSelection, curatorVerdict,
} from './curator.js';
import {
  validatePublishDraft, buildPublishPayload, attemptPublish, publishCliCommand,
} from './publish.js';
import {
  SOCIAL_STORAGE_KEY, deserializeSocial, serializeSocial, toggleLike, likeInfo,
  addDiscussion, discussionsFor, mergeRemoteSocial,
} from './social.js';
import { isPreviewableFile, parseDatasetPreview, renderPreviewTable } from './dataset.js';
import { predictSentiment, DEMO_EXAMPLES, MODEL_INFO, SPACE_TEMPLATE } from './space-demo.js';

const $ = (id) => document.getElementById(id);
const state = {
  listings: [], allListings: [], source: 'loading',
  curators: [], verdicts: new Map(), hiddenCount: 0,
  filters: { query: '', kind: 'all', licence: 'all', pipeline: 'all', sort: 'recent' },
};
let freenet = new FreenetClient();
let config = {};

// Discussions/likes: localStorage first (works offline/on seed data), merged
// with the registry proxy (/api/social/<repo_id>) whenever it answers.
// Freenet web containers run sandboxed without allow-same-origin:
// touching localStorage throws. Route all access through these.
function storageGet(key) { try { return localStorage.getItem(key) ?? ''; } catch { return ''; } }
function storageSet(key, value) { try { localStorage.setItem(key, value); } catch { /* sandboxed */ } }

let social = deserializeSocial(storageGet(SOCIAL_STORAGE_KEY));
function saveSocial() {
  storageSet(SOCIAL_STORAGE_KEY, serializeSocial(social));
}
async function syncSocial(repoId) {
  for (const base of ['', 'http://127.0.0.1:8787']) {
    try {
      const remote = await fetchJson(`${base}/api/social/${encodeURIComponent(repoId)}`, 2500);
      social = mergeRemoteSocial(social, repoId, remote);
      saveSocial();
      return true;
    } catch { /* try next / stay local */ }
  }
  return false;
}
async function postSocial(repoId, payload) {
  for (const base of ['', 'http://127.0.0.1:8787']) {
    try {
      const res = await fetch(`${base}/api/social/${encodeURIComponent(repoId)}`, {
        method: 'POST', headers: { 'content-type': 'application/json' },
        body: JSON.stringify(payload),
      });
      if (res.ok) return true;
    } catch { /* offline: local copy already saved */ }
  }
  return false;
}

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

/**
 * Registry sources, in order:
 * 1. Freenet node (WebSocket): pointer config -> registry shards -> merged.
 * 2. HTTP /registry.json (same origin CLI/gateway, then CLI on :8787).
 * 3. Bundled seed.json demo data.
 * Curator states come from the node when connected, else curators.json.
 */
async function loadRegistry() {
  config = await loadConfig();
  freenet = new FreenetClient(undefined, { config });
  wireNodeStatus();
  const errors = [];
  if (config.pointer || config.registry_shards || config.curators || config.curator_address) {
    try {
      if (await freenet.connect()) {
        const found = await freenet.fetchRegistry(config);
        if (found) {
          const listings = listingsFromRegistry(found.registry);
          const curators = (await freenet.fetchCurators(found.addresses)).map(normalizeCurator);
          return { listings, source: 'freenet', curators };
        }
        errors.push('freenet: no registry shards answered');
      } else errors.push('freenet: node offline');
    } catch (e) { errors.push(`freenet: ${e.message ?? e}`); }
  } else {
    freenet.connect().catch(() => {}); // status probe only, never blocks
  }
  const attempts = [
    ['live', '/registry.json'],
    ['live', 'http://127.0.0.1:8787/registry.json'],
    ['seed', 'seed.json'],
  ];
  for (const [source, url] of attempts) {
    try {
      const listings = listingsFromRegistry(await fetchJson(url));
      if (listings.length || source === 'seed') {
        return { listings, source, curators: await loadCuratorsHttp() };
      }
      errors.push(`${url}: empty registry`);
    } catch (e) { errors.push(String(e.message ?? e)); }
  }
  throw new Error(errors.join(' · '));
}

async function loadCuratorsHttp() {
  for (const url of ['curators.json', '/curators.json']) {
    try {
      const data = await fetchJson(url, 2500);
      const list = Array.isArray(data) ? data : data?.curators;
      if (Array.isArray(list)) return list.map(normalizeCurator);
    } catch { /* no curator file published — no enforcement, said plainly in UI */ }
  }
  return (config.curators ?? []).map((c) => normalizeCurator({ ...c, state: null }));
}

/** Recompute visible listings + verdicts from followed curators. */
function applyCuratorSelection() {
  const stored = parseStoredSelection(storageGet(CURATOR_STORAGE_KEY));
  const followed = selectedCurators(state.curators, stored);
  const { visible, hidden, verdicts } = applyCurators(state.allListings, followed);
  state.listings = visible;
  state.hiddenCount = hidden.length;
  state.verdicts = verdicts;
  renderCuratorBar(followed);
}

function renderCuratorBar(followed) {
  const bar = $('curator-bar');
  if (!state.curators.length) {
    bar.hidden = false;
    bar.innerHTML = '<span class="muted">Curators: none configured — showing every listing unfiltered. '
      + 'A curator list hides/endorses listings for people who follow it; nobody can delete a listing for everyone.</span>';
    return;
  }
  const followedIds = new Set(followed.map((c) => c.id));
  bar.hidden = false;
  bar.innerHTML = '<strong>Curators you follow:</strong> ' + state.curators.map((c) => `
    <label class="curator-toggle"><input type="checkbox" data-curator="${escapeHtml(c.id)}"
      ${followedIds.has(c.id) ? 'checked' : ''}> ${escapeHtml(c.label)}${c.loaded ? '' : ' (not loaded)'}</label>`).join('')
    + (state.hiddenCount
      ? ` <span class="muted">${state.hiddenCount} listing${state.hiddenCount === 1 ? '' : 's'} hidden by your curators.</span>`
      : '');
  for (const box of bar.querySelectorAll('[data-curator]')) {
    box.addEventListener('change', () => {
      const ids = [...bar.querySelectorAll('[data-curator]:checked')].map((b) => b.dataset.curator);
      storageSet(CURATOR_STORAGE_KEY, JSON.stringify(ids));
      applyCuratorSelection(); fillFacets(); renderBrowse();
    });
  }
}

function cardOf(l) { return l.card ?? l.manifest?.card ?? {}; }

function verdictBadge(l) {
  const v = state.verdicts.get(l.repo_id);
  if (v?.action === 'endorse') return '<span class="badge endorse">endorsed by your curator</span>';
  if (v?.action === 'flag') return '<span class="badge flag">flagged by your curator</span>';
  return '';
}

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
      ${verdictBadge(l)}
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
  } else if (state.source === 'freenet') {
    b.hidden = false; b.className = 'banner live';
    b.textContent = 'Live registry loaded from your Freenet node (pointer → registry shards).';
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
  const l = state.allListings.find((x) => x.repo_id === repoId) ?? state.listings.find((x) => x.repo_id === repoId);
  const view = $('detail-view');
  $('browse-view').hidden = true; $('page-view').hidden = true; view.hidden = false;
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

  const verdict = state.verdicts.get(l.repo_id) ?? curatorVerdict(l, []);
  const verdictBanner = verdict.action ? `<div class="banner" role="status"><strong>${
    verdict.action === 'hide' ? 'Hidden by a curator you follow'
    : verdict.action === 'flag' ? 'Flagged by a curator you follow'
    : 'Endorsed by a curator you follow'}.</strong> ${
    verdict.reasons.map((r) => `${escapeHtml(r.curator)}: ${escapeHtml(r.action)}${r.reason ? ` — ${escapeHtml(r.reason)}` : ''}`).join(' · ')
    } Hiding is a view, not a deletion: the listing still exists on the network.</div>` : '';
  view.innerHTML = `
    <a class="back" href="#/">← All listings</a>
    ${verdictBanner}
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
        ${files.some((f) => isPreviewableFile(f.path)) || l.kind === 'dataset' ? `
        <section class="panel" style="margin-top:18px"><h2>Dataset preview</h2>
          <p class="muted">Sample rows from a CSV/JSONL file, parsed and escaped in your browser.</p>
          <div class="row-actions">
            ${files.filter((f) => isPreviewableFile(f.path)).map((f) =>
              `<button class="btn secondary" type="button" data-preview="${escapeHtml(f.path)}">Preview ${escapeHtml(f.path)}</button>`).join('')}
          </div>
          <div id="preview-out" aria-live="polite"></div>
          <details class="paste-preview"><summary>Offline? Paste a CSV/JSONL sample</summary>
            <label>Format <select id="paste-format"><option value="csv">CSV</option><option value="jsonl">JSONL</option><option value="tsv">TSV</option></select></label>
            <textarea id="paste-sample" rows="5" placeholder="station,temp&#10;Halifax,3.5" aria-label="Paste CSV or JSONL sample"></textarea>
            <button class="btn secondary" type="button" id="paste-preview-btn">Render preview</button>
          </details>
        </section>` : ''}
        <section class="panel" style="margin-top:18px"><h2>Discussions</h2>
          <div id="discussion-list" aria-live="polite"></div>
          <form id="discussion-form" class="stack-form">
            <label>Your name <input name="author" maxlength="60" autocomplete="name" placeholder="anonymous"></label>
            <label>Comment <textarea name="body" rows="3" maxlength="2000" required placeholder="Ask a question, report an issue, share results…"></textarea></label>
            <p class="form-error" id="discussion-error" role="alert" hidden></p>
            <button class="btn" type="submit">Post comment</button>
            <p class="muted" id="social-note">Saved on this device; synced to the registry when a proxy answers.</p>
          </form>
        </section>
      </div>
      <aside>
        <section class="panel"><h2>Like</h2>
          <button class="btn secondary like-btn" id="like-btn" type="button" aria-pressed="false"></button>
          <p class="muted">Likes are stored locally and synced when a registry proxy is reachable.</p>
        </section>
        <section class="panel" style="margin-top:18px"><h2>Pull with the CLI</h2>
          <div class="pull"><code id="pull-cmd">${escapeHtml(pullCommand(l))}</code>
          <button class="btn" id="copy-pull" type="button">Copy</button></div>
          <p style="color:var(--muted);font-size:.9rem">Verifies every file against its signed manifest hash before writing it.</p>
        </section>
        <section class="panel" style="margin-top:18px"><h2>Details</h2><dl class="meta-list">${meta}</dl></section>
      </aside>
    </div>`;
  $('copy-pull').addEventListener('click', (e) => copyText(pullCommand(l), e.currentTarget));

  // --- likes + discussions (local state, proxy sync when available) ---
  const renderSocial = () => {
    const info = likeInfo(social, l.repo_id);
    const btn = $('like-btn');
    btn.setAttribute('aria-pressed', String(info.liked));
    btn.classList.toggle('liked', info.liked);
    btn.textContent = `${info.liked ? '♥ Liked' : '♡ Like'} · ${info.count}`;
    const posts = discussionsFor(social, l.repo_id);
    $('discussion-list').innerHTML = posts.length ? posts.map((p) => `
      <article class="post">
        <header><strong>${escapeHtml(p.author)}</strong>
          <time>${escapeHtml(p.ts ? new Date(p.ts).toLocaleString() : '')}</time>
          ${p.pending ? '<span class="badge">on this device</span>' : ''}</header>
        <div class="markdown">${renderMarkdown(p.body)}</div>
      </article>`).join('')
      : '<p class="muted">No comments yet — start the discussion.</p>';
  };
  renderSocial();
  syncSocial(l.repo_id).then((synced) => {
    if (synced && location.hash.includes(encodeURIComponent(l.repo_id))) {
      renderSocial();
      $('social-note').textContent = 'Synced with the registry proxy.';
    }
  });
  $('like-btn').addEventListener('click', async () => {
    social = toggleLike(social, l.repo_id);
    saveSocial(); renderSocial();
    await postSocial(l.repo_id, { type: 'like', liked: likeInfo(social, l.repo_id).liked });
  });
  $('discussion-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.currentTarget);
    const result = addDiscussion(social, l.repo_id, {
      author: fd.get('author'), body: fd.get('body'),
    });
    const err = $('discussion-error');
    if (!result.ok) { err.hidden = false; err.textContent = result.error; return; }
    err.hidden = true;
    social = result.state; saveSocial(); renderSocial();
    e.currentTarget.reset();
    const synced = await postSocial(l.repo_id, { type: 'discussion', post: result.post });
    if (synced) { await syncSocial(l.repo_id); renderSocial(); }
  });

  // --- dataset preview ---
  const previewOut = $('preview-out');
  if (previewOut) {
    for (const btn of view.querySelectorAll('[data-preview]')) {
      btn.addEventListener('click', async () => {
        const file = files.find((f) => f.path === btn.dataset.preview);
        previewOut.innerHTML = '<p class="muted">Loading sample…</p>';
        try {
          const res = await fetch(downloadUrl(file));
          if (!res.ok) throw new Error(`HTTP ${res.status}`);
          const text = (await res.text()).slice(0, 512 * 1024);
          previewOut.innerHTML = renderPreviewTable(parseDatasetPreview(text, file.path));
        } catch (err) {
          previewOut.innerHTML = `<p class="form-error">Could not fetch ${escapeHtml(file.path)} (${escapeHtml(err.message ?? err)}). ` +
            'The blob/CLI may be offline — paste a sample below instead, or pull the dataset with the CLI.</p>';
        }
      });
    }
    $('paste-preview-btn')?.addEventListener('click', () => {
      previewOut.innerHTML = renderPreviewTable(
        parseDatasetPreview($('paste-sample').value, $('paste-format').value));
    });
  }
  window.scrollTo(0, 0);
}

// ---------- Publish page ----------
function renderPublish() {
  $('browse-view').hidden = true; $('detail-view').hidden = true;
  const view = $('page-view'); view.hidden = false;
  const saved = (() => { try { return JSON.parse(storageGet('freeharbour:draft') || 'null'); } catch { return null; } })();
  const verdict = state.verdicts.get(l.repo_id) ?? curatorVerdict(l, []);
  const verdictBanner = verdict.action ? `<div class="banner" role="status"><strong>${
    verdict.action === 'hide' ? 'Hidden by a curator you follow'
    : verdict.action === 'flag' ? 'Flagged by a curator you follow'
    : 'Endorsed by a curator you follow'}.</strong> ${
    verdict.reasons.map((r) => `${escapeHtml(r.curator)}: ${escapeHtml(r.action)}${r.reason ? ` — ${escapeHtml(r.reason)}` : ''}`).join(' · ')
    } Hiding is a view, not a deletion: the listing still exists on the network.</div>` : '';
  view.innerHTML = `
    <a class="back" href="#/">← All listings</a>
    ${verdictBanner}
    <div class="detail-head"><h1>Publish to Freeharbour</h1>
      <p class="muted">Compose a listing draft. In-browser signing/publishing is not wired yet:
      the delegate can sign (origin-allowlisted, with your confirmation in the node), but building
      a signed listing in this page is not implemented, so this form will not pretend otherwise.
      It saves the draft on this device, lets you download it, tries the local CLI proxy on
      port 8787 if you run one, and shows the CLI command that really publishes.</p></div>
    <form id="publish-form" class="panel stack-form" novalidate>
      <div class="form-grid">
        <label>Kind <select name="kind">
          ${['model', 'dataset', 'space'].map((k) => `<option ${saved?.kind === k ? 'selected' : ''}>${k}</option>`).join('')}
        </select></label>
        <label>Slug <input name="slug" required placeholder="my-model-7b" value="${escapeHtml(saved?.slug ?? '')}"></label>
        <label>Licence <input name="licence" required placeholder="apache-2.0" value="${escapeHtml(saved?.licence ?? '')}"></label>
        <label>Task / pipeline <input name="pipeline_tag" placeholder="text-generation" value="${escapeHtml(saved?.pipeline_tag ?? '')}"></label>
        <label>Base model <input name="base_model" placeholder="optional" value="${escapeHtml(saved?.base_model ?? '')}"></label>
        <label>Tags (comma separated) <input name="tags" placeholder="gguf, english" value="${escapeHtml(saved?.tags ?? '')}"></label>
        <label>Languages <input name="language" placeholder="en, gd" value="${escapeHtml(saved?.language ?? '')}"></label>
        <label>Revision message <input name="message" placeholder="Initial publish" value="${escapeHtml(saved?.message ?? '')}"></label>
      </div>
      <label>Card markdown <textarea name="card_markdown" rows="7" placeholder="# My model&#10;&#10;What it does, how to use it, limitations…">${escapeHtml(saved?.card_markdown ?? '')}</textarea></label>
      <label>Files — one per line: <code>path | size_bytes | sha256 | https://locator (optional)</code>
        <textarea name="files" rows="4" spellcheck="false" placeholder="model.gguf | 4100000000 | ${'a'.repeat(64)}">${escapeHtml(saved?.files ?? '')}</textarea></label>
      <div class="row-actions">
        <button class="btn" type="submit">Sign &amp; publish</button>
        <button class="btn secondary" type="button" id="publish-preview-btn">Preview payload</button>
        <button class="btn secondary" type="button" id="publish-download-btn">Download draft JSON</button>
      </div>
      <div id="publish-result" aria-live="polite"></div>
    </form>`;
  const form = $('publish-form');
  const readDraft = () => {
    const fd = new FormData(form);
    const input = Object.fromEntries(['kind', 'slug', 'licence', 'pipeline_tag', 'base_model',
      'tags', 'language', 'message', 'card_markdown', 'files'].map((k) => [k, fd.get(k) ?? '']));
    storageSet('freeharbour:draft', JSON.stringify(input));
    return validatePublishDraft(input);
  };
  const showErrors = (errors) => {
    $('publish-result').innerHTML = `<div class="banner" role="alert"><strong>Fix these first:</strong><ul>${
      errors.map((e) => `<li>${escapeHtml(e)}</li>`).join('')}</ul></div>`;
  };
  $('publish-preview-btn').addEventListener('click', () => {
    const { ok, errors, draft } = readDraft();
    if (!ok) return showErrors(errors);
    $('publish-result').innerHTML = `<h2>Unsigned draft payload (nothing has signed this)</h2>
      <pre class="payload">${escapeHtml(JSON.stringify(buildPublishPayload(draft), null, 2))}</pre>`;
  });
  $('publish-download-btn').addEventListener('click', () => {
    const { ok, errors, draft } = readDraft();
    if (!ok) return showErrors(errors);
    const blob = new Blob([JSON.stringify(buildPublishPayload(draft), null, 2)], { type: 'application/json' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob); a.download = 'freeharbour-draft.json'; a.click();
    URL.revokeObjectURL(a.href);
  });
  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    const { ok, errors, draft } = readDraft();
    if (!ok) return showErrors(errors);
    const out = $('publish-result');
    out.innerHTML = '<p class="muted">Trying the local CLI proxy… (browser delegate publish is not wired yet)</p>';
    // Delegate stub first (FreenetClient.signAndPublish), then CLI proxy endpoints.
    const delegate = await freenet.signAndPublish(buildPublishPayload(draft)).catch(() => null);
    const result = delegate?.ok ? delegate : await attemptPublish(buildPublishPayload(draft));
    if (result.ok) {
      const repoId = result.response?.repo_id;
      out.innerHTML = `<div class="banner live">Published${repoId ? ` as <code>${escapeHtml(repoId)}</code>` : ''} via ${escapeHtml(result.endpoint ?? 'delegate')}.</div>`;
    } else if (result.offline) {
      out.innerHTML = `<div class="banner" role="status"><strong>You're offline from Freeharbour.</strong>
        No delegate or CLI proxy answered (${escapeHtml(result.attempts.join(' · '))}).
        Your draft is saved on this device. Start the CLI / Freenet node and retry, or publish from a terminal:
        <div class="pull" style="margin-top:10px"><code>${escapeHtml(publishCliCommand(draft))}</code></div></div>`;
    } else {
      out.innerHTML = `<div class="banner" role="alert"><strong>The registry rejected this draft.</strong>
        ${escapeHtml(result.attempts.join(' · '))} Your draft is saved on this device.</div>`;
    }
  });
  window.scrollTo(0, 0);
}

// ---------- Spaces template page ----------
function renderSpaceDemo() {
  $('browse-view').hidden = true; $('detail-view').hidden = true;
  const view = $('page-view'); view.hidden = false;
  const verdict = state.verdicts.get(l.repo_id) ?? curatorVerdict(l, []);
  const verdictBanner = verdict.action ? `<div class="banner" role="status"><strong>${
    verdict.action === 'hide' ? 'Hidden by a curator you follow'
    : verdict.action === 'flag' ? 'Flagged by a curator you follow'
    : 'Endorsed by a curator you follow'}.</strong> ${
    verdict.reasons.map((r) => `${escapeHtml(r.curator)}: ${escapeHtml(r.action)}${r.reason ? ` — ${escapeHtml(r.reason)}` : ''}`).join(' · ')
    } Hiding is a view, not a deletion: the listing still exists on the network.</div>` : '';
  view.innerHTML = `
    <a class="back" href="#/">← All listings</a>
    ${verdictBanner}
    <div class="detail-head"><span class="kind">${KIND_ICON.space}space · template</span>
      <h1>${escapeHtml(SPACE_TEMPLATE.name)}</h1>
      <p class="muted">${escapeHtml(SPACE_TEMPLATE.note)}</p></div>
    <section class="panel stack-form">
      <label>Try the model — type a sentence
        <textarea id="space-input" rows="3" placeholder="I love this harbour…"></textarea></label>
      <div class="row-actions">
        <button class="btn" type="button" id="space-run">Run inference (in your browser)</button>
        ${DEMO_EXAMPLES.map((ex, i) => `<button class="btn secondary" type="button" data-example="${i}">Example ${i + 1}</button>`).join('')}
      </div>
      <div id="space-out" aria-live="polite"></div>
      <p class="muted">Model card: ${escapeHtml(MODEL_INFO.algorithm)} · trained on
        ${MODEL_INFO.trainingSentences} sentences · vocabulary ${MODEL_INFO.vocabulary} words ·
        labels ${MODEL_INFO.labels.map(escapeHtml).join(', ')}. No network, no CDN — inference is pure JS on this page.</p>
    </section>`;
  const run = () => {
    const text = $('space-input').value;
    const r = predictSentiment(text);
    const bars = MODEL_INFO.labels.map((label) => {
      const pct = Math.round((r.probabilities[label] ?? 0) * 100);
      return `<div class="prob-row"><span>${escapeHtml(label)}</span>
        <span class="prob-bar"><span style="width:${pct}%"></span></span><strong>${pct}%</strong></div>`;
    }).join('');
    $('space-out').innerHTML = r.label
      ? `<h2>Prediction: ${escapeHtml(r.label)}</h2>${bars}
         <p class="muted">Words that pushed it there: ${
           r.tokens.slice(0, 6).map((t) => `<span class="badge">${escapeHtml(t.token)} ${t.weight >= 0 ? '+' : ''}${t.weight.toFixed(2)}</span>`).join(' ') || 'none'}</p>`
      : `<p class="muted">No known words yet — try one of the examples. (Prior shown below.)</p>${bars}`;
  };
  $('space-run').addEventListener('click', run);
  $('space-input').addEventListener('input', run);
  for (const btn of view.querySelectorAll('[data-example]')) {
    btn.addEventListener('click', () => { $('space-input').value = DEMO_EXAMPLES[Number(btn.dataset.example)]; run(); });
  }
  window.scrollTo(0, 0);
}

function route() {
  const m = location.hash.match(/^#\/repo\/(.+)$/);
  if (m) renderDetail(decodeURIComponent(m[1]));
  else if (location.hash === '#/publish') renderPublish();
  else if (location.hash === '#/space-demo') renderSpaceDemo();
  else {
    $('detail-view').hidden = true; $('page-view').hidden = true;
    $('browse-view').hidden = false; renderBrowse();
  }
}

async function init() {
  $('grid').innerHTML = '<div class="skeleton"></div>'.repeat(6);
  renderBrowse();
  try {
    const { listings, source, curators } = await loadRegistry();
    state.allListings = listings; state.source = source; state.curators = curators ?? [];
    applyCuratorSelection();
    $('error').hidden = true;
  } catch (e) {
    state.source = 'error'; state.listings = []; state.allListings = [];
    $('error').hidden = false;
    $('error-detail').textContent = `Tried /registry.json, the CLI on port 8787, and seed.json. ${e.message ?? e}`;
  }
  showBanner(); fillFacets(); route();
}

// Controls
$('search').addEventListener('input', (e) => { state.filters.query = e.target.value; if (location.hash && location.hash !== '#/') location.hash = '#/'; renderBrowse(); });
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

function wireNodeStatus() {
  freenet.onStatus((on) => {
    const el = $('node-status');
    el.className = `node-status ${on ? 'on' : 'off'}`;
    $('node-status-text').textContent = on ? 'node: connected' : 'node: offline (HTTP/demo)';
  });
}

init();
