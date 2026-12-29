# Freeharbour UI

Zero-dependency, mobile-first static site (plain JS modules, no CDN assets —
everything local so it works behind the Freenet gateway CSP).

```sh
npm test          # node --test: search/filter, markdown escaping, size format, seed shape
npm run build     # validate + copy site to dist/ (fails on external asset refs)
npm run serve     # http://127.0.0.1:5173  (PORT env to change)
```

## Data sources (in order)

1. **Freenet node** (when `freeharbour-config.json` sits next to the UI):
   WebSocket to the local node (`ws://127.0.0.1:7509`), GET the pointer
   contract, resolve registry shard + curator addresses from its signed
   record, GET every shard, merge. The node API speaks FlatBuffers;
   `src/freenet.js` hand-rolls the Get/delegate subset (frames verified
   against freenet-stdlib 0.12.4). Config shape:
   `{pointer, registry_shards: {"0": "<id>"}, curator_address,
   curators: [{id,label,address}], delegate: {key, code_hash, params}}`.
2. `GET /registry.json` — same origin (served by the CLI / Freenet gateway).
   `scripts/serve.mjs` proxies this (and `/blobs/<sha256>`) to the CLI at
   `http://127.0.0.1:8787` (`FREEHARBOUR_CLI` env to override).
3. `GET http://127.0.0.1:8787/registry.json` — CLI directly.
4. `seed.json` — 6 bundled demo listings; a banner says demo data is showing.

A banner always says which source you are looking at.

Shape: `RegistryState { listings: { [repo_id]: Listing } }` as defined in
`../common/src/lib.rs`. File downloads prefer an `https` locator
(`locators[].ref_`), otherwise `/blobs/<sha256>`.

## Features

- **Curators** — verdicts (endorse / hide / flag) from the curators you
  follow are enforced in browse/search: hidden listings disappear (and
  are labelled on their detail page), endorsed sort first with a badge,
  flagged get a warning badge. Toggle curators in the bar above the
  grid; the choice persists in `localStorage`. Hide beats endorse.
  Hiding is a view, not a deletion. With no curator configured the bar
  says so plainly.
- **Publish** (`#/publish`) — compose a listing draft (kind, slug, licence,
  tags, card markdown, file lines `path | size | sha256 | https locator`),
  preview or download the unsigned payload. **In-browser publish is not
  wired**: the delegate signs only for origin-allowlisted apps with user
  confirmation, and the page does not yet build signed listings, so the
  form says that, tries the local CLI proxy `POST /api/publish` if one
  answers, keeps the draft in `localStorage`, and shows the real CLI
  command (`freeharbour push <dir> --slug …`).
- **Discussions + likes** (repo detail) — local state in `localStorage`
  (`freeharbour:social:v1`), merged with `GET/POST /api/social/<repo_id>`
  when a registry proxy answers; posts show an "on this device" badge until
  synced. Comment bodies render through the same escaped markdown as cards.
- **Dataset preview** (dataset detail) — fetches a CSV/TSV/JSONL file and
  renders a capped (20 rows × 12 cols), fully escaped sample table with
  inferred column types; paste-a-sample fallback works fully offline.
- **Spaces template** (`#/space-demo`) — clearly labelled template: a tiny
  Naive Bayes sentiment model trained in-page on 24 sentences, pure JS
  inference with probabilities and token weights. Swap `src/space-demo.js`
  for a real model to make a real Space.

`scripts/serve.mjs` also proxies `/api/*` (method + body) to the CLI.

## Layout

- `index.html` / `styles.css` — shell + dark harbour theme (deep navy/teal).
- `src/app.js` — browse grid, search/filters/sort, hash-routed repo detail
  (`#/repo/<owner>/<slug>`), publish + Spaces-template pages, copyable
  `freeharbour pull <repo_id>`.
- `src/publish.js` / `src/social.js` / `src/dataset.js` / `src/space-demo.js`
  — pure, unit-tested feature logic (draft validation + transport, local
  discussions/likes model, safe CSV/JSONL preview, template inference).
- `src/lib.js` — pure helpers (safe minimal markdown, filtering, formatting); unit-tested.
- `src/freenet.js` — Freenet node WebSocket client (`ws://127.0.0.1:7509`):
  FlatBuffers contract GETs, pointer-config resolution, registry shard
  merge, delegate messaging; falls back to HTTP/seed when unconfigured.
- `src/curator.js` — curator verdict enforcement + follow selection.
- `seed.json` — demo registry in the exact `RegistryState` shape.
