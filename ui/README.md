# Freeharbour UI

Zero-dependency, mobile-first static site (plain JS modules, no CDN assets —
everything local so it works behind the Freenet gateway CSP).

```sh
npm test          # node --test: search/filter, markdown escaping, size format, seed shape
npm run build     # validate + copy site to dist/ (fails on external asset refs)
npm run serve     # http://127.0.0.1:5173  (PORT env to change)
```

## Data sources (in order)

1. `GET /registry.json` — same origin (served by the CLI / Freenet gateway).
   `scripts/serve.mjs` proxies this (and `/blobs/<sha256>`) to the CLI at
   `http://127.0.0.1:8787` (`FREEHARBOUR_CLI` env to override).
2. `GET http://127.0.0.1:8787/registry.json` — CLI directly.
3. `seed.json` — 6 bundled demo listings; a banner says demo data is showing.

Shape: `RegistryState { listings: { [repo_id]: Listing } }` as defined in
`../common/src/lib.rs`. File downloads prefer an `https` locator
(`locators[].ref_`), otherwise `/blobs/<sha256>`.

## Features

- **Publish** (`#/publish`) — compose a listing (kind, slug, licence, tags,
  card markdown, file lines `path | size | sha256 | https locator`), preview
  or download the unsigned payload, then sign & publish via the Freenet
  delegate stub (`FreenetClient.signAndPublish`) or the CLI proxy
  `POST /api/publish` (then `http://127.0.0.1:8787/api/publish`). Owner id is
  derived from the signing key, never typed in. Offline: the draft is kept in
  `localStorage` and the exact `freeharbour publish …` command is shown.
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
- `src/freenet.js` — Freenet node WebSocket stub (`ws://127.0.0.1:7509`):
  probes node status for the header indicator, documents the contract
  get/put/subscribe flow, and gracefully falls back to HTTP/seed.
- `seed.json` — demo registry in the exact `RegistryState` shape.
