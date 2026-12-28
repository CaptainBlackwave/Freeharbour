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

## Layout

- `index.html` / `styles.css` — shell + dark harbour theme (deep navy/teal).
- `src/app.js` — browse grid, search/filters/sort, hash-routed repo detail
  (`#/repo/<owner>/<slug>`), copyable `freeharbour pull <repo_id>`.
- `src/lib.js` — pure helpers (safe minimal markdown, filtering, formatting); unit-tested.
- `src/freenet.js` — Freenet node WebSocket stub (`ws://127.0.0.1:7509`):
  probes node status for the header indicator, documents the contract
  get/put/subscribe flow, and gracefully falls back to HTTP/seed.
- `seed.json` — demo registry in the exact `RegistryState` shape.
