# Freeharbour architecture gap audit

## Status update — v0.4 gap-fix pass, Dec 29, 2026
Fixed/proven: G-1 CLI network client (local-node e2e) + UI read path,
G-3 pointer+drill (v0.3, drill re-run PASS), G-4 delegate gating,
G-5 publish script completion, G-7 import hardening, G-8 blocklist/
tombstones + UI curator enforcement, G-9 trim-to-cap, G-10 PoW,
G-11 signed tombstones, G-12 key export/import, G-13 push--seed/pull
--reseed, G-14 shard_version+slim listing, G-15 CI jobs (local only,
ci.yml needs GitHub landing), G-17 sig versioning, G-19 multi-curator
UI (partial), G-21 docs honesty, G-22 licence-required/token/counter-LWW.
Partial: G-6 catalogue pinned+batch import, weights not seeded, Whisper
4 skipped; G-18 Spaces spike documented, no inference; G-19 profiles.
Still open: G-2 live publish+second peer (operator), G-8 gateway/abuse
duties before any public gateway, G-16 handles/domain/Atlas (operator/
spending), G-20 credits contract+verifier, ML-DSA implementation,
torrent download client, in-browser publish signing.
Original audit below preserved as written.

Audit of commit `6fea7db` (v0.2, Dec 28, 2026) against
`docs/ARCHITECTURE.md`, `docs/LIVE-PUBLISH.md`, `docs/MODERATION.md`,
`docs/TOKEN.md`, `docs/LAUNCH.md`, `DELIVERY.md`, the Dec 28 full plan, and
the plain-English operator manual. Code inspected: `common/`, `contracts/`
(profile, repo, registry, chunk, curator, social), `cli/`, `delegate/`,
`transport/`, `credits/`, `ui/`, `seed/`, `scripts/publish-live.sh`, CI.
No code was changed for this audit.

**Effort scale:** S = under a day, M = 1–3 days, L = a week or more,
XL = multi-week / depends on upstream. Estimates are for one developer
with AI assistance, including tests, not including waiting on other people.

## Verdict in one paragraph

The pieces are real and unusually well tested for a two-day build: six
signed, merge-disciplined contracts, a working local CLI, iroh transport,
a delegate core with encrypted export, a credits ledger, a browse UI.
What does not exist yet is the connective tissue that makes it a hub:
**no client (CLI or UI) can read or write a Freenet contract**, nothing
has been published to the live network, there is no upgrade/pointer
registry, the delegate is ungated and unwired, the 37-model seed
catalogue has not been imported or seeded, and moderation exists only as
a contract type — no client or gateway enforces it. Launching on the
current `docs/LAUNCH.md` text would overclaim on at least five points
(see G-21). The fix order at the end sequences the work so each step
makes the next one provable.

## What is actually implemented (baseline, so gaps are read fairly)

- Six contracts with signed records, deterministic total-order merge,
  summaries/deltas, size caps, and native unit tests
  (`contracts/*/src/lib.rs`). Social (discussions/likes) exists as a
  contract even though ARCHITECTURE.md's table predates it.
- CLI local loop: `init/push/search/pull/verify/import/serve-registry/
  seed/fetch/torrent` against `~/.freeharbour/` (`cli/src/lib.rs:1010`).
  Manifests/listings are signed with the same types the contracts accept.
- iroh-blobs seed/fetch with sha256 verification; BitTorrent **v1**
  `.torrent`/magnet export (`transport/src/torrent.rs:1`).
- Delegate core: keyring, sign/verify, Argon2id + XChaCha20-Poly1305
  encrypted export/import, JSON protocol (`delegate/src/lib.rs:16`).
- Credits ledger as a pure mergeable crate with verifier-countersigned
  earn claims (`credits/src/lib.rs:1`).
- HF import with licence gate and — verified in code, see G-7 — hashing
  of small non-LFS files (`cli/src/lib.rs:765`).
- UI browse/search/detail/dataset-preview/publish-draft/social against a
  local CLI registry or bundled demo data (`ui/src/app.js:66`).
- `scripts/publish-live.sh`: loopback-only 7509, contract-id precompute,
  publish + readback comparison, UI website publish, dry-run.

---

## Gaps, ranked by launch-blocking risk

### G-1. No client talks to Freenet contracts — publish creates orphans
**Status: missing. Launch-blocking.**
- Claim: ARCHITECTURE.md — contracts hold the truth; CLI push/pull,
  UI browse/publish/discuss against them. Plan MVP: "CLI push/pull/
  search/verify/import" + "minimal browse UI" over the registry.
- Evidence: CLI is local-only by its own header — "Freenet publication
  is a later layer" (`cli/src/lib.rs:10`); `search`/`pull` read
  `~/.freeharbour/registry.json` (`cli/src/lib.rs:444,534`); there is no
  node WebSocket client anywhere in `cli/`. UI Freenet client is a stub:
  `getRegistryShard` returns `null`, `signAndPublish` returns
  not-ready (`ui/src/freenet.js:1,49,63`); UI data comes from
  `/registry.json`, CLI `:8787`, or bundled demo `seed.json`
  (`ui/src/app.js:66`). UI social is localStorage + an unsigned JSON
  file on the CLI box (`ui/src/app.js:20`, `cli/src/lib.rs:879`), not
  the social contract. UI publish stores an unsigned draft
  (`cli/src/lib.rs:863`); the suggested command `freeharbour publish
  --draft …` (`ui/src/publish.js:113`) does not exist in the CLI.
- Risk: even a perfect live publish (G-2) produces contract instances
  nobody can search, pull from, update, or discuss on. The "kill the
  server" demo cannot be performed by a visitor. This is the single
  biggest gap between "contracts exist" and "hub exists."
- Effort: L (node WS client in CLI: get/put/update/subscribe for
  registry shards + repo + social; UI read path via same protocol or a
  gateway proxy; key derivation of contract ids client-side).
- Fix: CLI first (headless, testable): `push --network`, `search
  --network` (GET all populated shards, merge), `pull` from registry
  state, social post/like. Then UI read-only over the same keys.
  Everything else in this list gets easier to prove once this exists.

### G-2. Nothing published to the live network; no second seed peer
**Status: missing (script ready, never run live). Launch-blocking.**
- Claim: ARCHITECTURE.md "Seeding" — two seed peers + gateway at
  launch; LIVE-PUBLISH.md runbook; operator manual "publish, verify
  from a second machine, seed the 37, grab handles, then announce."
- Evidence: DELIVERY.md v0.2 — live publish blocked from build VM
  (gateway resolution/UDP EPERM); only a local-node registry publish
  was ever proven. No `live-publish.json`, contract keys, or seed-peer
  records in repo. Second seed peer is a documented procedure
  (LIVE-PUBLISH.md "two-box setup"), not a running thing; no systemd/
  Docker unit, restart policy, or monitoring exists — script starts
  node via `nohup` and records a pid.
- Risk: availability story is unproven; single-holder state can be
  evicted; launch demo depends on this.
- Effort: S–M of operator time once G-5 fixes land (run script on box
  1, repeat on box 2, kill-box-1 visitor verification per
  LIVE-PUBLISH.md). Supervisor units: S.
- Fix: after G-3/G-5, publish from the home PC or SSD box, second peer
  immediately, visitor-verify with box 1 down. Do not announce between
  the two.

### G-3. Pointer / upgrade registry does not exist; re-keying undrilled
**Status: missing (pointer contract being built in parallel — not in
this commit). Launch-blocking for any public key announcement.**
- Claim: ARCHITECTURE.md "Upgrades" — copy Atlas: legacy WASM registry,
  pointer records so nobody pins a stale contract id, CI freshness
  check; "re-keying gets drilled before launch."
- Evidence: no pointer contract under `contracts/` (profile, repo,
  registry, chunk, curator, social only); no legacy-WASM registry file;
  no CI freshness check (`.github/workflows/ci.yml` has no pointer/
  freshness job). `publish-live.sh` only prints a reminder to record
  keys in the registry that doesn't exist (`scripts/publish-live.sh:297`).
  Every WASM change re-keys every instance, and the UI/CLI don't even
  have a config slot for current contract keys yet (G-1).
- Risk: first post-launch contract fix strands every pinned key, link,
  and Atlas listing. This is the known sharpest edge; announcing keys
  before pointers exist bakes in the breakage.
- Effort: M (pointer contract + publish/lookup in script and clients +
  a full re-key drill on a throwaway contract).
- Fix: land the parallel pointer contract, wire `publish-live.sh` to
  write pointers, make clients resolve through pointers, drill one
  upgrade end-to-end before announcing. See OPERATOR.md for the
  plain-English version of why.

### G-4. Delegate is ungated and unwired — unsafe to ship, unusable today
**Status: partial (core done, security gate + deployment missing).
Launch-blocking for web publish/signing.**
- Claim: ARCHITECTURE.md "Identity" — delegates hold secrets for the
  web UI; secret export ships in v1. DELIVERY.md v0.2 flags the TODO.
- Evidence: wrapper answers any origin; `_origin` ignored, no
  `RequestUserInput` confirmation (`delegate/src/lib.rs:22,529`).
  `sign`/`export`/`import`/`remove` are all reachable by any web app
  that can message the delegate. Also: delegate is not built by
  `publish-live.sh`, not in CI (CI builds `contracts/*` only, delegate
  needs `--features delegate`), has no manifest/registration step, and
  the UI never calls it (`ui/src/freenet.js:63` stub).
- Risk: shipping as-is = any Freenet web app can get signatures and an
  encrypted key export from a visitor's delegate. Not shipping = web
  publish stays a draft form (G-1).
- Effort: M (origin allowlist + user-confirmation flow + tests), S to
  add to publish/CI once gated.
- Fix: gate first, then wire. Do not publish the delegate WASM to the
  live network before the gate lands.

### G-5. publish-live.sh publishes an incomplete, partly empty system
**Status: partial. Launch-blocking in combination with G-1/G-2.**
- Evidence, itemised:
  - **Social contract absent**: build/publish lists are
    `profile repo registry chunk curator` (`scripts/publish-live.sh:73,78`)
    — no social instance per repo, so discussions/likes have nowhere
    to live even after G-1.
  - **Profile + curator publish uninitialized** (empty state,
    `scripts/publish-live.sh:125`): no signed profile, no curator
    verdicts — the default curator that moderation depends on is an
    empty contract. The signing helpers exist
    (`contracts/profile/src/lib.rs:60` `sign_profile`,
    `contracts/curator/src/lib.rs:91` `sign_verdict`) but no CLI
    command calls them.
  - **Repo branch pointers empty** (`"branches": {}`,
    `scripts/publish-live.sh:136`) although the contract supports
    signed pointers (`contracts/repo/src/lib.rs:100`
    `sign_branch_pointer`); only the single latest local manifest is
    published, not version history.
  - **Chunk instance is a toy**: one chunk of the 1,097-byte example
    model (`scripts/publish-live.sh:157`); no real small-file chunks.
  - **Only local-registry listings** get repo/registry instances;
    HF-imported listings with any unhashed file are skipped (see G-7).
  - **UI keys not wired**: website publishes, but `ui/dist` contains
    demo `seed.json` and no contract keys/pointer config, so the live
    site shows demo data (G-1).
  - Delegate and credits are not published at all (G-4, G-20).
- Risk: "published" would be technically true and practically empty —
  exactly the overclaim LAUNCH.md warns against.
- Effort: M (CLI `profile set`, `curator verdict`, branch-pointer
  minting on push; script: social per repo, real chunks, UI config
  injection).
- Fix: mint signed states in the CLI (never in shell), extend script,
  re-run dry-run and diff the plan before any live run.

### G-6. Seed catalogue: 37 models listed, zero imported or seeded
**Status: missing. Launch-blocking for the launch story.**
- Claim: plan/ARCHITECTURE/LAUNCH — 37 small permissive models seeded,
  mirrored unmodified, pinned revision, SHA-256 per file; River/HN/
  LocalLLaMA drafts all say "seed catalogue is 37 models."
- Evidence: `seed/catalogue.json` has 37 entries (25 Apache-2.0,
  12 MIT) but no pinned revisions, no file hashes, no sizes beyond
  approximations; 4 Whisper entries are `licence_verified: false`
  (seed/README.md rule 7: do not mirror until resolved). No catalogue
  import command exists — seed/README.md shows
  `freeharbour import --catalogue …` as a "sketch"; CLI import is
  one-model-at-a-time (`cli/src/lib.rs:750`). Nothing in the repo
  records any catalogue model as imported, and weights are not seeded
  anywhere (import is metadata + HTTPS locators only).
- Risk: day-one catalogue is empty or demo data; launch drafts are
  false as written; "mirrored" models actually depend on HF staying up
  (continuity claim inverted).
- Effort: M for import-all + publish listings; L to also seed bytes
  (disk/bandwidth for ~37 models, iroh seeding persistence G-13).
  Whisper licence resolution: S (read LICENSE at pinned revision).
- Fix: resolve Whisper, pin revisions in catalogue, batch-import,
  publish listings, seed at least the core tier's bytes on both seed
  peers, then correct launch drafts to the real count.

### G-7. HF import hashing: present, but import is not yet trustworthy
**Status: partial. The v0.2 claim is verified with caveats.**
- Verified: `cmd_import` hashes small non-LFS files at import
  (`cli/src/lib.rs:765`): files with empty sha256 and size ≤10 MB are
  downloaded, hashed, size corrected, blob stored. So a typical import
  *is* contract-publishable now; LIVE-PUBLISH.md's "usually fail this"
  is stale.
- Remaining defects:
  - **Silent failure**: download/hash errors are swallowed (`if let
    Ok`), leaving empty sha256 with no warning; the listing then gets
    skipped at publish time or pulled unverified
    (`cli/src/lib.rs:516` warns only at pull). Import should fail
    loudly or report unhashed files.
  - **Unbounded download**: size is `0` when HF omits it, and
    `0 ≤ 10_000_000` passes the gate — a large non-LFS file with
    unknown size is downloaded whole via curl with no cap, then read
    fully into memory (`fs::read`).
  - **Not pinned**: locators use `resolve/main`
    (`cli/src/lib.rs:710`), the API's revision SHA is discarded, and
    no pinned revision is recorded — violates seed/README.md rule 4
    and means hashes can silently stop matching upstream.
  - **Licence check is metadata-only**: cardData/tags are trusted; the
    LICENSE file is never read, gated status never checked
    (seed/README.md import steps 1–2 unimplemented).
  - **Card/attribution thin**: card_markdown is synthesized, upstream
    README/NOTICE not fetched (rule 3); slug drops the owner
    (`slugify(model)`), so two owners' same-named models collide
    under one importer identity; `chunks: []` always.
- Risk: licence/continuity claims rest on unpinned, partially verified
  metadata; a moved `main` breaks pulls or, worse, hash-mismatch
  errors that look like tampering.
- Effort: M.
- Fix: pin revision from API `sha`, locators at pinned revision, fail
  on unhashed files, cap downloads, fetch LICENSE + README, keep
  owner in slug.

### G-8. Moderation/gateway: contract type exists, enforcement does not
**Status: partial (curator verdicts only). Launch-blocking for a
public gateway; serious for Atlas.**
- Claim: MODERATION.md — curator lists (featured/hidden/hash
  blocklist), signed tombstones, PoW-gated reporting, removable
  default curator, multi-curator clients v1, gateway duties incl.
  Canada Mandatory Reporting Act (Cybertip.ca + 21-day preservation),
  abuse contact, delist process.
- Evidence: curator state is only per-repo verdicts
  `endorse|hide|flag` + free-text reason (`common/src/lib.rs:214`,
  `contracts/curator/src/lib.rs:31`). There is **no hash blocklist
  type**, no featured list distinct from endorse, no structured
  tombstone (repo id + manifest hash + reason code + date), no
  removal of a verdict (only supersede by newer timestamp). No client
  applies verdicts: UI/CLI contain no curator code at all. No report
  flow, no abuse inbox/process, no gateway software (the CLI
  `serve-registry` is a loopback dev server, `cli/src/lib.rs:924`),
  no delist runbook beyond MODERATION.md prose.
- Risk: opening a hosted gateway without abuse intake + blocklist
  enforcement is a legal exposure in Canada, not just a policy gap;
  Atlas/gateway delisting risk the docs themselves flag.
- Effort: L for gateway + enforcement + process; M for blocklist type
  + client-side hide/endorse application.
- Fix: blocklist + structured tombstone in curator contract (do it
  before first publish — it re-keys, G-3), client enforcement, and do
  not open a public gateway until abuse intake exists. A Freenet-only
  launch (no hosted gateway) can defer the gateway duties, but say so.

### G-9. State-cap overflow: merge can produce state that then reads as empty
**Status: defect. High risk under spam/scale.**
- Evidence: registry/repo/social cap state at 3 MiB, curator at 1 MiB
  (`contracts/registry/src/lib.rs:23` etc.), and `decode` returns
  `None` over cap, which `sanitize` treats as empty. But
  `update_state_bytes` merges without any size check or deterministic
  trimming (`contracts/registry/src/lib.rs:144`; same pattern in
  repo/curator; social trims by count — 16,384 comments × 16 KiB
  bodies can still exceed 3 MiB). A merge that crosses the cap yields
  state that fails validation and sanitizes to **nothing** on the next
  update — one spammer filling a shard can wipe it for everyone.
- Risk: shard/curator/social wipe by bulk valid-signed spam; exactly
  the attack PoW (G-10) was meant to price, and it works even with
  honest growth (G-14).
- Effort: M (deterministic trim-to-cap in every contract's assemble/
  update + merge-law tests at the boundary; decide eviction order —
  e.g. oldest `updated_unix` first — and document it).
- Fix: before live publish; changing merge behaviour re-keys (G-3), so
  batch with G-8/G-11 contract changes.

### G-10. Proof-of-work anti-Sybil: absent everywhere
**Status: missing.**
- Claim: ARCHITECTURE.md — Ghost Keys deferred to v2, "V1 uses proof
  of work on publish and report actions, plus curator lists";
  MODERATION.md PoW-gated reporting.
- Evidence: no PoW type, check, or difficulty parameter in any
  contract, CLI, UI, or delegate (grep: no pow/proof-of-work code).
  Registry/social accept any validly signed record; identities are
  free (`Identity::generate`, `common/src/lib.rs:25`).
- Risk: registry shard spam (compounds G-9), discussion spam, report
  spam once reporting exists, name squatting at scale.
- Effort: M (PoW field + verify in registry/social, minting in CLI/UI;
  difficulty tuning is the hard part, not the code).
- Fix: design with G-9 trimming together; contract change, so before
  first publish or accept a re-key.

### G-11. Signed tombstones missing (repo, social, curator, self-takedown)
**Status: missing. Known since v0.1.**
- Claim: MODERATION.md tombstones + publisher self-tombstone;
  ARCHITECTURE.md curator removals are signed tombstones.
- Evidence: `RepoState.tombstones` is `BTreeSet<String>` of bare rev
  ids (`common/src/lib.rs:192`); repo contract rejects/drops them
  (`contracts/repo/src/lib.rs:14,219`). Social is append-only, no
  edit/delete/close (`contracts/social/src/lib.rs:27`). Curator has
  no removal record (G-8). Profile has a signed `tombstone: bool`
  (`common/src/lib.rs:175`) — the only working tombstone.
- Risk: a publisher cannot retract a bad/compromised version; a
  discussion cannot be moderated by its author; curator mistakes are
  only fixable by superseding verdicts.
- Effort: M (common type change + three contracts + clients).
- Fix: batch with G-8/G-9/G-10 contract changes pre-publish.

### G-12. Key backup/export UX: encrypted export exists, users can't reach it
**Status: partial.**
- Claim: ARCHITECTURE.md — secret export ships in v1; operator manual
  — back up `identity.json` + website key offline.
- Evidence: CLI identity is **plaintext** `identity.json` (0600,
  `cli/src/lib.rs:69`); CLI has no export/import/backup command
  (command list `cli/src/lib.rs:1040`). The good encrypted export
  lives only in the delegate (G-4, unwired). Website key backup is a
  manual file copy with no tooling or verification; no restore drill
  documented or tested; `init` silently reuses an existing identity.
- Risk: lost key = lost catalogue/site, the exact failure the design
  says must not happen; plaintext key file is the weakest link on the
  operator's PC.
- Effort: S–M (CLI `export`/`import` reusing delegate crypto,
  backup checklist + restore test in OPERATOR.md).
- Fix: CLI export/import now; delegate export when G-4 lands.

### G-13. Transport integration: pieces work, the loop doesn't close
**Status: partial.**
- Evidence:
  - `push` creates only `local` locators (+ optional HTTPS mirror);
    it never seeds via iroh or adds torrent locators
    (`cli/src/lib.rs:404`). `seed`/`torrent` are manual side commands
    whose tickets/magnets must be hand-copied into a manifest — no
    command does that.
  - `pull` does not re-seed afterwards: "downloaders become seeders"
    (ARCHITECTURE.md, README, launch drafts) is not implemented.
  - BitTorrent is **v1 export only** — no client, no download path,
    `pull` ignores `bittorrent` locators (`cli/src/lib.rs:567`
    handles iroh/https/local only). Docs claim v2.
  - Chunk contract path unused: nothing publishes/pulls ≤32 MiB files
    via chunk contracts; `freenet-chunk` locators are never produced
    or consumed. Chunk encoding is hex-in-JSON, 2× size
    (`common/src/lib.rs:238`), 1 MiB chunks — a 32 MiB file is 32
    contracts and ~64 MiB of state; binary encoding deferred to v2.
  - iroh provider discovery/persistence over weeks unproven
    (ARCHITECTURE.md unverified list); seed process must stay running
    in a terminal (`freeharbour seed` blocks on Ctrl-C).
- Risk: availability depends on HTTPS origin (HF) — continuity claim
  fails precisely when HF delists.
- Effort: M (push --seed wiring, pull-then-seed, locator updates);
  L for torrent download client (or explicitly drop to export-only
  and fix docs).
- Fix: wire iroh into push/pull; decide torrent scope honestly.

### G-14. Registry shard scaling: fixed 256 shards, fat listings, no test
**Status: partial / unproven.**
- Evidence: shard = first byte of sha256(repo_id), fixed 256 instances
  (`common/src/lib.rs:164`); params carry only `{shard}` — no
  sub-shard/version field, so re-sharding means new params = new keys
  (G-3 again). Each listing embeds the full manifest incl. card
  markdown up to 64 KiB (`contracts/registry/src/lib.rs:24`), cap
  3 MiB/shard: worst case ~48 max-card listings fill a shard; typical
  listings (~2–10 KiB) give roughly 30k–300k listings total before
  shards fill — but with G-9's overflow behaviour, "fill" means
  "wipe," and there is no eviction/trim policy. Search requires
  GETting every populated shard (no index/search contract); the
  10,000-listing GET-cost spike (ARCHITECTURE.md) hasn't been run.
- Risk: silent ceiling; spam-accelerated (G-10).
- Effort: M (load test at 10k synthetic listings; slim listing —
  card markdown by hash/blob instead of inline; sub-shard param).
- Fix: measure first, slim listings before publish (re-key), add
  shard-version param now while it's free.

### G-15. CI: no verify-merge, delegate not built, no publish dry-run
**Status: partial.**
- Claim: ARCHITECTURE.md "`fdev verify-merge` runs in CI."
- Evidence: `.github/workflows/ci.yml` runs cargo test, contract WASM
  builds (glob `contracts/*`, so social is included), UI tests,
  tiny-model check. No fdev install, no verify-merge (LIVE-PUBLISH.md
  admits TODO), delegate `--features delegate` never compiled in CI,
  `publish-live.sh --dry-run` not exercised, no clippy/fmt gate.
  DELIVERY.md's verify-merge pass was a one-off local run for the
  original five contracts; social has never been verify-merge checked
  on record.
- Risk: merge-law regression ships silently; delegate bit-rots.
- Effort: S–M (install fdev in runner, captured states per contract).
- Fix: add verify-merge + delegate build + script dry-run jobs.

### G-16. Discovery: no Atlas listing, landing page, domain, or handles
**Status: missing.**
- Claim: ARCHITECTURE.md Discovery — Atlas crawler/curator ask,
  freenet.org apps PR, landing page with no-install gateway demo;
  plan — domain/handle checks before committing.
- Evidence: no Atlas descriptor/submission in repo; no landing page
  (UI is the app, showing demo data); DELIVERY.md v0.2: "Domain/
  handles still Christian's to grab." GitHub repo exists
  (CaptainBlackwave/Freeharbour per DELIVERY.md); nothing else is
  recorded as claimed.
- Risk: name squatting on the exact brand the launch announces;
  nobody can find the hub.
- Effort: S for handles/domain (operator task, may cost money);
  M for landing page; Atlas depends on upstream process (unverified).
- Fix: grab handles/domain before announcing; Atlas ask after G-2.

### G-17. Hybrid Ed25519 + ML-DSA: not started; format lock-in risk
**Status: missing (deferred by design, but no migration path).**
- Claim: ARCHITECTURE.md/plan — hybrid signatures follow Freenet
  guidance.
- Evidence: Ed25519 only (`common/src/lib.rs:25`); `owner_id` is
  derived from the Ed25519 public key, signatures are bare hex with no
  algorithm tag/version field in any record.
- Risk: adding ML-DSA later changes identity derivation or requires a
  parallel identity — a flag day for every repo_id. Acceptable if
  decided now, painful if discovered later.
- Effort: L to implement; S to add alg/version fields now.
- Fix: at minimum version the signature/identity format pre-publish.

### G-18. Spaces: template only; weight-fetch spike not done
**Status: partial (demo), spike missing.**
- Claim: ARCHITECTURE.md — Spaces are native web-container apps,
  transformers.js/WebGPU client inference, vendored assets; iframe
  weight-fetch "unverified — spike comes before any Spaces promise."
- Evidence: `ui/src/space-demo.js` is an in-page Naive Bayes template
  with no weights file, no transformers.js, no WebGPU; dataset
  preview is local CSV/JSONL rendering (`ui/src/dataset.js`). Repo
  kind `space` exists in manifests, but there is no Space packaging,
  publishing, or sandboxing path.
- Risk: low if launch copy stays honest (LAUNCH.md already cuts
  Spaces inference); high if promised.
- Effort: S for the spike (can a sandboxed iframe fetch iroh/HTTPS
  weights under CSP?); L for real Spaces.
- Fix: run spike, keep copy honest until then.

### G-19. Profile/naming/curator-resolution incompleteness
**Status: partial.**
- Evidence: profile state is name/bio/version/tombstone only — no
  links or avatar hash (ARCHITECTURE.md table). Repo card body is
  inline markdown (≤64 KiB), not "YAML inline, body as blob."
  `owner/model` pretty-name resolution through a chosen curator/index
  doesn't exist; CLI resolves exact repo_id or unique local slug
  (`cli/src/lib.rs:128`), UI shows raw owner_id. No multi-curator
  selection anywhere (MODERATION.md calls it a v1 requirement).
- Risk: impersonation/squatting has no user-facing countermeasure;
  profiles look unfinished.
- Effort: M.
- Fix: with G-8 client enforcement work.

### G-20. HARBOUR credits: ledger crate only, no contract, no earning loop
**Status: partial. Not launch-blocking if not promised.**
- Claim: TOKEN.md — v1 signed credits inside Freenet contracts;
  earning verified by random chunk challenges + hash-verified pulls.
- Evidence: `credits/` is a pure crate, not a contract (no
  `#[contract]`, not in `contracts/`, not published, no CLI/UI
  surface). Earn claims need a trusted verifier's countersignature,
  but no verifier service, challenge protocol, or availability
  sampling exists. Rates are hardcoded in code while TOKEN.md says
  rates "are not set in this document" and are set at launch from
  real costs. Team allocation minting deliberately absent. No
  pinning market, gateway Pro, or spend path.
- Risk: launch copy mentioning earning ("seeders earn credits" in
  LocalLLaMA draft) overclaims; securities posture is fine (nothing
  sold) as long as copy stays earned-first/no-price-talk.
- Effort: L (contract wrapper + verifier + challenge loop).
- Fix: keep out of launch claims until the loop exists; counsel
  before any sale/listing step, per TOKEN.md.

### G-21. Docs and launch drafts overclaim vs code
**Status: stale in places. Fix before anything public.**
- README quickstart commands don't exist: `push --name you/tiny-model`
  (real: `--slug`), `pull you/tiny-model`, `verify you/tiny-model`
  (real: `verify <dir> --repo …`), `npm install && npm run dev`
  (zero-dep; `npm run serve`), `serve-registry --catalogue …` (no
  such flag). README says five contracts, BitTorrent v2, "likes and
  discussions hang off the repo contract," HF import "not proven" —
  all superseded by v0.2.
- LAUNCH.md drafts claim 37 seeded models (G-6), SHA-256 on every
  file (G-7 caveats), downloaders become seeders (G-13), seeders earn
  credits (G-20), kill-the-server demo (G-1/G-2).
- LIVE-PUBLISH.md says HF listings "usually fail" publishability —
  stale after hashing (G-7); says five contracts — social missing
  from script is not flagged there.
- ARCHITECTURE.md contract table omits social; "verify-merge runs
  in CI" is false (G-15).
- Effort: S. Fix: one honesty pass after G-1/G-2/G-6 land, and again
  on launch day per LAUNCH.md's own rule.

### G-22. Smaller defects worth fixing in the same passes
- **Push defaults licence to apache-2.0** when README/flags omit it
  (`cli/src/lib.rs:389`) — silently mislabels other people's work;
  require an explicit licence. (S)
- **serve-registry POST endpoints are unauthenticated**
  (`/api/publish` overwrites `pending-publish.json`, `/api/social/*`
  overwrites social files, `cli/src/lib.rs:856`). Loopback bind
  limits exposure, but any local process — and potentially a web page
  POSTing to 127.0.0.1 — can write. Add a token/origin check before
  anyone runs it as a "gateway." (S)
- **Timestamp LWW is gameable**: registry/curator merge trusts
  `updated_unix`; a future-dated listing/verdict can pin itself
  against later honest updates. Prefer counters (branch pointers and
  likes already do). (M, contract change)
- **Common-crate merge helpers diverge from contracts** (registry/
  curator tie-breaking, unsigned repo tombstones merged in
  `common/src/lib.rs:186`): clients using common merge directly get
  different results than contracts. Align or delete. (S)
- **Unverified upstream list** (ARCHITECTURE.md) still open:
  freenet-migrate API, Atlas schema, iroh persistence, node WS API
  under load. librqbit was deliberately not taken — record that as
  decided, not unverified. Each spike is S; schedule before the
  design depends on it. freenet-migrate matters most (G-3).

---

## Recommended fix order

1. **Contract-change batch (before any live publish, one re-key):**
   G-9 trim-to-cap, G-8 hash blocklist + structured tombstone,
   G-11 signed tombstones, G-10 PoW fields, G-14 slim listing +
   shard version, G-17 signature versioning, G-22 counter-based LWW.
   Everything here is cheap now and a flag day later.
2. **Pointer contract + upgrade drill** (G-3), including
   freenet-migrate spike.
3. **CLI network client** (G-1): push/search/pull/social against real
   contracts via pointers; profile/curator/branch minting commands
   (G-5); key export/import (G-12); licence-required push (G-22).
4. **publish-live.sh completion** (G-5): social instances, signed
   profile/curator states, branch pointers, UI config injection.
5. **HF import hardening + seed catalogue** (G-7, G-6): pin revisions,
   resolve Whisper, import 37, seed core bytes.
6. **Live publish + second seed peer + kill-box-1 verification**
   (G-2), supervisor units, backups verified by restore.
7. **Delegate gating, then wiring** (G-4); UI read path over
   contracts (G-1 remainder); curator enforcement in clients
   (G-8/G-19).
8. **CI verify-merge + delegate build** (G-15) — can slot in any time,
   earlier is better.
9. **Handles/domain, Atlas ask, landing page** (G-16); docs/launch
   honesty pass (G-21); announce.
10. **After launch, in order:** gateway + abuse duties before any
    public gateway (G-8), transport loop-closing (G-13), Spaces
    spike (G-18), credits contract + verifier (G-20), ML-DSA
    (G-17), registry load test at 10k (G-14).

Items deliberately **not** launch-blocking if copy stays honest:
Spaces inference, HARBOUR earning, gateway Pro/pinning revenue,
ML-DSA, torrent downloading, chunk binary encoding.
