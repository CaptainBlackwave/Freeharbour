# Freeharbour delivery — Dec 28, 2026

Built in parallel (contracts / CLI / UI / seed+docs / credits), integrated and
verified by the coordinator. Everything below was actually run on the build VM.
Nothing was posted publicly. No GitHub repo exists yet (Christian creates it).

## What works, proven

### Rust workspace — 40 tests pass
`cargo test --workspace` → all green:
- common 3 (sign/verify/tamper, registry merge, chunk validate)
- CLI 4 integration (init→push→search→pull→verify, tamper both ways,
  import licence gate, serve-registry over TCP)
- credits 12 (rates, vesting, earn→transfer→spend, double-spend, replay,
  forgery rejection, merge laws, supply cap)
- contracts 21 (profile 5, repo/registry/chunk/curator 4 each: empty state,
  merge idempotent+commutative, tampered/unsigned/foreign rejected, delta)

### Contracts compile to WASM + merge-verified in real Freenet runtime
`cargo build --release --target wasm32-unknown-unknown --features contract`
- chunk 221,011 B · profile 295,357 B · curator 341,684 B ·
  registry 426,096 B · repo 470,102 B
- `fdev verify-merge` → "no merge-law violations found" for all 5.

### Published to a local Freenet 1.0 node and read back
freenet 1.0.0 + fdev 0.3.344 installed from freenet.org installer.
Local node on :7509, registry contract published with shard params and a
real signed listing as initial state:
- Contract key: `9gmbDsn5mdjd8BJcLaySZbjow6cZ2FXdocvf1xPAdFx9`
- "Contract published successfully"
- `fdev execute get` → 3,614 bytes, state roundtrip byte-identical (JSON-equal)

### CLI end-to-end demo
```
freeharbour init --name Christian        # owner_id 226513d850388379
freeharbour push examples/tiny-model --slug tiny-model
  repo_id: 226513d850388379/tiny-model
  rev_id:  ad5ec332ee9446b4aa75e7238212893ab496c943a799cb583452e93ce48870ad
freeharbour search tiny                  # table hit, apache-2.0
freeharbour pull 226513d850388379/tiny-model --out pulled
freeharbour verify pulled --repo 226513d850388379/tiny-model   # OK all files
diff -r examples/tiny-model pulled       # identical
```

### Web UI
Zero-dependency, no CDN (gateway-CSP safe). `npm test` 7/7, `npm run build` ok.
Served on :5173, proxied live registry from CLI `serve-registry` on :8787 —
curl verified listings through both. Browse/search/filter/sort, repo detail,
safe markdown, files table, copyable pull command, demo-seed fallback,
Freenet WS probe stub with graceful fallback.

### Seed catalogue + docs
37 permissive models (25 Apache-2.0, 12 MIT; 33 licence-verified, 4 Whisper
flagged), mirroring rules, README, ARCHITECTURE / TOKEN / MODERATION /
LAUNCH docs (River/HN/LocalLLaMA drafts, unposted, awaiting Christian approval).

### HARBOUR credits
Earned-first ledger: pinning earn rate 10 HARBOUR/GB-month + 1/GB served,
spend 15/GB-month burned, 100M cap, team ≤10% vesting, verifier-countersigned
earn claims (no self-minting), deterministic merge/replay. No sale path.

## How to run
```bash
export PATH="$HOME/.cargo/bin:$HOME/.local/bin:$PATH"
cargo test --workspace
cargo build --release -p freeharbour-cli
./target/release/freeharbour init --name Christian
./target/release/freeharbour push examples/tiny-model --slug tiny-model
./target/release/freeharbour search tiny
./target/release/freeharbour serve-registry --port 8787 &
cd ui && npm run serve        # http://127.0.0.1:5173
# contracts:
cargo build --release --target wasm32-unknown-unknown --features contract \
  -p freeharbour-contract-registry   # (etc.)
freenet local &               # local node :7509
fdev -p 7509 publish --code target/wasm32-unknown-unknown/release/freeharbour_contract_registry.wasm \
  --parameters params.json --subscribe contract --state state.json
```

## Remaining gaps (honest)
1. **Live network publish not done** — only local node. Needs seed peers on
   Christian's servers, then publish all 5 contracts + UI web container,
   Atlas listing request. Contract keys will differ per params/shard.
2. **iroh/BitTorrent transport not implemented** — locators exist in the
   manifest; bytes currently move via local blobs + HTTPS. Large-model
   swarm download is the big v1.1 piece.
3. **Live HF import unproven** — huggingface.co unreachable from build VM;
   licence gate + manifest builder unit-tested, graceful failure verified.
4. **Delegate signing not built** — CLI keyring first (per decision);
   UI publish flow needs delegate. UI is browse/read + pull command.
5. **Signed tombstones** need a common-type change (bare strings rejected
   by repo contract by design).
6. **Spaces inference, datasets viewer, discussions UI** — cut from v1.
7. **Chunk data hex-in-JSON** (2× size); binary encoding is v2.
8. Domain/handle checks + GitHub repo creation are Christian's steps.
9. Launch posts are drafts only. Nothing public. No token sale, ever,
   without counsel (see docs/TOKEN.md).

## v0.2 — Dec 28, 2026 evening (gaps closed)

Built in parallel (transport / delegate+social / UI / scripts), integrated
and verified by coordinator. Christian approved building/testing in this
workspace explicitly. Repo: https://github.com/CaptainBlackwave/Freeharbour

### Proven
- **58 Rust tests + 16 UI tests pass** (`cargo test --workspace` exit 0; `npm test` 16/16).
- **iroh-blobs transport** (iroh 1.7.0, iroh-blobs 0.105.0): two-endpoint
  transfer of 700KB file + directory collection from ticket string alone,
  byte-identical, tampered ticket refused. CLI: `seed`, `fetch`, pull via
  iroh locators. TCP fallback same ticket shape (`--no-default-features`).
  Note: sandbox UDP is EPERM; test passed via n0 relay + proxy_from_env.
- **BitTorrent export**: .torrent + magnet generation, piece verify,
  corruption detection. CLI `torrent` proven on examples/tiny-model
  (infohash 303136c9...). librqbit deliberately not taken (heavy, secondary).
- **Delegate crate**: keyring, sign/verify (common scheme), Argon2id +
  XChaCha20-Poly1305 encrypted export/import (no plaintext export),
  JSON request protocol, `#[delegate]` wrapper behind feature, WASM builds.
  SECURITY TODO: wrapper must gate sign/export behind user confirmation /
  origin allowlist before production.
- **Social contract** (discussions+likes, multi-author signed, LWW likes):
  6 tests, release WASM 430,028 B. UI discussions/likes + CLI
  `/api/social/<repo>` + `POST /api/publish` endpoints smoke-tested live.
- **UI**: publish flow, dataset preview (CSV/JSONL, escaped), Spaces
  client-side inference template (in-page Naive Bayes, no CDN).
- **HF import proven live**: all-MiniLM-L6-v2 metadata HTTP 200, real CLI
  import 30 files; CLI now hashes small non-LFS files at import so listings
  are contract-publishable. Earlier "unreachable" was a transient timeout.
- **Example model generation script** byte-identical (`scripts/gen-tiny-model.py --check`, in CI).
- **CI workflow** (.github/workflows/ci.yml): cargo test, contract WASM
  builds, UI tests, tiny-model check. Publishes nothing.

### Live Freenet publish — attempted, blocked on this VM
`freenet network` fails: "no configured gateway address could be resolved /
io error: Operation not permitted (os error 1)" — VM egress blocks gateway
resolution/UDP. One-command runbook+script ready for Christian's SSD boxes:
`scripts/publish-live.sh --yes` (dry-run tested; 7509 loopback-only,
readback-verified, gateway mode opt-in). See docs/LIVE-PUBLISH.md.
No public announcements made.

### Remaining honest gaps
1. Live-network publish + Atlas listing (needs SSD box run above).
2. Delegate origin/user-confirmation gating; delegate manifest format.
3. Signed tombstones (repo + social edit/delete).
4. Chunk hex-in-JSON (2x); binary encoding v2.
5. Domain/handles still Christian's to grab.
6. Launch posts drafts only. No token sale without counsel.

## v0.3 — pointer contract + gap audit (Dec 29, 2026)
- Pointer contract (`contracts/pointer/`): owner-signed stable signpost,
  LWW by sequence, individually-signed legacy union, forgery rejected.
  7 tests, release WASM 391,179 B, `fdev verify-merge` 120/120 held.
- CLI: `pointer sign|params|show`, `sign-profile`, `sign-curator`,
  `sign-branch` (secret never leaves CLI).
- publish-live.sh: builds in dry-run too, includes social + pointer,
  signed profile/curator/repo-main states, pointer sequence increments
  and previous manifest keys become legacy. Dry-run verified: 7 instances.
- Upgrade drill actually run on local node: `scripts/upgrade-drill.sh`,
  DRILL PASS (docs/UPGRADE-DRILL.md with real output).
- Architecture gap audit: docs/GAPS.md (22 ranked gaps; top: no client
  talks to Freenet contracts yet, delegate ungated, seed catalogue not
  seeded, state-cap overflow wipe) + docs/OPERATOR.md plain-English manual.
- Tests: 65 Rust + UI suite green.

## v0.4 — gap-fix pass, Dec 29, 2026

Christian directed "Get those gaps fixed in Freeharbour" after the v0.3
audit (docs/GAPS.md). Fixed and proven in this pass:
- Contract safety: deterministic trim-to-cap (no overflow wipe), signed
  tombstones (repo/curator/social), curator hash blocklist + feature/remove
  verdicts, PoW on registry listings (16 bits) and social posts (14 bits),
  shard_version param, 16KiB registry card cap, sig_version/identity
  versioning, counter-first LWW. fdev verify-merge clean on all 7 contracts.
- CLI network client: push/search/pull --network against a local Freenet
  node, proven end-to-end (push --seed --network, fresh-home search, pull
  via iroh + reseed, sha256 verified). Key export/import (encrypted).
  Push requires explicit licence. serve-registry token/origin gated.
- HF import hardened: pinned revisions, LICENSE checked, unhashed files
  fail loudly, owner in slug. Seed catalogue: all 37 revisions pinned,
  batch import command (licence-verified only, 4 Whisper skipped/flagged);
  weights NOT downloaded — metadata/listings only.
- Transport loop: push --seed adds iroh+magnet locators, pull --reseed.
- Delegate gated: origin allowlist + user confirmation for sign/export/
  import/remove; foreign origins denied everything.
- UI read path un-stubbed: pointer → shards → merge over node WebSocket,
  curator hide/endorse enforcement, multi-curator toggle. In-browser
  publish honestly disabled (use CLI).
- CI: delegate build, publish dry-run, verify-merge jobs added locally
  (ci.yml cannot be pushed via push-files; land via GitHub directly).
- Docs/launch drafts honesty pass.

Tests: cargo test --workspace 93 passed (1 ignored network test, run
manually against local node: pass), UI 24/24, upgrade drill PASS.
Still open (see docs/GAPS.md status update): live publish + second seed
peer (Christian's PC/server), handles/domain/Atlas, public gateway +
abuse duties, credits contract/verifier, Spaces inference, ML-DSA,
torrent download client, seed weights seeding, in-browser publish.
