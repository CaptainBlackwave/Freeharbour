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
