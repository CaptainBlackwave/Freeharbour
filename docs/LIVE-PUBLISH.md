# Freeharbour live publish — operator runbook

How to take Freeharbour from "proven on a local node" (DELIVERY.md) to
published on the live Freenet network from Christian's SSD boxes, and how
to prove the Hugging Face import path. Nothing in here has been run
against the live network yet, and nothing has been announced publicly.
Launch posts stay drafts (docs/LAUNCH.md) until Christian says go.

## The one command

On the seed box, from a checkout of this repo:

```sh
# prerequisites (once): Rust + wasm32 target, Node 20, Freenet 1.0 + fdev
# from freenet.org, and a Freeharbour identity with at least one push:
cargo build --release -p freeharbour-cli
./target/release/freeharbour init --name Christian
./target/release/freeharbour push examples/tiny-model --slug tiny-model

# publish everything to the live network:
scripts/publish-live.sh --yes
```

`scripts/publish-live.sh` does, in order:

1. Builds the seven contracts for `wasm32-unknown-unknown`
   (`--features contract`): profile, repo, registry, chunk, curator,
   social, pointer.
2. Generates params + initial states under
   `$FREEHARBOUR_HOME/live-publish/` (default `~/.freeharbour/live-publish/`)
   from the local identity and local registry — see "What gets published".
3. Computes every contract key up front (`fdev get-contract-id`; a key is
   a pure function of WASM + params) and prints the plan.
4. Starts a Freenet **network** node if one is not already answering,
   with the client API bound to `127.0.0.1:7509` only, UDP 31337 for
   peer traffic. Waits for it to answer before publishing.
5. Publishes each contract with `fdev publish --subscribe contract`
   (subscribing is what keeps this peer holding the state), then reads
   each one back with `fdev execute get` and fails loudly if the
   readback JSON differs from the state that was published.
6. Builds the UI (`cd ui && npm run build`, zero-dependency, no CDN
   assets) and publishes `ui/dist` as a Freenet website/web container
   (`fdev website init freeharbour` once, then
   `fdev website publish --key freeharbour ui/dist`).
7. Writes `live-publish.json` (contract keys, UI result, node ports)
   next to the per-contract publish/readback logs.

Useful flags: `--dry-run` (plan + contract ids only; starts no node,
publishes nothing), `--skip-build`, `--skip-ui`. Without `--yes` it asks
for confirmation on a terminal and refuses to run unattended.

## What gets published

Contracts are parameterized instances, not singletons, so "all contracts"
means one instance of each type, seeded from local state:

| Instance | Params | Initial state |
|---|---|---|
| `profile` | local `owner_id` + `public_key` | uninitialized (empty) — see gaps |
| `curator` | local `curator_id` + `public_key` | uninitialized (empty) — see gaps |
| `repo-<slug>` | `repo_id`, owner, public key, per publishable listing | signed manifest as the sole version, no branch pointers |
| `registry-shard-<n>` | `{"shard": n}` for each shard holding a publishable listing (shard 0 if none) | that shard's signed listings |
| `chunk-tiny-model` | sha256 of `examples/tiny-model/model.safetensors` | the 1,097 placeholder bytes, hex-in-JSON |
| `social-<slug>` | per publishable listing | discussions/likes state for that repo |
| `pointer` | owner public key | signed record naming the shard/curator/social/UI addresses above — **the address clients pin** |
| UI website | `fdev website` signing key `freeharbour` | `ui/dist` static site + `freeharbour-config.json` (pointer + shard addresses) so the UI reads live contracts, not demo data |

A listing is *publishable* only if every file in its manifest has a
hex64 sha256 — the registry and repo contracts reject anything else.
HF import hashes small non-LFS files at import time and records HF's
LFS sha256 for large files, so a typical import is publishable; the
script still skips (loudly) any listing with an unhashed file instead
of publishing a state the contracts would refuse.

There are 256 possible registry shards. Day one only shards that hold
listings get published; publish more shards as listings land in them
(re-running the script is idempotent in effect: same WASM + params =
same contract key, state merges).

## Seed peers: the two-box setup

Freenet is not archival: state lives on subscribing peers and can be
evicted when nobody wants it. Availability at launch = the project seed
peers plus whoever pins. Plan (docs/ARCHITECTURE.md): **two seed peers
and a gateway**.

- Run `scripts/publish-live.sh --yes` on box 1. It subscribes, so box 1
  holds and serves the state.
- Run the same script on box 2 with the same identity/registry (copy
  `~/.freeharbour/identity.json` + `registry.json` over a private
  channel, or push the same models there). Same params → same contract
  keys → box 2 subscribes to the same instances and becomes the second
  holder. Verify from box 2 that readback succeeds *before* trusting
  that the network, not just box 1's disk, has the state.
- Open **UDP 31337 inbound** on both boxes (or set `NETWORK_PORT`).
  A peer that cannot receive UDP still works through gateways, but a
  seed peer should be directly reachable.
- Gateway mode (accepting connections from other nodes) is opt-in:
  `FREEHARBOUR_GATEWAY=1 PUBLIC_NETWORK_ADDRESS=<public ip/host> PUBLIC_NETWORK_PORT=31337 scripts/publish-live.sh --yes`.
  Extra explicit gateway peers can be passed with
  `FREEHARBOUR_GATEWAY_PEERS='--gateway 1.2.3.4:31337,<pubkey> ...'`.
  A plain network node already joins via the network's gateway index;
  gateway mode is for being infrastructure, decide deliberately.
- Keep the nodes running under a supervisor (systemd unit or Docker
  with a restart policy) once the manual publish is proven. The script
  starts the node with `nohup` and records pid/log under
  `~/.freeharbour/live-publish/`; it does not install a service.
- Back up, offline: `~/.freeharbour/identity.json` (the publisher key)
  and `~/.config/freenet/website-keys/freeharbour.toml` (the UI site
  key — losing it loses the site address; there is no recovery).
  Never commit either; `.gitignore` already covers `*.key` and
  `.freeharbour/`, but the website key lives outside the repo.

## ⚠️ Never expose port 7509 publicly

Port 7509 is the node's local HTTP/WebSocket client API. Anything that
can reach it can read and modify contract state, identities, and keys —
freenet's own `--help` says exactly this. Rules:

- Bind loopback only: the script passes `--ws-api-address 127.0.0.1`
  explicitly, and aborts if an already-running node has 7509 bound to a
  non-loopback address.
- No port-forward, no `0.0.0.0` bind, no public reverse proxy to 7509,
  no `--allowed-source-cidrs` widening on a seed box. (Hosted/gateway
  mode with a same-host TLS proxy is a separate, deliberate design —
  see docs/MODERATION.md gateway duties — not a flag to flip casually.)
- The only inbound port a seed peer needs is **UDP 31337**.
- Administer the box over SSH/Tailscale; talk to the node from the box
  itself (`fdev -p 7509 ...`, `curl http://127.0.0.1:7509/`).

## Verify like a visitor, not like the publisher

Readback in the script proves the publishing node holds the state. It
does not prove the network does. Before announcing anything:

1. On the second box (or any other machine with Freenet), fetch each
   contract key from `live-publish.json`:
   `fdev -p 7509 execute get <key> -o /tmp/state.json` and diff against
   `~/.freeharbour/live-publish/states/<name>.json` from box 1.
2. Open the UI website through the second box's local node in a real
   browser, phone-size included. Check browse/search/detail render and
   the copyable `freeharbour pull <repo_id>` command is right.
3. Kill box 1's node and repeat 1–2. That is the demo that matters
   (docs/LAUNCH.md) and the proof seeding works.
4. Only then: Atlas listing request / curator ask, landing page, and
   the launch drafts — each still needs Christian's explicit go.

## Hugging Face import proof

`scripts/hf-import-proof.py` fetches HF metadata for a permissive model,
licence-checks it, runs the real CLI import in a throwaway
`FREEHARBOUR_HOME`, and reads the signed listing back. Metadata +
https locators only; weights are never downloaded.

Proven live from the build VM on 2026-12-28 with
`sentence-transformers/all-MiniLM-L6-v2`:

- First attempt: `curl` to
  `https://huggingface.co/api/models/sentence-transformers/all-MiniLM-L6-v2?blobs=true`
  timed out after 20.0s, 0 bytes received (curl exit 28, HTTP 000).
- Immediate retry: **HTTP 200 in 0.56s, 10,818 bytes.** Licence
  `apache-2.0` (cardData + `license:apache-2.0` tag), revision
  `1110a243fdf4706b3f48f1d95db1a4f5529b4d41`, pipeline
  `sentence-similarity`, 30 files; `model.safetensors` is 90,868,376
  bytes with LFS sha256
  `53aa51172d142c89d9012cce15ae4d6cc0ca6895895114379cacb4fab128d9db`.

So egress to huggingface.co from the build VM works but is flaky — the
earlier "unreachable" note in DELIVERY.md/README.md was a transient
timeout, not a hard block. The proof script retries (default 3). The
CLI import itself does a single curl with a 30s cap, so a flaky first
try there just means re-run the import.

Update since that proof: import now hashes small non-LFS files at
import time, so imported listings are normally contract-publishable.
Any file that still has no recorded sha256 is skipped at publish and
marked unverified at pull — check the import output before trusting a
listing.

## CI

`.github/workflows/ci.yml` runs on push/PR: `cargo test --workspace`,
WASM builds for every crate under `contracts/`, the delegate WASM build
(`--features delegate`) + its gate tests, UI `npm test` + `npm run
build`, a tiny-model fixture check, a publish-script **dry-run** job
(plan + contract ids + UI config from a throwaway identity; starts no
node, publishes nothing), and `fdev verify-merge` over every instance
in that plan plus the empty state (all merge laws except the
report-only `state_idempotence` canonicalization finding — see the
comment in ci.yml). CI never publishes anything. Note: workflow-file
changes cannot be pushed with every tool; if a push path rejects
`.github/workflows/ci.yml`, land it through GitHub directly.

## Known gaps before this is a launch

- **Profile/curator publish uninitialized.** Signed profile/curator
  states need CLI (or delegate) commands to mint; the publish script
  deliberately does not read the secret key to sign in shell/python.
- **No branch pointers** on repo instances (same signing reason);
  versions are present and signed, `main` pointer comes with the CLI
  command that signs it.
- **Seed catalogue not imported/seeded.** The 37 models are a list;
  launch copy must use the real count once they are.
- **Re-keying**: any WASM change changes every contract key. Record
  keys from `live-publish.json` in the legacy-WASM/pointer registry
  (docs/ARCHITECTURE.md "Upgrades") before announcing, and drill an
  upgrade before launch, not after.
- **Atlas** descriptor/self-submission is still unverified upstream;
  treat listing as a manual ask (River/Matrix curator, freenet.org
  apps page PR), per docs/ARCHITECTURE.md "Discovery".
- BitTorrent is v1 export only (no download client). The delegate is
  origin-gated with user confirmation, but it is not registered/
  published by this script and in-browser publish is not wired; the UI
  publish form is a draft + CLI pointer. HARBOUR credits have no
  earning loop. Live publish does not close those; it makes the
  registry/UI real while they land.
