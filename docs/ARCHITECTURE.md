# Architecture

Freeharbour is a model hub on Freenet 1.0. This document is the design as
decided December 28, 2026. Where something is unverified, it says so.

## The core call

Weights do not live in Freenet.

Freenet contract state caps at 50 MiB. Sane guidance is well under 4 MB per
instance. Only subscribing peers hold state, and state nobody wants can be
evicted. That is fine for a registry. It is not a place for gigabytes of
weights.

So the split is:

- **Contracts hold the truth.** Signed registry entries, model cards,
  version manifests with chunk hashes and locators, likes, discussions,
  curator lists, profile data, Spaces UI bundles.
- **Bytes move peer to peer.** iroh-blobs is the primary transport.
  BitTorrent **v1 export** (.torrent + magnet; no bundled torrent
  download client) is a secondary path. HTTPS mirrors, including
  the original Hugging Face repo, are fallback locators. Chunked Freenet
  contracts carry only small files, roughly 32 MiB and under: LoRAs,
  embeddings, tiny ONNX models.

The manifest is transport agnostic and signed by the publisher. Any mirror
is trustworthy after the hash check. The goal is downloaders becoming
seeders so capacity grows with demand; today seeding is explicit, not
automatic after a pull.

## Contracts

Contracts are Rust compiled to WASM. Merge must be associative,
commutative, and idempotent. No host clock. Ordered maps only. Every field
that matters is signed. `fdev verify-merge` runs in CI over the publish
plan's instances (every merge law except the report-only
`state_idempotence` canonicalization finding; see ci.yml).

| Contract | State | Merge rule |
|---|---|---|
| Profile | Name, bio, version, tombstone flag (no links/avatar yet) | Single writer, last writer wins by version, signed |
| Repo | Append-only signed version set (manifest incl. card markdown), branch pointers | Version set unions. Pointers are last writer wins per branch counter, signed by owner |
| Registry | Signed listings (manifest embedded) | Sharded by repo id hash prefix (256 shards). Never one hot contract |
| Chunk | Small file chunks, content addressed, hex-in-JSON | Validation is the hash check |
| Curator | Signed per-repo verdicts: endorse / hide / flag + reason | Per repo, newest verdict wins. UI enforces followed curators; hide is a view, not a delete |
| Social | Per-repo discussions + likes as signed records | Union of records; likes counted per signer |
| Pointer | Owner-signed record naming current registry shard / curator / social / UI addresses + legacy addresses | Highest sequence wins; legacy entries union. Clients pin this key |

There are seven contracts. There is no global feed contract to become a
bottleneck or a target.

## Naming honesty

`owner/model` is a claim. It resolves through the index or curator list
you chose to trust. The canonical reference is owner id plus manifest
hash. Two people can claim the same pretty name under different keys. Your
curator decides which one you see. No global consensus means we never
pretend there is one.

## Identity

Keys are held locally. The CLI identity comes first because it is usable
today. The delegate holds secrets inside Freenet for web apps: it answers
only origin-allowlisted apps (allowlist in its parameters; empty means
deny everyone) and requires user confirmation via `RequestUserInput`
for sign / export / import / remove. Encrypted secret export exists in
the delegate, because losing a key must not mean losing your catalogue.
In-browser publish is not wired yet — the delegate can sign, but the page
does not yet build signed listings. Hybrid Ed25519 plus ML-DSA
signatures follow Freenet guidance (not started).

Ghost Keys as an anti-Sybil gate are deferred to v2 by decision. They cost
users money and minting is centralized. Curator lists are the v1
moderation layer; proof of work on publish/report is design intent —
check docs/GAPS.md for what is actually implemented before claiming it.

## Manifests and trust

A version manifest lists every file: path, size, SHA-256, chunk hashes,
and locators. The publisher signs it. A pull verifies every file against
the manifest before calling it done.

Signed manifests plus malware scanning are a trust feature, not paperwork.
Malicious model payloads are a live problem on every hub. Defaults are
safetensors and GGUF. Pickle based formats get a warning and a scan, or
they do not get listed by the default curator.

## Spaces

Spaces are meant to be native Freenet web container apps. Small ONNX
models could run client side with transformers.js and WebGPU. Assets
must be vendored, because the sandbox content security policy blocks
CDNs. There is no server GPU and no Gradio parity in v1.

**What exists today:** a clearly-labelled in-page template
(`ui/src/space-demo.js`): a tiny Naive Bayes sentiment model trained in
the page, pure JS, no weights file, no transformers.js, no WebGPU, no
network fetch. Dataset preview is local CSV/JSONL rendering. There is
no Space packaging, publishing, or sandboxing path yet.

**Spike note (G-18, checked Dec 29, 2026):** the open question is
whether a sandboxed Space iframe under the gateway CSP can fetch model
weights from HTTPS or an iroh gateway at runtime, and at what size that
stops being reasonable. What was checked: the UI build already forbids
external asset references (CDN scripts/styles fail `npm run build`), so
any transformers.js runtime would have to be vendored into the Space
bundle; no weights-fetch test has been run against a real gateway, and
no CSP header from a live gateway has been captured, because nothing is
published live yet. So: **unverified**. The spike, once a UI is live on
a gateway, is: publish a throwaway Space that (1) loads a vendored
transformers.js, (2) fetches a small ONNX weights file from an HTTPS
locator, (3) runs one inference, and record CSP/console/network
results. Until that passes, launch copy must not promise Spaces
inference.

## Discovery

Atlas is the Freenet discovery layer. In v1 it is read only and populated
by a crawler and curators. Publisher self submission is still taking
shape. So day one discovery is: crawlable metadata, a curator ask in
River and Matrix, a pull request to the freenet.org apps page, and our own
landing page with a no install demo link through a hosted gateway.

## Upgrades

Any WASM change re-keys a contract. That is the sharpest edge in the
system. The pointer contract is the mitigation that exists: clients pin
the pointer key and read current shard/curator/social/UI addresses from
its signed record, which also carries legacy addresses. The UI already
resolves through it when configured. Re-keying gets drilled before
launch (docs/UPGRADE-DRILL.md), not discovered after it.

## Seeding

Freenet is not archival. The launch plan is two seed peers and a
gateway; neither is running yet (nothing is published live). Seed peers
need UDP 31337 open. The local API port 7509 is never exposed publicly.
It can read and modify state and keys.

As independent seeders arrive, the share served by project peers should
fall. That number is a headline metric. Over half served by non-project
peers is the first real proof the design works.

## Unverified, with cheap tests

- freenet-migrate API surface for contract upgrades.
- Atlas descriptor and self submission schema.
- iroh-blobs provider discovery and persistence over weeks, not hours.
- librqbit audit posture for the BitTorrent path.
- Node websocket API behaviour for CLI clients under load.
- Browser weight fetching from a sandboxed Spaces iframe.
- Registry shard GET cost at 10,000 listings.

Each gets a small spike before the design depends on it.
