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
  BitTorrent v2 is the export and secondary path. HTTPS mirrors, including
  the original Hugging Face repo, are fallback locators. Chunked Freenet
  contracts carry only small files, roughly 32 MiB and under: LoRAs,
  embeddings, tiny ONNX models.

The manifest is transport agnostic and signed by the publisher. Any mirror
is trustworthy after the hash check. Downloaders become seeders, so
capacity grows with demand instead of with our server bill.

## Contracts

Contracts are Rust compiled to WASM. Merge must be associative,
commutative, and idempotent. No host clock. Ordered maps only. Every field
that matters is signed. `fdev verify-merge` runs in CI.

| Contract | State | Merge rule |
|---|---|---|
| Profile | Name, bio, links, avatar hash | Single writer, last writer wins, signed |
| Repo | Card YAML inline, body as blob, append only signed version set, branch pointers | Version set unions. Pointers are last writer wins per branch, signed by owner |
| Registry | Index entries pointing at repos | Sharded by repo id hash prefix. Never one hot contract |
| Chunk | Small file chunks, content addressed | Validation is the hash check |
| Curator | Signed lists: featured, hidden, blocklisted hashes | List entries union, removals are signed tombstones |

Likes and discussions are per repo. A discussion post is a signed record.
There is no global feed contract to become a bottleneck or a target.

## Naming honesty

`owner/model` is a claim. It resolves through the index or curator list
you chose to trust. The canonical reference is owner id plus manifest
hash. Two people can claim the same pretty name under different keys. Your
curator decides which one you see. No global consensus means we never
pretend there is one.

## Identity

Keys are held locally. The CLI keyring comes first because it is usable
today. Delegates hold secrets inside Freenet for the web UI. Secret export
ships in v1, because delegate migration is forward only and losing a key
must not mean losing your catalogue. Hybrid Ed25519 plus ML-DSA signatures
follow Freenet guidance.

Ghost Keys as an anti-Sybil gate are deferred to v2 by decision. They cost
users money and minting is centralized. V1 uses proof of work on publish
and report actions, plus curator lists.

## Manifests and trust

A version manifest lists every file: path, size, SHA-256, chunk hashes,
and locators. The publisher signs it. A pull verifies every file against
the manifest before calling it done.

Signed manifests plus malware scanning are a trust feature, not paperwork.
Malicious model payloads are a live problem on every hub. Defaults are
safetensors and GGUF. Pickle based formats get a warning and a scan, or
they do not get listed by the default curator.

## Spaces

Spaces are native Freenet web container apps. Small ONNX models can run
client side with transformers.js and WebGPU. Assets are vendored, because
the sandbox content security policy blocks CDNs. There is no server GPU
and no Gradio parity in v1. Whether a sandboxed iframe can fetch weights
from iroh or HTTPS cleanly is unverified. That spike comes before any
Spaces promise.

## Discovery

Atlas is the Freenet discovery layer. In v1 it is read only and populated
by a crawler and curators. Publisher self submission is still taking
shape. So day one discovery is: crawlable metadata, a curator ask in
River and Matrix, a pull request to the freenet.org apps page, and our own
landing page with a no install demo link through a hosted gateway.

## Upgrades

Any WASM change re-keys a contract. That is the sharpest edge in the
system. We copy the Atlas pattern: a legacy WASM registry, pointer records
so nobody pins a stale contract id, and a CI freshness check. Re-keying
gets drilled before launch, not discovered after it.

## Seeding

Freenet is not archival. At launch, the project runs two seed peers and a
gateway. Peers run in Docker with UDP 31337 open. The local API port 7509
is never exposed publicly. It can read and modify state and keys.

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
