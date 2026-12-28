# Freeharbour

**v0.2 (Dec 28, 2026):** iroh-blobs transport + BitTorrent export, delegate signing with encrypted export, discussions/likes contract + UI, publish flow, dataset preview, Spaces template, live HF import, CI. 58 Rust + 16 UI tests. Live Freenet publish script ready for a real server (VM egress blocks gateway join). See DELIVERY.md.

The model hub nobody can shut down.

Freeharbour is a Hugging Face alternative built on Freenet 1.0. Model
cards, version manifests, likes, discussions, and curator lists live in
signed Freenet contracts. The weights themselves move peer to peer. There
is no central server to delist from, gate, acquire, or switch off.

Canadian spelling is the brand. Freeharbour, with a u.

## Why

Open weights are only open while the host keeps hosting them. Repos get
gated. Repos get delisted. Companies get acquired. A hub with one owner is
a single point of failure for the whole open model ecosystem.

Freeharbour splits the problem in two. The registry is small, signed, and
replicated by Freenet. The bytes are big, content addressed, and served by
whoever has them. A signed manifest lists chunk hashes and locators, so
any mirror can be trusted after a hash check. Downloaders become seeders.
Capacity grows with demand.

## Architecture

```
  publisher                    Freenet network                  downloader
  ---------                    ---------------                  ----------
  freeharbour push  ------>    repo contract        <------     freeharbour pull
  signs manifest               (card, versions,                 verifies SHA-256
  with own key                  manifest hashes)                against manifest
                                    |
                               registry shards
                               (search index,
                                sharded by hash)
                                    |
                               curator lists
                               (moderation and
                                discovery)
                                    |
  weights bytes  ============  iroh-blobs (primary)  ===========>  local disk
                               BitTorrent v2 (export)
                               HTTPS mirrors (fallback,
                               including the origin)
                               Freenet chunks (only
                               small files, ~32 MiB cap)
```

Hard constraints that shape the design:

- Freenet contract state caps at 50 MiB, and sane guidance is well under
  4 MB per instance. Weights do not live in contracts, except tiny files
  like LoRAs and embeddings.
- Only subscribing peers hold state. Unused state can be evicted.
  Availability follows demand plus pinning. We say that out loud.
- Contracts are Rust WASM with CRDT style merge. Every field is signed.
  No host clock. Deterministic merge or it does not ship.
- `owner/model` is a claim, resolved by the index or curator you choose.
  The canonical reference is owner id plus manifest hash. No global
  consensus means no fake truth.

Full detail in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Quickstart

Build the CLI:

```sh
cargo build --release -p freeharbour-cli
# binary lands at target/release/freeharbour
```

Publish the example model, find it, pull it back:

```sh
freeharbour init
freeharbour push examples/tiny-model --name you/tiny-model
freeharbour search tiny-model
freeharbour pull you/tiny-model
freeharbour verify you/tiny-model
```

Mirror a permissively licensed model from Hugging Face into the seed set:

```sh
freeharbour import hf:HuggingFaceTB/SmolLM2-135M-Instruct
```

See [seed/README.md](seed/README.md) for the mirroring rules. Unmodified
files, licence and attribution retained, pinned revision, SHA-256 per
file. Permissive licences only.

Run the web UI and a registry peer:

```sh
# browse UI (TypeScript, talks to a local Freenet node)
cd ui && npm install && npm run dev

# serve registry shards and seed the catalogue from this machine
freeharbour serve-registry --catalogue seed/catalogue.json
```

## Contracts

| Contract | Job |
|---|---|
| `profile` | Single writer profile, last writer wins, signed. |
| `repo` | One per model, dataset, or space. Append only signed version set, branch pointers, card YAML inline, body as blob. |
| `registry` | Search index, sharded by repo id hash prefix. Never one hot contract. |
| `chunk` | Content addressed small file chunks. Validation is a hash check. |
| `curator` | Signed curator lists. Moderation and discovery without a global delete button. |

Likes and discussions hang off the repo contract. Identity keys are held
locally, with secret export from day one. Ghost Keys as an anti-Sybil gate
are a v2 decision. V1 uses proof of work plus curator lists.

## HARBOUR credits

HARBOUR is the credit that keeps models alive. Seeders and pinners earn it
for verified storage and bandwidth served. Publishers and curators earn it
for catalogue work. It is spent on pinning, gateway Pro, featured
listings, inference routing, and bounties.

Earned first. Not sold at launch. No ICO, no presale, no price talk.
V1 is signed credits inside Freenet contracts. Any public token step waits
for real usage and Canadian securities counsel. Detail in
[docs/TOKEN.md](docs/TOKEN.md).

## Status, honestly

Early. Freenet 1.0 shipped December 25, 2026. This repo started December
28, 2026. What exists today:

- Workspace layout: common types, CLI, credits, five contracts, UI, seed
  catalogue, docs, example model.
- Seed catalogue: 37 small permissively licensed models, licence checked
  where marked, unverified entries flagged in the data.
- Design docs for architecture, token, moderation, and launch.

What does not exist yet, or is not proven:

- No public launch. No Atlas listing yet. No gateway running yet.
- CLI, contracts, credits, and UI are built and tested (see DELIVERY.md).
  The registry contract was published to a local Freenet 1.0 node and read
  back byte-identical. Publishing to the live network, Atlas listing, and
  iroh/BitTorrent weight transport are the next steps, not done yet.
- Live Hugging Face import is implemented but was not proven from the build
  VM (huggingface.co unreachable there); licence gating is unit-tested.
- Spaces inference, datasets, and large model native hosting are cut
  from v1. Small models, LoRAs, and GGUF quants of permissive bases first.
- Freenet scale is unproven, there is no mobile client, and the network
  is small. A hosted gateway and the CLI carry the first users.
- Availability is not archival. If nobody pins a model, it can fade.
  Pinning is the product, and HARBOUR exists to pay for it.

Moderation design, including gateway operator duties in Canada, is in
[docs/MODERATION.md](docs/MODERATION.md). Launch drafts are in
[docs/LAUNCH.md](docs/LAUNCH.md). They are drafts. Nothing has been posted.

## Licence

MIT. The models in the seed catalogue keep their own licences. See
[seed/README.md](seed/README.md).
