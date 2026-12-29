# Freeharbour

**Status (Dec 29, 2026):** seven contracts (profile, repo, registry, chunk, curator, social, pointer), local CLI, iroh-blobs transport, BitTorrent **v1 export only** (no torrent download client), origin-gated delegate signing with encrypted export, UI that reads registry shards from a local Freenet node via the pointer config, live HF import (proven against huggingface.co), CI including `fdev verify-merge`. **Nothing has been published to the live Freenet network yet, and the 37-model seed catalogue is a list, not yet imported or seeded.** See DELIVERY.md and docs/GAPS.md for the honest gap list.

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
any mirror can be trusted after a hash check. The design goal is that
 downloaders become seeders; today seeding is an explicit step (`seed`
 command / push seeding), not automatic after every pull.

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
                               BitTorrent v1 (export only:
                               .torrent + magnet, no client)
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
freeharbour init --name you
freeharbour push examples/tiny-model --slug tiny-model
freeharbour search tiny-model
freeharbour pull tiny-model            # or the full <owner_id>/tiny-model repo_id
freeharbour verify <dir-you-pulled-to> --repo tiny-model
```

Mirror a permissively licensed model from Hugging Face into the seed set:

```sh
freeharbour import hf:HuggingFaceTB/SmolLM2-135M-Instruct
```

See [seed/README.md](seed/README.md) for the mirroring rules. Import is
metadata + HTTPS locators (weights are not downloaded), licence-gated to
permissive licences, and proven live against huggingface.co. Small
non-LFS files are hashed at import; large LFS files carry HF's recorded
SHA-256. Treat any file without a recorded hash as unverified.

Run the web UI and a registry peer:

```sh
# browse UI (zero-dependency plain JS; no install step)
cd ui && npm run serve        # http://127.0.0.1:5173
cd ui && npm test             # UI unit tests

# serve your local registry to the UI / other local tools
freeharbour serve-registry --port 8787
```

With a `freeharbour-config.json` next to the UI (the publish script
writes one: pointer address + registry shard addresses), the UI reads
the registry and curator lists straight from your local Freenet node
over its WebSocket API. Without it, the UI falls back to the CLI
registry, then to bundled demo data — and says which one you are seeing.

## Contracts

| Contract | Job |
|---|---|
| `profile` | Single writer profile, last writer wins, signed. |
| `repo` | One per model, dataset, or space. Append only signed version set, branch pointers, card YAML inline, body as blob. |
| `registry` | Search index, sharded by repo id hash prefix. Never one hot contract. |
| `chunk` | Content addressed small file chunks. Validation is a hash check. |
| `curator` | Signed curator verdicts (endorse / hide / flag). Moderation and discovery without a global delete button; the UI enforces the curators you follow. |
| `social` | Per-repo discussions and likes as signed records. |
| `pointer` | The stable signpost clients pin: signed record naming the current registry shard, curator, social, and UI addresses, so other contracts can be upgraded/re-keyed. |

Identity keys are held locally; the delegate holds them inside Freenet
for web apps, answers only origin-allowlisted apps, and asks the user to
confirm signing/export/import/remove. Encrypted secret export exists in
the delegate. Ghost Keys as an anti-Sybil gate are a v2 decision.

## HARBOUR credits

HARBOUR is the planned credit for keeping models alive: seeders and
pinners would earn it for verified storage and bandwidth, spent on
pinning and convenience. **Today it is only a tested ledger crate.**
There is no credits contract, no verifier, and no way to earn or spend
anything yet — do not promise earning to anyone.

Earned first. Not sold at launch. No ICO, no presale, no price talk.
Any public token step waits for real usage and Canadian securities
counsel. Detail in [docs/TOKEN.md](docs/TOKEN.md).

## Status, honestly

Early. Freenet 1.0 shipped December 25, 2026. This repo started December
28, 2026. What exists today:

- Workspace layout: common types, CLI, credits ledger, seven contracts
  (profile, repo, registry, chunk, curator, social, pointer), gated
  delegate, UI, seed catalogue, docs, example model.
- Seed catalogue: 37 small permissively licensed models **listed** in
  `seed/catalogue.json`, licence checked where marked. They have **not**
  been imported or seeded yet, so there is no seeded catalogue to pull.
- Design docs for architecture, token, moderation, and launch.

What does not exist yet, or is not proven:

- No public launch. Nothing published to the live Freenet network yet.
  No Atlas listing, no domain/handles claimed, no gateway running.
- CLI, contracts, delegate, and UI are built and tested (see
  DELIVERY.md). Contracts were published to a **local** Freenet 1.0 node
  and read back; the live publish script has a tested dry-run. Live
  publish + a second seed peer + visitor verification are next.
- Live Hugging Face import is proven (metadata + locators, licence
  gate, small-file hashing). The seed catalogue itself is not imported.
- BitTorrent is v1 export only. There is no torrent download path;
  `pull` uses iroh/HTTPS/local locators and says so when only a magnet
  exists.
- In-browser publish is not wired: the delegate signs only for
  allowlisted origins with user confirmation, and building a signed
  listing in the page is not implemented. The UI draft form says this
  plainly and points at the CLI.
- HARBOUR credits cannot be earned or spent yet (ledger crate only).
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
