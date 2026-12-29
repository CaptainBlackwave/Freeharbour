# Freeharbour operator manual — plain English

This is the manual for the person running Freeharbour (Christian).
It describes what the system actually does today, at v0.2
(Dec 28, 2026), including the parts that are not finished. The full
gap list is in `docs/GAPS.md`; the technical publish runbook is
`docs/LIVE-PUBLISH.md`. If this manual and the code ever disagree,
the code wins and this manual needs fixing.

## What Freeharbour is, in one breath

A model hub with no company server. The catalogue — model cards,
file lists, fingerprints, likes, discussions, trusted lists — lives
in small signed programs (contracts) spread across the Freenet
network. The model files themselves move person-to-person. Anyone
can check a file is genuine by its fingerprint (SHA-256 hash), no
matter who sent it. Nobody can delete the catalogue, including us.
That is the product, and also the hard part.

## The pieces you will publish

Six contracts plus a website:

1. **Profile** — who a publisher is (name, bio).
2. **Repo** — one model's page: its versions, files, fingerprints.
3. **Registry** — the searchable catalogue index, split into 256
   shards so no single piece gets overloaded.
4. **Chunk** — small files stored directly in the network.
5. **Curator** — trusted lists: what's endorsed, what's hidden.
6. **Social** — discussions and likes, one per model.
Plus the **website** people browse, and later a **delegate** (holds
users' keys inside Freenet so the website can sign for them) and a
**pointer** contract (explained below — being built, not in v0.2).

Your PC (later, two always-on machines) holds copies and serves
them. Other people's PCs hold copies once they use it. If nobody
holds a copy, that piece can fade away. Freenet is not an archive;
availability follows demand plus whoever deliberately pins things.
We say that out loud, always.

## Honest status today — read this before publishing anything

- **Nothing is on the live network yet.** Everything is proven
  locally: contracts tested, a local Freenet node publish read back
  byte-identical, CLI push/pull/verify working, Hugging Face import
  working live. The live publish script (`scripts/publish-live.sh`)
  is ready and dry-run tested, but has never run against the real
  network.
- **The apps can't talk to the contracts yet.** The CLI and website
  currently work against a local catalogue file on your own machine,
  not against Freenet. So publishing today would put contracts on
  the network that nobody can search or download through. The
  network client is the biggest remaining build (GAPS.md G-1).
- **The publish script is incomplete.** It publishes five of the six
  contracts (social is missing), and the profile and curator go up
  empty — no name, no trusted-list entries — because the CLI can't
  sign those yet. Repo "main" pointers are empty too.
- **The 37-model seed catalogue is a list, not a library.** The
  models are picked and licence-checked (four Whisper entries still
  need a licence question resolved), but none are imported or seeded
  yet. Importing pulls the info and fingerprints; the actual model
  files still live on Hugging Face until we seed them ourselves.
- **The delegate must not be published yet.** It can sign and export
  keys, but right now any web app that can message it could ask —
  the "ask the user first" gate isn't built. Gate first, publish
  after.
- **Moderation is a design plus a contract, not a working system.**
  The curator contract can record endorse/hide/flag verdicts, but
  no app applies them yet, there's no hash blocklist, no report
  button, and no abuse inbox. Fine for a Freenet-only launch. Not
  fine for a public gateway (see "Legal exposure" below).
- **HARBOUR credits are a ledger on paper.** The maths is built and
  tested; there's no contract, no earning loop, nothing to spend
  on. Nothing is for sale, ever, without a Canadian securities
  opinion. Don't promise earning in launch posts yet.

None of this is fatal. It's a two-day-old system with the hard
parts (signed contracts, merge rules, transport) done and the
connective parts (network client, seeding, enforcement) next.
GAPS.md ends with the fix order.

## Pointers and upgrades — the one concept you must understand

Every contract's address is a fingerprint of its exact code plus
its settings. Change one line of code and the address changes.
That's Freenet's design: nobody can secretly swap the program
running at an address people trust.

The catch: if we announce "the registry lives at address X" and
later fix a bug, the fixed registry lives at address Y, and
everyone still pointing at X is reading the old, buggy copy
forever. There is no redirect unless we build one.

The fix is a **pointer**: one small, stable contract whose only job
is to say "the current registry is at Y, the previous one was X."
Apps look up the pointer first, then go to the real address.
Upgrading becomes: publish new code at its new address, copy the
data across, update the pointer, keep the old copy alive for a
while. The pointer itself must be so simple it never needs changing
— if the pointer's code changes, its address changes, and we're
back where we started. That's why the pointer contract is being
built carefully and separately.

Operator rules that follow from this:

- **Never announce a raw contract address** in a post, listing, or
  README. Announce the pointer, or nothing.
- **Batch contract changes.** Every fix that touches contract code
  is an upgrade with a new address. Several known fixes are queued
  (spam limits, blocklist, tombstones — GAPS.md fix order step 1).
  Do them together, before first publish, while re-addressing is
  still free.
- **Drill one upgrade before launch** on a throwaway contract:
  publish, point at it, upgrade, move the pointer, confirm apps
  follow. Discovering the process after launch is the failure mode
  this exists to prevent.
- **Keep old copies seeded** for a while after an upgrade. People
  with old app versions still read the old address.

## Daily operation (once live)

- **Keep the seed machines on.** Two always-on holders is the plan:
  your PC plus a server. One machine off should mean "slower," not
  "dark." Until the second exists, your PC off = catalogue dark.
  The publish script starts the node but doesn't install it as a
  service yet — after the first successful publish, put it under a
  supervisor (systemd/Docker restart policy) so reboots don't
  silently unpublish us.
- **Check it's alive:** open http://127.0.0.1:7509/ on that machine.
  That's the node's control panel, reachable only from the machine
  itself. **Never port-forward 7509, never expose it publicly** —
  anyone who can reach it can read and change state and keys. The
  only inbound port a seed peer needs is UDP 31337.
- **Back up the keys, offline, and test restoring them:**
  - `~/.freeharbour/identity.json` — your publisher key. Note: this
    file is currently plain text (readable only by your user
    account). Treat it like a password. An encrypted export command
    is on the fix list; until it exists, an offline copy on a USB
    stick in a drawer beats a cloud folder.
  - `~/.config/freenet/website-keys/freeharbour.toml` — the website
    key. Lose it and the site address is gone forever. No recovery,
    no support desk. That's the price of nobody owning it.
  A backup you haven't restored from is a hope, not a backup. Once
  a year, restore onto a spare machine and confirm you can still
  publish.
- **Watch the one number that matters:** what share of downloads is
  served by machines that aren't yours. Over half from other people
  is the first real proof the design works.

## Getting models on it, consistently

Three ways, in order of effort:

1. **Import from Hugging Face** (works today): one command,
   `freeharbour import hf:<owner/model>`, pulls the model's info
   and file fingerprints. Only permissive licences (Apache, MIT,
   BSD, CC0) pass the gate — deliberate, it keeps us legal. Small
   files get fingerprinted at import; big files use Hugging Face's
   recorded fingerprints. Known rough edges: the import doesn't
   pin the exact upstream version yet (it points at "main," which
   can move), it trusts the licence label without reading the
   licence file, and if a small file fails to download it stays
   unfingerprinted without telling you. All on the fix list
   (GAPS.md G-7) — until then, eyeball imports before publishing
   them, and never import the four Whisper models until their
   licence question is resolved.
2. **Push your own folder:** `freeharbour push <folder> --slug
   <name>`. Signs it with your key, adds it to the local catalogue.
   Warning: if the folder's README doesn't state a licence, the
   tool currently assumes Apache-2.0. Don't push other people's
   work without checking the licence yourself.
3. **Seed the catalogue:** import the 37 picked models, publish
   their listings, and seed the actual files so they survive
   Hugging Face delisting them. Listing without seeding is a
   phone book for a library that can burn down.

Consistency rule: every listing needs a real licence, a pinned
version, and fingerprints for every file. The contracts refuse
listings without fingerprints. That refusal is a feature — it's
what makes Freeharbour trustworthy instead of a torrent dump.

## How other people use it

- **Browse:** through their own Freenet node, or later a public
  gateway link we share. Search, read model cards, like, discuss.
  (Today the website browses a local catalogue or demo data; the
  Freenet read path is the G-1 build.)
- **Download:** files move person-to-person (iroh), by HTTPS mirror,
  or — export only for now — by torrent magnet. Fingerprints verify
  the real file no matter the source. Note: downloaders don't
  automatically become seeders yet; that's wiring still to do, so
  don't claim it until it's true.
- **Publish their own:** install the CLI, make an identity (a key,
  no account, no email), push. Nobody can ban them; curators decide
  what gets featured. Web publishing comes with the gated delegate.
- **Honest friction:** today this needs Freenet installed and some
  comfort with a terminal. A hosted gateway removes that friction
  for normal users. That's also the business — and the legal
  exposure below.

## Moderation — how we don't become a sewer

Nobody can delete anything from the network, including us. What we
control is **our curator list**: what our website features and what
it hides, plus a blocklist of bad file fingerprints. Other
curators run their own lists; users pick whose list to trust, like
email spam filters. A publisher can retract their own model with a
signed tombstone (being built). Copies already downloaded stay
downloaded — we say that plainly instead of promising deletion we
can't do.

Operator duties once the curator list is live: keep verdicts
signed and reasoned, answer appeals in public, and remember the
default curator is removable — if we get it wrong often, people
switch, and that's the accountability working as designed.

## Legal exposure — the gateway is the risk, not the network

Running a seed peer and publishing contracts is low-exposure.
Running a **public gateway** (a website that serves Freeharbour
content to anyone) makes you an operator with real duties in
Canada: if illegal child-exploitation material appears on the
service, reporting to Cybertip.ca and preserving data for 21 days
is mandatory, not optional. Before any public gateway: a monitored
abuse contact, a delist process that actually works, and the hash
blocklist enforced. Budget for an abuse inbox before opening one.
Detail in `docs/MODERATION.md`.

Money note: building and publishing is not revenue. Charging money
or incorporating waits for the Employment Nova Scotia assessment
answer. HARBOUR is earned-first, never sold, no price talk — see
`docs/TOKEN.md`.

## How this pays for itself (ranked, honest)

1. **FUTO microgrant, $1,000–$5,000.** Rolling applications; they
   already fund Freenet. Apply once live with a working demo.
   Fastest real money.
2. **Hosted gateway Pro, $5–20/month.** Most people won't install
   Freenet. We run the easy front door; power users self-host free.
   Convenience costs money, access doesn't. (Needs the abuse
   infrastructure above first.)
3. **Pinning service.** Publishers pay per GB/month to guarantee
   their model stays available. HARBOUR credits are earned by
   people who pin and spent by people who want pinning — a closed
   loop, no coin sale, which keeps us clear of Canadian securities
   law. (Needs the credits contract + earning loop, GAPS.md G-20.)
4. **Featured listings / verified orgs.** Labelled, on our gateway
   only. The network itself stays neutral.
5. **NLnet / bigger grants** once there's usage to point at.

What we do NOT do: sell tokens, charge for access to the network,
or take a cut of downloads. Those either break the law, break the
point, or both.

## What can go wrong, honestly

- **Your PC off = catalogue dark** until the second seed peer
  exists or users hold copies.
- **Lost keys = lost identity/site.** Backups are not optional,
  and the publisher key file is plain text today — guard it.
- **Freenet is young.** Version 1.0 landed Dec 25, 2026. Expect
  bugs upstream; our contracts are tested, the network under them
  is new. Some upstream pieces (Atlas listing, migration tooling)
  are still taking shape.
- **Updating contracts changes their addresses.** Pointers are the
  answer; they're being built, and the upgrade drill hasn't
  happened yet. Don't announce raw addresses meanwhile.
- **Spam can fill a catalogue shard.** Proof-of-work pricing and
  size trimming are designed but not built; a determined spammer
  today could bloat or break a shard. Another reason the contract
  fix batch lands before first publish.
- **Imported models still depend on Hugging Face** until we seed
  the files ourselves, and imports point at a moving "main" until
  version pinning lands.
- **Legal exposure is the gateway**, not the network (above).

## The publish decision

Publishing live is reversible in effect (stop holding it, it fades)
but public in fact (anyone can see it while it's up). No
announcement is attached to publishing.

Recommended sequence, from GAPS.md: land the contract fix batch and
the pointer, build the CLI network client, finish the publish
script, import and seed the catalogue, then publish from one
machine, add the second seed peer, verify from a third machine
with the first one switched off, grab the domain and handles, fix
the launch drafts to match reality, and only then announce. Each
step makes the next one provable, and nothing public is claimed
before it's true.
