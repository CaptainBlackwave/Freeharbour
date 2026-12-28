# freeharbour-transport

Byte transport for Freeharbour: **iroh-blobs** primary, TCP fallback,
BitTorrent export. Manifests stay transport-agnostic — a ticket string
slots into `FileEntry.locators[]` as `{"type":"iroh","ref_":"<ticket>"}`
(or `"bittorrent"` with the magnet link).

## Versions (checked on crates.io, Dec 28 2026)

- `iroh = 1.7.0`, `iroh-blobs = 0.105.0` (feature `iroh`, default on)
- TCP fallback + torrent export need no iroh: build with
  `--no-default-features`.
- librqbit (9.1.0) was evaluated for torrent downloading and **not**
  taken: heavy dependency for a secondary path. Export produces standard
  metainfo/magnet any torrent client can consume.

## API summary (for CLI integration)

```rust
use freeharbour_transport::*;

// Seed (keep node alive = seeding; store_dir persists blobs across restarts)
let node = IrohNode::spawn(Some(store_dir)).await?;        // online: n0 relays + discovery
let node = IrohNode::spawn_local(None).await?;             // local-only, direct addrs
let (info, ticket) = node.add_path(path).await?;           // file; dirs -> add_dir / auto
let (info, ticket) = node.add_bytes("name", &bytes).await?;
let (info, ticket) = node.add_dir(dir).await?;             // collection, tree-root sha256
println!("{}", ticket.encode());                           // freeharbour-ticket-v1:<hex json>
let ticket = node.ticket_for_info(&info).await?;           // re-issue after restart (needs blake3)

// Fetch (sha256 verified before install; mismatch leaves dest untouched)
let info = node.fetch(&ticket, dest).await?;               // file -> dest, collection -> dest/
let info = fetch_ticket_str(&ticket_str, dest).await?;     // ephemeral node / TCP dispatch

// TCP fallback (same Ticket shape)
let provider = tcp::TcpProvider::spawn(addr).await?;
let (info, ticket) = provider.add_path(path)?;             // single files only
let info = tcp::fetch_tcp(&ticket, dest).await?;

// BitTorrent export
let t = torrent::create_torrent(path, &torrent::TorrentOptions {
    piece_length: torrent::suggested_piece_length(size),
    trackers: vec![...], ..Default::default()
})?;
std::fs::write("x.torrent", &t.metainfo)?;
println!("{}", t.magnet);                                  // magnet:?xt=urn:btih:...
torrent::verify_torrent(path, &t.metainfo)?;               // piece-hash check
```

Key types: `Ticket { kind, name, size, sha256, blake3, is_collection,
entries, provider }` with `encode()` / `decode()` / `Display` / `FromStr`
(bare iroh `blob...` tickets also decode, sha256 unknown then);
`BlobInfo` / `EntryInfo`; `Error::{Io, Invalid, Sha256Mismatch, Timeout,
Transport}`; helpers `sha256_hex`, `sha256_file`, `verify_sha256`,
`verify_file_sha256`, `tree_root` (same formula as
`freeharbour-common::Manifest::compute_tree_root`, so a collection
ticket's sha256 equals the manifest `tree_root`).

Notes:
- Fetched blobs are pinned (tagged) in the fetching node's store, so a
  fetcher can re-seed; `ticket_for_info` mints a fresh ticket for it.
- Collection fetch refuses absolute/`..` paths inside the collection.
- TCP provider tickets carry the bound address: bind a reachable
  interface (not `0.0.0.0`) for tickets other machines will use.
  TCP is unencrypted and single-source — LAN/debug/fallback only.

## Tests

```sh
cargo test --manifest-path transport/Cargo.toml                    # iroh + tcp + torrent
cargo test --manifest-path transport/Cargo.toml --no-default-features  # tcp + torrent only
```

The iroh test runs two independent endpoints: provider adds a 700 KB
file and a directory collection, fetcher transfers both from the ticket
string alone, and a tampered-sha256 ticket is refused with nothing
written. It uses local-only direct UDP where UDP sends work, and
online/relay mode where they don't (this sandbox returns EPERM on UDP
send; relay traffic goes through `proxy_from_env()`, which online mode
enables). Verified passing here via relay, Dec 28 2026.

## Workspace integration (coordinator)

This crate is standalone with an empty `[workspace]` table in its
`Cargo.toml`. To integrate: add `"transport"` to the root workspace
`members`, delete that empty table, and add
`freeharbour-transport = { path = "../transport" }` to the CLI.
