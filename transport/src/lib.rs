//! Freeharbour transport: moving model/dataset bytes peer-to-peer.
//!
//! Primary path is **iroh-blobs** ([`IrohNode`], feature `iroh`, on by
//! default): add a file or directory, get a self-describing [`Ticket`]
//! string, seed it by keeping the node alive, and fetch by ticket on
//! another node. Every fetch is verified against the sha256 recorded in
//! the ticket (the same sha256 Freeharbour manifests carry), so a corrupt
//! or substituted transfer is refused, never written to the destination.
//!
//! Fallbacks / exports, same ticket shape:
//! - [`tcp::TcpProvider`] + [`tcp::fetch_tcp`]: minimal TCP provider for
//!   when iroh is unavailable (`--no-default-features`) or unwanted.
//! - [`torrent`]: generate `.torrent` metainfo + magnet link for a file
//!   or directory (BitTorrent v1, SHA-1 pieces) for export to torrent
//!   clients. No torrent client is bundled.
//!
//! Typical CLI flow:
//! ```no_run
//! # #[cfg(feature = "iroh")]
//! # async fn demo() -> freeharbour_transport::Result<()> {
//! use freeharbour_transport::IrohNode;
//! use std::path::Path;
//! let node = IrohNode::spawn(Some(Path::new("~/.freeharbour/blobs"))).await?;
//! let (info, ticket) = node.add_path(Path::new("model.safetensors")).await?;
//! println!("{} {} {}", info.sha256, info.size, ticket.encode());
//! // keep `node` alive to seed; elsewhere:
//! // fetcher.fetch(&ticket, Path::new("out.safetensors")).await?;
//! node.shutdown().await;
//! # Ok(()) }
//! ```

pub mod tcp;
pub mod ticket;
pub mod torrent;

#[cfg(feature = "iroh")]
mod iroh_node;
#[cfg(feature = "iroh")]
pub use iroh_node::{IrohNode, NodeConfig};

pub use ticket::{BlobInfo, EntryInfo, Ticket, TicketKind};

use sha2::{Digest, Sha256};
use std::fmt;
use std::io::Read;
use std::path::{Component, Path, PathBuf};

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug)]
pub enum Error {
    Io(std::io::Error),
    Invalid(String),
    /// Fetched bytes did not match the sha256 in the ticket/manifest.
    Sha256Mismatch { expected: String, actual: String },
    Timeout(String),
    /// Underlying transport (iroh / protocol) failure, flattened to text.
    Transport(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(e) => write!(f, "io error: {e}"),
            Error::Invalid(m) => write!(f, "invalid input: {m}"),
            Error::Sha256Mismatch { expected, actual } => {
                write!(f, "sha256 mismatch: expected {expected}, got {actual} — refusing bytes")
            }
            Error::Timeout(m) => write!(f, "timed out: {m}"),
            Error::Transport(m) => write!(f, "transport error: {m}"),
        }
    }
}
impl std::error::Error for Error {}
impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Io(e)
    }
}

pub(crate) fn invalid<T>(msg: impl Into<String>) -> Result<T> {
    Err(Error::Invalid(msg.into()))
}
pub(crate) fn transport<T>(msg: impl Into<String>) -> Result<T> {
    Err(Error::Transport(msg.into()))
}

/// sha256 hex of in-memory bytes (matches `freeharbour-common::sha256_hex`).
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Stream a file once: (sha256 hex, size).
pub fn sha256_file(path: &Path) -> Result<(String, u64)> {
    let mut f = std::fs::File::open(path)?;
    let mut h = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut size = 0u64;
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
        size += n as u64;
    }
    Ok((hex::encode(h.finalize()), size))
}

/// Verify bytes against an expected sha256 hex string.
pub fn verify_sha256(bytes: &[u8], expected: &str) -> Result<()> {
    let actual = sha256_hex(bytes);
    if actual.eq_ignore_ascii_case(expected) {
        Ok(())
    } else {
        Err(Error::Sha256Mismatch { expected: expected.to_string(), actual })
    }
}

/// Verify a file on disk against an expected sha256 hex string.
pub fn verify_file_sha256(path: &Path, expected: &str) -> Result<u64> {
    let (actual, size) = sha256_file(path)?;
    if actual.eq_ignore_ascii_case(expected) {
        Ok(size)
    } else {
        Err(Error::Sha256Mismatch { expected: expected.to_string(), actual })
    }
}

/// Tree root over sorted `path sha256 size` lines — identical formula to
/// `freeharbour-common::Manifest::compute_tree_root`, so a collection
/// ticket's sha256 can be compared with a manifest's `tree_root`.
pub fn tree_root(entries: &[EntryInfo]) -> String {
    let mut sorted: Vec<_> = entries.iter().collect();
    sorted.sort_by(|a, b| a.path.cmp(&b.path));
    let mut h = Sha256::new();
    for e in sorted {
        h.update(format!("{} {} {}\n", e.path, e.sha256, e.size).as_bytes());
    }
    hex::encode(h.finalize())
}

/// Recursively list regular files under `root`, sorted, as
/// (relative path with `/` separators, absolute path). Symlinks are
/// refused so a published tree cannot point outside itself.
pub fn list_files(root: &Path) -> Result<Vec<(String, PathBuf)>> {
    let mut out = Vec::new();
    fn walk(dir: &Path, root: &Path, out: &mut Vec<(String, PathBuf)>) -> Result<()> {
        let mut names: Vec<_> = std::fs::read_dir(dir)?.collect::<std::io::Result<_>>()?;
        names.sort_by_key(|e| e.file_name());
        for entry in names {
            let path = entry.path();
            let ft = entry.file_type()?;
            if ft.is_symlink() {
                return invalid(format!("refusing symlink in tree: {}", path.display()));
            } else if ft.is_dir() {
                walk(&path, root, out)?;
            } else if ft.is_file() {
                let rel = path.strip_prefix(root).unwrap().to_string_lossy().replace('\\', "/");
                out.push((rel, path));
            }
        }
        Ok(())
    }
    if root.is_file() {
        let name = root.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        return Ok(vec![(name, root.to_path_buf())]);
    }
    walk(root, root, &mut out)?;
    out.sort_by(|a, b| a.0.cmp(&b.0));
    if out.is_empty() {
        return invalid(format!("no files under {}", root.display()));
    }
    Ok(out)
}

/// Join a ticket-supplied relative path onto `base`, refusing absolute
/// paths and `..` traversal.
pub fn safe_join(base: &Path, rel: &str) -> Result<PathBuf> {
    let mut out = base.to_path_buf();
    let mut any = false;
    for comp in Path::new(rel).components() {
        match comp {
            Component::Normal(c) => {
                out.push(c);
                any = true;
            }
            _ => return invalid(format!("unsafe path in ticket: {rel:?}")),
        }
    }
    if !any {
        return invalid("empty path in ticket");
    }
    Ok(out)
}

/// Move `tmp` to `dest` (creating parent dirs), replacing any existing file.
pub(crate) fn install_file(tmp: &Path, dest: &Path) -> Result<()> {
    if let Some(parent) = dest.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    match std::fs::rename(tmp, dest) {
        Ok(()) => Ok(()),
        Err(_) => {
            // Cross-device or dest-exists: copy then remove.
            std::fs::copy(tmp, dest)?;
            let _ = std::fs::remove_file(tmp);
            Ok(())
        }
    }
}

/// A unique temp path next to `dest` (same filesystem for rename).
pub(crate) fn temp_sibling(dest: &Path) -> PathBuf {
    let name = dest.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "blob".into());
    let uniq = format!(
        ".{name}.fh-part-{}-{}",
        std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0)
    );
    match dest.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.join(uniq),
        _ => PathBuf::from(uniq),
    }
}

/// Fetch any ticket to `dest` (file tickets) or into `dest` as a
/// directory (collection tickets), verifying sha256 before installing.
/// Spawns an ephemeral iroh node for iroh tickets; TCP tickets go direct.
/// For repeated fetches, keep an [`IrohNode`] and call its `fetch`.
pub async fn fetch_ticket(ticket: &Ticket, dest: &Path) -> Result<BlobInfo> {
    match ticket.kind {
        TicketKind::Tcp => tcp::fetch_tcp(ticket, dest).await,
        TicketKind::Iroh => {
            #[cfg(feature = "iroh")]
            {
                let node = IrohNode::spawn(None).await?;
                let r = node.fetch(ticket, dest).await;
                node.shutdown().await;
                r
            }
            #[cfg(not(feature = "iroh"))]
            {
                transport("iroh ticket but this build has the `iroh` feature disabled")
            }
        }
    }
}

/// Convenience: decode a ticket string and fetch it. See [`fetch_ticket`].
pub async fn fetch_ticket_str(ticket: &str, dest: &Path) -> Result<BlobInfo> {
    fetch_ticket(&Ticket::decode(ticket)?, dest).await
}
