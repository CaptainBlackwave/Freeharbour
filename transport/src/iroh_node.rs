//! iroh-blobs node: add files/directories, seed them while alive,
//! fetch by [`Ticket`] with sha256 verification.

use crate::ticket::{BlobInfo, EntryInfo, Ticket, TicketKind};
use crate::{invalid, list_files, safe_join, sha256_file, sha256_hex, transport, tree_root, Error, Result};
use iroh::{address_lookup::MemoryLookup, endpoint::presets, protocol::Router, Endpoint, RelayMode, SecretKey};
use iroh_blobs::{
    api::Store, format::collection::Collection, store::fs::FsStore, store::mem::MemStore,
    ticket::BlobTicket, BlobFormat, BlobsProtocol, Hash,
};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::Duration;

#[derive(Clone, Debug)]
pub struct NodeConfig {
    /// Persistent blob store directory. `None` = in-memory (tests,
    /// ephemeral fetchers). Seeding across restarts needs a directory.
    pub store_dir: Option<PathBuf>,
    /// `true`: n0 preset (DNS/pkarr discovery + relays) — tickets work
    /// across the internet. `false`: local-only (no relay, no discovery;
    /// direct addresses in the ticket) — tests and LAN.
    pub online: bool,
    pub fetch_timeout: Duration,
}

impl Default for NodeConfig {
    fn default() -> Self {
        NodeConfig { store_dir: None, online: true, fetch_timeout: Duration::from_secs(300) }
    }
}

/// A running iroh endpoint + blob store. Keeping it alive seeds every
/// blob added to (or fetched into) it; dropping/shutdown stops seeding.
pub struct IrohNode {
    store: Store,
    router: Router,
    lookup: MemoryLookup,
    fetch_timeout: Duration,
    online: bool,
}


/// Load `<store_dir>/endpoint-secret.key` (hex, 0600) or create it.
fn load_or_create_endpoint_secret(dir: &Path) -> Result<SecretKey> {
    std::fs::create_dir_all(dir)?;
    let path = dir.join("endpoint-secret.key");
    if let Ok(raw) = std::fs::read_to_string(&path) {
        let bytes = hex::decode(raw.trim())
            .map_err(|_| Error::Invalid(format!("corrupt {}", path.display())))?;
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|_| Error::Invalid(format!("corrupt {}", path.display())))?;
        return Ok(SecretKey::from_bytes(&arr));
    }
    let sk = SecretKey::generate();
    std::fs::write(&path, hex::encode(sk.to_bytes()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(sk)
}

impl IrohNode {
    pub async fn spawn(store_dir: Option<&Path>) -> Result<Self> {
        Self::spawn_with(NodeConfig {
            store_dir: store_dir.map(|p| p.to_path_buf()),
            ..Default::default()
        })
        .await
    }

    /// Local-only node: no relays/discovery, direct-address tickets.
    /// Two of these on one machine/LAN transfer without any internet.
    pub async fn spawn_local(store_dir: Option<&Path>) -> Result<Self> {
        Self::spawn_with(NodeConfig {
            store_dir: store_dir.map(|p| p.to_path_buf()),
            online: false,
            ..Default::default()
        })
        .await
    }

    pub async fn spawn_with(config: NodeConfig) -> Result<Self> {
        let lookup = MemoryLookup::new();
        // Persistent endpoint identity when a store dir is given (G-13):
        // seed tickets minted by `push --seed` name this endpoint id, so
        // it must survive restarts or every published ticket goes stale
        // when the seeding process exits. Secret lives in the store dir
        // (0600), never in a manifest/ticket.
        let secret = match &config.store_dir {
            Some(dir) => Some(load_or_create_endpoint_secret(dir)?),
            None => None,
        };
        let endpoint = if config.online {
            let mut builder = Endpoint::builder(presets::N0)
                .address_lookup(lookup.clone())
                .proxy_from_env();
            if let Some(sk) = secret { builder = builder.secret_key(sk); }
            builder.bind().await
        } else {
            let mut builder = Endpoint::builder(presets::Minimal)
                .relay_mode(RelayMode::Disabled)
                .address_lookup(lookup.clone())
                .bind_addr("127.0.0.1:0")
                .map_err(|e| Error::Transport(format!("iroh bind_addr: {e}")))?;
            if let Some(sk) = secret { builder = builder.secret_key(sk); }
            builder.bind().await
        }
        .map_err(|e| Error::Transport(format!("iroh endpoint bind: {e}")))?;

        let store: Store = match &config.store_dir {
            Some(dir) => {
                std::fs::create_dir_all(dir)?;
                FsStore::load(dir)
                    .await
                    .map_err(|e| Error::Transport(format!("iroh fs store: {e}")))?
                    .into()
            }
            None => MemStore::new().into(),
        };
        let blobs = BlobsProtocol::new(&store, None);
        let router = Router::builder(endpoint).accept(iroh_blobs::ALPN, blobs).spawn();
        Ok(IrohNode {
            store,
            router,
            lookup,
            fetch_timeout: config.fetch_timeout,
            online: config.online,
        })
    }

    /// This node's iroh endpoint id (hex).
    pub fn endpoint_id(&self) -> String {
        self.router.endpoint().id().to_string()
    }

    async fn ticket_for(&self, info: &BlobInfo, hash: Hash, format: BlobFormat) -> Ticket {
        // Wait until online so the ticket carries relay/direct addresses.
        // Never wait in local mode: with relays disabled online() never
        // resolves. Bounded in online mode too — a ticket with direct
        // addresses beats no ticket if relays are unreachable.
        if self.online {
            let _ = tokio::time::timeout(
                Duration::from_secs(15),
                self.router.endpoint().online(),
            )
            .await;
        }
        let mut addr = self.router.endpoint().addr();
        if !self.online || addr.ip_addrs().next().is_none() {
            // addr() can carry no direct addresses (local mode, or before
            // net-report). Advertise bound sockets, mapping unspecified
            // IPs to loopback so same-host fetchers can dial directly.
            for sock in self.router.endpoint().bound_sockets() {
                let sock = if sock.ip().is_unspecified() {
                    std::net::SocketAddr::new(
                        if sock.is_ipv6() {
                            std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)
                        } else {
                            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
                        },
                        sock.port(),
                    )
                } else {
                    sock
                };
                addr = addr.with_ip_addr(sock);
            }
        }
        let inner = BlobTicket::new(addr, hash, format);
        Ticket::new(TicketKind::Iroh, info, inner.to_string())
    }

    /// Add in-memory bytes as a named blob; returns info + seed ticket.
    pub async fn add_bytes(&self, name: &str, data: &[u8]) -> Result<(BlobInfo, Ticket)> {
        let tag = self
            .store
            .blobs()
            .add_slice(data)
            .await
            .map_err(|e| Error::Transport(format!("iroh add_bytes: {e}")))?;
        self.store
            .tags()
            .create(tag.hash_and_format())
            .await
            .map_err(|e| Error::Transport(format!("iroh tag: {e}")))?;
        let info = BlobInfo {
            name: name.to_string(),
            size: data.len() as u64,
            sha256: sha256_hex(data),
            blake3: Some(tag.hash.to_hex().to_string()),
            is_collection: false,
            entries: Vec::new(),
        };
        let ticket = self.ticket_for(&info, tag.hash, tag.format).await;
        Ok((info, ticket))
    }

    /// Add a single file. The file is copied into the blob store.
    pub async fn add_path(&self, path: &Path) -> Result<(BlobInfo, Ticket)> {
        if path.is_dir() {
            return self.add_dir(path).await;
        }
        let (sha256, size) = sha256_file(path)?;
        let abs = std::path::absolute(path)?;
        let tag = self
            .store
            .blobs()
            .add_path(abs)
            .await
            .map_err(|e| Error::Transport(format!("iroh add_path: {e}")))?;
        self.store
            .tags()
            .create(tag.hash_and_format())
            .await
            .map_err(|e| Error::Transport(format!("iroh tag: {e}")))?;
        let info = BlobInfo {
            name: path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default(),
            size,
            sha256,
            blake3: Some(tag.hash.to_hex().to_string()),
            is_collection: false,
            entries: Vec::new(),
        };
        let ticket = self.ticket_for(&info, tag.hash, tag.format).await;
        Ok((info, ticket))
    }

    /// Add a directory as an iroh collection (hash-seq). Ticket sha256 is
    /// the manifest-compatible tree root; per-file sha256s ride along.
    pub async fn add_dir(&self, root: &Path) -> Result<(BlobInfo, Ticket)> {
        if !root.is_dir() {
            return invalid(format!("not a directory: {}", root.display()));
        }
        let files = list_files(root)?;
        let mut entries = Vec::new();
        let mut items: Vec<(String, Hash)> = Vec::new();
        let mut total = 0u64;
        for (rel, abs) in &files {
            let (sha256, size) = sha256_file(abs)?;
            let tag = self
                .store
                .blobs()
                .add_path(std::path::absolute(abs)?)
                .await
                .map_err(|e| Error::Transport(format!("iroh add_path: {e}")))?;
            self.store
                .tags()
                .create(tag.hash_and_format())
                .await
                .map_err(|e| Error::Transport(format!("iroh tag: {e}")))?;
            total += size;
            entries.push(EntryInfo {
                path: rel.clone(),
                size,
                sha256,
                blake3: Some(tag.hash.to_hex().to_string()),
            });
            items.push((rel.clone(), tag.hash));
        }
        let collection = Collection::from_iter(items);
        let tt = collection
            .store(&self.store)
            .await
            .map_err(|e| Error::Transport(format!("iroh collection store: {e}")))?;
        self.store
            .tags()
            .create(tt.hash_and_format())
            .await
            .map_err(|e| Error::Transport(format!("iroh tag: {e}")))?;
        let info = BlobInfo {
            name: root.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default(),
            size: total,
            sha256: tree_root(&entries),
            blake3: Some(tt.hash().to_hex().to_string()),
            is_collection: true,
            entries,
        };
        let ticket = self.ticket_for(&info, tt.hash(), BlobFormat::HashSeq).await;
        Ok((info, ticket))
    }

    /// Re-issue a ticket for a blob already in this node's store
    /// (e.g. after restart with a persistent `store_dir`), given its
    /// info from a manifest. `info.blake3` must be set.
    pub async fn ticket_for_info(&self, info: &BlobInfo) -> Result<Ticket> {
        let blake3 = info.blake3.as_deref().ok_or_else(|| {
            Error::Invalid("ticket_for_info needs info.blake3".into())
        })?;
        let hash = Hash::from_str(blake3)
            .map_err(|e| Error::Invalid(format!("bad blake3 hash: {e}")))?;
        let format = if info.is_collection { BlobFormat::HashSeq } else { BlobFormat::Raw };
        Ok(self.ticket_for(info, hash, format).await)
    }

    /// Fetch a ticket: file tickets install at `dest`; collection tickets
    /// install under `dest/` preserving relative paths. sha256 (per file
    /// for collections) is verified before anything is installed; on
    /// mismatch the destination is left untouched.
    pub async fn fetch(&self, ticket: &Ticket, dest: &Path) -> Result<BlobInfo> {
        if ticket.kind != TicketKind::Iroh {
            return transport("IrohNode::fetch given a non-iroh ticket; use fetch_ticket()");
        }
        let inner = BlobTicket::from_str(&ticket.provider)
            .map_err(|e| Error::Invalid(format!("bad inner iroh ticket: {e}")))?;
        // Direct addresses / relay from the ticket, no discovery needed.
        self.lookup.add_endpoint_info(inner.addr().clone());

        // Primary: dial the ticket's EndpointAddr directly (works
        // local-only, where address lookup has nothing to resolve).
        // Fallback: downloader by endpoint id via discovery (online).
        let endpoint = self.router.endpoint().clone();
        let addr = inner.addr().clone();
        let content = inner.hash_and_format();
        let store = self.store.clone();
        let direct = async move {
            let conn = endpoint
                .connect(addr, iroh_blobs::ALPN)
                .await
                .map_err(|e| Error::Transport(format!("iroh connect: {e}")))?;
            store
                .remote()
                .fetch(conn, content)
                .await
                .map_err(|e| Error::Transport(format!("iroh fetch: {e}")))?;
            Ok::<(), Error>(())
        };
        match tokio::time::timeout(self.fetch_timeout, direct).await {
            Ok(Ok(())) => {}
            Ok(Err(direct_err)) if self.online => {
                let downloader = self.store.downloader(self.router.endpoint());
                let download = downloader.download(inner.hash_and_format(), Some(inner.addr().id));
                tokio::time::timeout(self.fetch_timeout, download)
                    .await
                    .map_err(|_| Error::Timeout(format!("iroh fetch of {}", inner.hash())))?
                    .map_err(|e| {
                        Error::Transport(format!("iroh download: {e} (direct: {direct_err})"))
                    })?;
            }
            Ok(Err(e)) => return Err(e),
            Err(_) => return Err(Error::Timeout(format!("iroh fetch of {}", inner.hash()))),
        }
        // Pin what we fetched so this node can re-seed it.
        let _ = self.store.tags().create(inner.hash_and_format()).await;

        if inner.format() == BlobFormat::HashSeq || ticket.is_collection {
            self.export_collection(ticket, inner.hash(), dest).await
        } else {
            self.export_file(ticket, inner.hash(), dest).await
        }
    }

    async fn export_file(&self, ticket: &Ticket, hash: Hash, dest: &Path) -> Result<BlobInfo> {
        if let Some(parent) = dest.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let tmp = crate::temp_sibling(dest);
        let _ = std::fs::remove_file(&tmp);
        let export = self.store.blobs().export(hash, std::path::absolute(&tmp)?);
        if let Err(e) = export.await {
            let _ = std::fs::remove_file(&tmp);
            return transport(format!("iroh export: {e}"));
        }
        let (actual, size) = sha256_file(&tmp)?;
        if !ticket.sha256.is_empty() && !actual.eq_ignore_ascii_case(&ticket.sha256) {
            let _ = std::fs::remove_file(&tmp);
            return Err(Error::Sha256Mismatch { expected: ticket.sha256.clone(), actual });
        }
        if ticket.size != 0 && size != ticket.size {
            let _ = std::fs::remove_file(&tmp);
            return invalid(format!("size mismatch: ticket {} bytes, fetched {size}", ticket.size));
        }
        crate::install_file(&tmp, dest)?;
        let mut info = ticket.info();
        info.size = size;
        if info.sha256.is_empty() {
            info.sha256 = actual;
        }
        info.blake3 = Some(hash.to_hex().to_string());
        Ok(info)
    }

    async fn export_collection(&self, ticket: &Ticket, hash: Hash, dest: &Path) -> Result<BlobInfo> {
        let collection = Collection::load(hash, &self.store)
            .await
            .map_err(|e| Error::Transport(format!("iroh collection load: {e}")))?;
        std::fs::create_dir_all(dest)?;
        let mut entries = Vec::new();
        let mut total = 0u64;
        for (name, file_hash) in collection.iter() {
            let out = safe_join(dest, name)?;
            if let Some(parent) = out.parent() {
                std::fs::create_dir_all(parent)?;
            }
            let tmp = crate::temp_sibling(&out);
            let _ = std::fs::remove_file(&tmp);
            self.store
                .blobs()
                .export(*file_hash, std::path::absolute(&tmp)?)
                .await
                .map_err(|e| Error::Transport(format!("iroh export {name}: {e}")))?;
            let (actual, size) = sha256_file(&tmp)?;
            if let Some(expected) = ticket.entries.iter().find(|e| &e.path == name) {
                if !actual.eq_ignore_ascii_case(&expected.sha256) {
                    let _ = std::fs::remove_file(&tmp);
                    return Err(Error::Sha256Mismatch {
                        expected: expected.sha256.clone(),
                        actual,
                    });
                }
            }
            crate::install_file(&tmp, &out)?;
            total += size;
            entries.push(EntryInfo {
                path: name.clone(),
                size,
                sha256: actual,
                blake3: Some(file_hash.to_hex().to_string()),
            });
        }
        entries.sort_by(|a, b| a.path.cmp(&b.path));
        let root = tree_root(&entries);
        if !ticket.sha256.is_empty() && !root.eq_ignore_ascii_case(&ticket.sha256) {
            return Err(Error::Sha256Mismatch { expected: ticket.sha256.clone(), actual: root });
        }
        Ok(BlobInfo {
            name: ticket.name.clone(),
            size: total,
            sha256: root,
            blake3: Some(hash.to_hex().to_string()),
            is_collection: true,
            entries,
        })
    }

    /// Graceful shutdown; stops seeding.
    pub async fn shutdown(self) {
        let _ = self.router.shutdown().await;
    }
}
