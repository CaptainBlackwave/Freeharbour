//! TCP fallback transport, same [`Ticket`] shape as iroh.
//!
//! Deliberately minimal (LAN / same-host / debugging, or a build without
//! the `iroh` feature): the provider serves blobs by sha256; the fetcher
//! verifies sha256 before installing. No encryption, no NAT traversal,
//! no swarm — that is what iroh is for.
//!
//! Wire protocol, one request per connection:
//! ```text
//! -> "GET <sha256hex>\n"
//! <- "OK <size> <sha256hex>\n" followed by exactly <size> raw bytes
//! <- "ERR <message>\n"           (unknown hash)
//! ```

use crate::ticket::{BlobInfo, Ticket, TicketKind};
use crate::{invalid, sha256_file, sha256_hex, Error, Result};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

enum Source {
    Bytes(Vec<u8>),
    File(PathBuf),
}

/// A running TCP provider. Keeping it alive seeds its blobs.
pub struct TcpProvider {
    addr: SocketAddr,
    blobs: Arc<Mutex<HashMap<String, Source>>>,
    task: JoinHandle<()>,
}

impl TcpProvider {
    /// Bind and start serving. Use `127.0.0.1:0` for an ephemeral local
    /// port; tickets carry the bound address, so binding `0.0.0.0` makes
    /// tickets that only work if rewritten to a reachable host.
    pub async fn spawn(bind: SocketAddr) -> Result<Self> {
        let listener = TcpListener::bind(bind).await?;
        let addr = listener.local_addr()?;
        let blobs: Arc<Mutex<HashMap<String, Source>>> = Arc::new(Mutex::new(HashMap::new()));
        let shared = blobs.clone();
        let task = tokio::spawn(async move {
            loop {
                match listener.accept().await {
                    Ok((stream, _)) => {
                        let blobs = shared.clone();
                        tokio::spawn(async move {
                            let _ = serve_one(stream, blobs).await;
                        });
                    }
                    Err(_) => break,
                }
            }
        });
        Ok(TcpProvider { addr, blobs, task })
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    fn ticket(&self, info: &BlobInfo) -> Ticket {
        Ticket::new(TicketKind::Tcp, info, self.addr.to_string())
    }

    pub fn add_bytes(&self, name: &str, data: &[u8]) -> (BlobInfo, Ticket) {
        let info = BlobInfo {
            name: name.to_string(),
            size: data.len() as u64,
            sha256: sha256_hex(data),
            blake3: None,
            is_collection: false,
            entries: Vec::new(),
        };
        self.blobs.lock().unwrap().insert(info.sha256.clone(), Source::Bytes(data.to_vec()));
        let ticket = self.ticket(&info);
        (info, ticket)
    }

    /// Register a file for serving (streamed from disk per request).
    pub fn add_path(&self, path: &Path) -> Result<(BlobInfo, Ticket)> {
        if path.is_dir() {
            return invalid("TCP fallback serves single files; use iroh add_dir or one ticket per file");
        }
        let (sha256, size) = sha256_file(path)?;
        let info = BlobInfo {
            name: path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default(),
            size,
            sha256,
            blake3: None,
            is_collection: false,
            entries: Vec::new(),
        };
        self.blobs
            .lock()
            .unwrap()
            .insert(info.sha256.clone(), Source::File(path.to_path_buf()));
        let ticket = self.ticket(&info);
        Ok((info, ticket))
    }

    pub fn shutdown(self) {
        self.task.abort();
    }
}

async fn serve_one(stream: TcpStream, blobs: Arc<Mutex<HashMap<String, Source>>>) -> Result<()> {
    let (read, mut write) = stream.into_split();
    let mut reader = BufReader::new(read);
    let mut line = String::new();
    reader.read_line(&mut line).await?;
    let want = line.trim().strip_prefix("GET ").unwrap_or("").trim().to_ascii_lowercase();
    // Clone the source description out of the lock before awaiting.
    enum Out {
        Bytes(Vec<u8>),
        File(PathBuf),
        Missing,
    }
    let out = {
        let map = blobs.lock().unwrap();
        match map.get(&want) {
            Some(Source::Bytes(b)) => Out::Bytes(b.clone()),
            Some(Source::File(p)) => Out::File(p.clone()),
            None => Out::Missing,
        }
    };
    match out {
        Out::Missing => {
            write.write_all(format!("ERR unknown sha256 {want}\n").as_bytes()).await?;
        }
        Out::Bytes(b) => {
            write.write_all(format!("OK {} {}\n", b.len(), want).as_bytes()).await?;
            write.write_all(&b).await?;
        }
        Out::File(p) => {
            let mut f = tokio::fs::File::open(&p).await?;
            let size = f.metadata().await?.len();
            write.write_all(format!("OK {size} {want}\n").as_bytes()).await?;
            tokio::io::copy(&mut f, &mut write).await?;
        }
    }
    write.flush().await?;
    Ok(())
}

/// Fetch a TCP ticket to `dest`, verifying sha256 before installing.
pub async fn fetch_tcp(ticket: &Ticket, dest: &Path) -> Result<BlobInfo> {
    if ticket.kind != TicketKind::Tcp {
        return invalid("fetch_tcp given a non-tcp ticket");
    }
    if ticket.is_collection {
        return invalid("TCP fallback does not carry collections");
    }
    let addr: SocketAddr = ticket
        .provider
        .parse()
        .map_err(|e| Error::Invalid(format!("bad tcp provider {:?}: {e}", ticket.provider)))?;
    let stream = tokio::time::timeout(std::time::Duration::from_secs(30), TcpStream::connect(addr))
        .await
        .map_err(|_| Error::Timeout(format!("connect {addr}")))??;
    let (read, mut write) = stream.into_split();
    write.write_all(format!("GET {}\n", ticket.sha256).as_bytes()).await?;
    let mut reader = BufReader::new(read);
    let mut line = String::new();
    reader.read_line(&mut line).await?;
    let parts: Vec<&str> = line.trim().split_whitespace().collect();
    if parts.first() != Some(&"OK") || parts.len() != 3 {
        return Err(Error::Transport(format!("tcp provider refused: {}", line.trim())));
    }
    let size: u64 = parts[1].parse().map_err(|_| Error::Transport("bad size from provider".into()))?;
    if !parts[2].eq_ignore_ascii_case(&ticket.sha256) {
        return Err(Error::Transport("provider answered for a different sha256".into()));
    }
    if let Some(parent) = dest.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let tmp = crate::temp_sibling(dest);
    {
        let mut f = tokio::fs::File::create(&tmp).await?;
        let copied = tokio::io::copy(&mut reader.take(size), &mut f).await?;
        f.flush().await?;
        if copied != size {
            let _ = std::fs::remove_file(&tmp);
            return Err(Error::Transport(format!("short read: {copied} of {size} bytes")));
        }
    }
    let (actual, _) = sha256_file(&tmp)?;
    if !actual.eq_ignore_ascii_case(&ticket.sha256) {
        let _ = std::fs::remove_file(&tmp);
        return Err(Error::Sha256Mismatch { expected: ticket.sha256.clone(), actual });
    }
    crate::install_file(&tmp, dest)?;
    Ok(ticket.info())
}
