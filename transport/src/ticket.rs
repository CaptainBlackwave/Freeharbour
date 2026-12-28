//! Self-describing ticket strings: everything a fetcher needs in one
//! copy-pasteable locator — transport, provider address, content hash
//! (blake3 for iroh), and the sha256 the fetched bytes must match.
//!
//! Wire form: `freeharbour-ticket-v1:<hex of JSON>`. Hex keeps it
//! unambiguous in shells, URLs and manifest `locators[].ref_` fields.
//! A raw iroh `blob...` ticket is also accepted by [`Ticket::decode`]
//! (sha256 then unknown/empty and fetch verification is blake3-only).

use crate::{invalid, Result};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;

pub const TICKET_PREFIX: &str = "freeharbour-ticket-v1:";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TicketKind {
    Iroh,
    Tcp,
}

/// One file inside a blob/collection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntryInfo {
    pub path: String,
    pub size: u64,
    pub sha256: String,
    /// iroh blake3 hash hex, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blake3: Option<String>,
}

/// What was added / fetched. For a collection, `sha256` is the tree root
/// (see [`crate::tree_root`]) and `entries` lists every file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlobInfo {
    pub name: String,
    pub size: u64,
    pub sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blake3: Option<String>,
    pub is_collection: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub entries: Vec<EntryInfo>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ticket {
    pub v: u32,
    pub kind: TicketKind,
    pub name: String,
    pub size: u64,
    /// sha256 the fetched file must match (tree root for collections).
    /// Empty only for a raw iroh ticket wrapped by `decode`.
    pub sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blake3: Option<String>,
    pub is_collection: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub entries: Vec<EntryInfo>,
    /// iroh: the inner `blob...` BlobTicket string (provider addr + hash).
    /// tcp: `host:port` of the provider.
    pub provider: String,
}

impl Ticket {
    pub fn new(kind: TicketKind, info: &BlobInfo, provider: String) -> Self {
        Ticket {
            v: 1,
            kind,
            name: info.name.clone(),
            size: info.size,
            sha256: info.sha256.clone(),
            blake3: info.blake3.clone(),
            is_collection: info.is_collection,
            entries: info.entries.clone(),
            provider,
        }
    }

    pub fn info(&self) -> BlobInfo {
        BlobInfo {
            name: self.name.clone(),
            size: self.size,
            sha256: self.sha256.clone(),
            blake3: self.blake3.clone(),
            is_collection: self.is_collection,
            entries: self.entries.clone(),
        }
    }

    /// Encode to the single-string locator form.
    pub fn encode(&self) -> String {
        let json = serde_json::to_vec(self).expect("ticket serializable");
        format!("{TICKET_PREFIX}{}", hex::encode(json))
    }

    /// Decode a ticket string. Also accepts a bare iroh `blob...` ticket
    /// (wrapped with unknown sha256/size; blake3 verification still applies).
    pub fn decode(s: &str) -> Result<Self> {
        let s = s.trim();
        if let Some(hexpart) = s.strip_prefix(TICKET_PREFIX) {
            let bytes = hex::decode(hexpart.trim())
                .map_err(|e| crate::Error::Invalid(format!("ticket hex: {e}")))?;
            let ticket: Ticket = serde_json::from_slice(&bytes)
                .map_err(|e| crate::Error::Invalid(format!("ticket json: {e}")))?;
            ticket.validate()?;
            return Ok(ticket);
        }
        if s.starts_with("blob") {
            return Ok(Ticket {
                v: 1,
                kind: TicketKind::Iroh,
                name: String::new(),
                size: 0,
                sha256: String::new(),
                blake3: None,
                is_collection: false,
                entries: Vec::new(),
                provider: s.to_string(),
            });
        }
        invalid("unrecognized ticket (expected freeharbour-ticket-v1:... or blob...)")
    }

    fn validate(&self) -> Result<()> {
        if self.v != 1 {
            return invalid(format!("unsupported ticket version {}", self.v));
        }
        if self.provider.is_empty() {
            return invalid("ticket has no provider");
        }
        if !self.sha256.is_empty()
            && !(self.sha256.len() == 64 && self.sha256.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            return invalid("ticket sha256 is not 64 hex chars");
        }
        for e in &self.entries {
            crate::safe_join(std::path::Path::new("."), &e.path)?;
        }
        Ok(())
    }
}

impl fmt::Display for Ticket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.encode())
    }
}
impl FromStr for Ticket {
    type Err = crate::Error;
    fn from_str(s: &str) -> Result<Self> {
        Ticket::decode(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ticket_roundtrip_and_rejects_garbage() {
        let info = BlobInfo {
            name: "model.safetensors".into(),
            size: 3,
            sha256: crate::sha256_hex(b"abc"),
            blake3: Some("ab".repeat(32)),
            is_collection: false,
            entries: vec![],
        };
        let t = Ticket::new(TicketKind::Tcp, &info, "127.0.0.1:9".into());
        let s = t.encode();
        assert!(s.starts_with(TICKET_PREFIX));
        assert_eq!(Ticket::decode(&s).unwrap(), t);
        assert_eq!(s.parse::<Ticket>().unwrap(), t);
        assert!(Ticket::decode("hello").is_err());
        assert!(Ticket::decode("freeharbour-ticket-v1:zz").is_err());
        // raw iroh ticket wraps
        let raw = Ticket::decode("blobabc").unwrap();
        assert_eq!(raw.kind, TicketKind::Iroh);
        assert!(raw.sha256.is_empty());
    }
}
