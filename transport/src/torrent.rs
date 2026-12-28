//! BitTorrent export: `.torrent` metainfo + magnet link for a file or
//! directory (BitTorrent v1: bencode, SHA-1 piece hashes).
//!
//! This is export only — no torrent client/downloader is bundled
//! (librqbit was evaluated and deliberately not taken: heavy dependency
//! for a secondary path; the metainfo/magnet produced here open in any
//! standard client, and [`verify_torrent`] checks local bytes against
//! the piece hashes).

use crate::{invalid, list_files, Error, Result};
use sha1::{Digest, Sha1};
use std::collections::BTreeMap;
use std::io::Read;
use std::path::Path;

// ---------- bencode ----------

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BValue {
    Int(i64),
    Bytes(Vec<u8>),
    List(Vec<BValue>),
    Dict(BTreeMap<Vec<u8>, BValue>),
}

impl BValue {
    pub fn encode(&self, out: &mut Vec<u8>) {
        match self {
            BValue::Int(i) => out.extend_from_slice(format!("i{i}e").as_bytes()),
            BValue::Bytes(b) => {
                out.extend_from_slice(format!("{}:", b.len()).as_bytes());
                out.extend_from_slice(b);
            }
            BValue::List(items) => {
                out.push(b'l');
                for i in items {
                    i.encode(out);
                }
                out.push(b'e');
            }
            BValue::Dict(map) => {
                out.push(b'd');
                for (k, v) in map {
                    // BTreeMap iteration is already key-sorted (bencode rule).
                    out.extend_from_slice(format!("{}:", k.len()).as_bytes());
                    out.extend_from_slice(k);
                    v.encode(out);
                }
                out.push(b'e');
            }
        }
    }
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode(&mut out);
        out
    }
    pub fn get(&self, key: &[u8]) -> Option<&BValue> {
        match self {
            BValue::Dict(m) => m.get(key),
            _ => None,
        }
    }
    pub fn as_int(&self) -> Option<i64> {
        match self {
            BValue::Int(i) => Some(*i),
            _ => None,
        }
    }
    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            BValue::Bytes(b) => Some(b),
            _ => None,
        }
    }
    pub fn as_list(&self) -> Option<&[BValue]> {
        match self {
            BValue::List(l) => Some(l),
            _ => None,
        }
    }
}

/// Decode one bencoded value; returns (value, bytes consumed).
pub fn bdecode(data: &[u8]) -> Result<(BValue, usize)> {
    fn parse(data: &[u8], pos: &mut usize) -> Result<BValue> {
        let b = *data.get(*pos).ok_or_else(|| Error::Invalid("bencode: unexpected end".into()))?;
        match b {
            b'i' => {
                let end = find(data, *pos, b'e')?;
                let s = std::str::from_utf8(&data[*pos + 1..end])
                    .map_err(|_| Error::Invalid("bencode: bad int".into()))?;
                let i: i64 = s.parse().map_err(|_| Error::Invalid("bencode: bad int".into()))?;
                *pos = end + 1;
                Ok(BValue::Int(i))
            }
            b'l' | b'd' => {
                *pos += 1;
                if b == b'l' {
                    let mut items = Vec::new();
                    while *data.get(*pos).ok_or_else(|| Error::Invalid("bencode: unterminated list".into()))? != b'e' {
                        items.push(parse(data, pos)?);
                    }
                    *pos += 1;
                    Ok(BValue::List(items))
                } else {
                    let mut map = BTreeMap::new();
                    while *data.get(*pos).ok_or_else(|| Error::Invalid("bencode: unterminated dict".into()))? != b'e' {
                        let key = match parse(data, pos)? {
                            BValue::Bytes(k) => k,
                            _ => return invalid("bencode: dict key not a string"),
                        };
                        let val = parse(data, pos)?;
                        map.insert(key, val);
                    }
                    *pos += 1;
                    Ok(BValue::Dict(map))
                }
            }
            b'0'..=b'9' => {
                let colon = find(data, *pos, b':')?;
                let len: usize = std::str::from_utf8(&data[*pos..colon])
                    .ok()
                    .and_then(|s| s.parse().ok())
                    .ok_or_else(|| Error::Invalid("bencode: bad string length".into()))?;
                let start = colon + 1;
                let end = start.checked_add(len).filter(|e| *e <= data.len())
                    .ok_or_else(|| Error::Invalid("bencode: string overruns input".into()))?;
                *pos = end;
                Ok(BValue::Bytes(data[start..end].to_vec()))
            }
            _ => invalid(format!("bencode: unexpected byte {b:#x}")),
        }
    }
    fn find(data: &[u8], from: usize, byte: u8) -> Result<usize> {
        data[from..]
            .iter()
            .position(|&x| x == byte)
            .map(|p| from + p)
            .ok_or_else(|| Error::Invalid("bencode: unterminated value".into()))
    }
    let mut pos = 0;
    let v = parse(data, &mut pos)?;
    Ok((v, pos))
}

// ---------- torrent creation ----------

#[derive(Clone, Debug)]
pub struct TorrentOptions {
    /// Piece length in bytes; must be a power of two >= 16 KiB.
    /// Default 256 KiB. Use [`suggested_piece_length`] for large files.
    pub piece_length: u64,
    pub trackers: Vec<String>,
    /// Sets `private=1` in info (disables DHT/PEX in clients).
    pub private: bool,
    pub comment: Option<String>,
    /// Override the torrent display name (default: file/dir basename).
    pub name: Option<String>,
}

impl Default for TorrentOptions {
    fn default() -> Self {
        TorrentOptions { piece_length: 256 * 1024, trackers: Vec::new(), private: false, comment: None, name: None }
    }
}

/// ~1024–2048 pieces, power-of-two piece length between 16 KiB and 16 MiB.
pub fn suggested_piece_length(total_size: u64) -> u64 {
    let mut p = 16 * 1024u64;
    while p < 16 * 1024 * 1024 && total_size / p > 2048 {
        p *= 2;
    }
    p
}

#[derive(Clone, Debug)]
pub struct TorrentExport {
    /// Complete `.torrent` file bytes.
    pub metainfo: Vec<u8>,
    /// SHA-1 of the bencoded info dict, hex (the v1 infohash).
    pub info_hash_hex: String,
    pub magnet: String,
    pub name: String,
    pub total_size: u64,
    pub piece_length: u64,
    pub piece_count: usize,
    pub file_count: usize,
}

/// Create metainfo + magnet for a single file or a directory tree.
/// Files are streamed once for piece hashing; symlinks are refused.
pub fn create_torrent(path: &Path, opts: &TorrentOptions) -> Result<TorrentExport> {
    if opts.piece_length < 16 * 1024 || !opts.piece_length.is_power_of_two() {
        return invalid("piece_length must be a power of two >= 16384");
    }
    let is_dir = path.is_dir();
    let files = list_files(path)?; // (relative, absolute), sorted
    let name = opts
        .name
        .clone()
        .or_else(|| path.file_name().map(|n| n.to_string_lossy().into_owned()))
        .filter(|n| !n.is_empty())
        .ok_or_else(|| Error::Invalid("cannot determine torrent name".into()))?;

    // Piece hashes over the concatenated file stream.
    let mut pieces: Vec<u8> = Vec::new();
    let mut total: u64 = 0;
    let mut lengths: Vec<u64> = Vec::new();
    let mut piece = Sha1::new();
    let mut in_piece: u64 = 0;
    let mut buf = vec![0u8; 64 * 1024];
    for (_, abs) in &files {
        let mut f = std::fs::File::open(abs)?;
        let mut file_len = 0u64;
        loop {
            let n = f.read(&mut buf)?;
            if n == 0 {
                break;
            }
            file_len += n as u64;
            let mut chunk = &buf[..n];
            while !chunk.is_empty() {
                let take = ((opts.piece_length - in_piece) as usize).min(chunk.len());
                piece.update(&chunk[..take]);
                in_piece += take as u64;
                chunk = &chunk[take..];
                if in_piece == opts.piece_length {
                    pieces.extend_from_slice(&piece.finalize_reset());
                    in_piece = 0;
                }
            }
        }
        lengths.push(file_len);
        total += file_len;
    }
    if in_piece > 0 || total == 0 {
        pieces.extend_from_slice(&piece.finalize());
    }
    let piece_count = pieces.len() / 20;

    let mut info: BTreeMap<Vec<u8>, BValue> = BTreeMap::new();
    info.insert(b"name".to_vec(), BValue::Bytes(name.clone().into_bytes()));
    info.insert(b"piece length".to_vec(), BValue::Int(opts.piece_length as i64));
    info.insert(b"pieces".to_vec(), BValue::Bytes(pieces));
    if opts.private {
        info.insert(b"private".to_vec(), BValue::Int(1));
    }
    if is_dir {
        let file_list: Vec<BValue> = files
            .iter()
            .zip(&lengths)
            .map(|((rel, _), len)| {
                let mut d: BTreeMap<Vec<u8>, BValue> = BTreeMap::new();
                d.insert(b"length".to_vec(), BValue::Int(*len as i64));
                d.insert(
                    b"path".to_vec(),
                    BValue::List(rel.split('/').map(|c| BValue::Bytes(c.as_bytes().to_vec())).collect()),
                );
                BValue::Dict(d)
            })
            .collect();
        info.insert(b"files".to_vec(), BValue::List(file_list));
    } else {
        info.insert(b"length".to_vec(), BValue::Int(total as i64));
    }
    let info_value = BValue::Dict(info);
    let info_hash_hex = hex::encode(Sha1::digest(info_value.to_bytes()));

    let mut root: BTreeMap<Vec<u8>, BValue> = BTreeMap::new();
    if let Some(first) = opts.trackers.first() {
        root.insert(b"announce".to_vec(), BValue::Bytes(first.clone().into_bytes()));
        root.insert(
            b"announce-list".to_vec(),
            BValue::List(
                opts.trackers.iter().map(|t| BValue::List(vec![BValue::Bytes(t.clone().into_bytes())])).collect(),
            ),
        );
    }
    if let Some(c) = &opts.comment {
        root.insert(b"comment".to_vec(), BValue::Bytes(c.clone().into_bytes()));
    }
    root.insert(b"created by".to_vec(), BValue::Bytes(b"freeharbour-transport".to_vec()));
    root.insert(b"encoding".to_vec(), BValue::Bytes(b"UTF-8".to_vec()));
    root.insert(b"info".to_vec(), info_value);

    let magnet = magnet_link(&info_hash_hex, &name, total, &opts.trackers);
    Ok(TorrentExport {
        metainfo: BValue::Dict(root).to_bytes(),
        info_hash_hex,
        magnet,
        name,
        total_size: total,
        piece_length: opts.piece_length,
        piece_count,
        file_count: files.len(),
    })
}

/// `magnet:?xt=urn:btih:<hex>&dn=<name>&xl=<size>[&tr=<tracker>...]`
pub fn magnet_link(info_hash_hex: &str, name: &str, total_size: u64, trackers: &[String]) -> String {
    let mut m = format!(
        "magnet:?xt=urn:btih:{}&dn={}&xl={}",
        info_hash_hex.to_ascii_lowercase(),
        percent_encode(name),
        total_size
    );
    for t in trackers {
        m.push_str(&format!("&tr={}", percent_encode(t)));
    }
    m
}

fn percent_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => out.push(b as char),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// Recompute the infohash from raw metainfo bytes (hashes the exact
/// bencoded `info` value as it appears in the file).
pub fn info_hash_of_metainfo(metainfo: &[u8]) -> Result<String> {
    let (root, _) = bdecode(metainfo)?;
    let info = root.get(b"info").ok_or_else(|| Error::Invalid("metainfo has no info dict".into()))?;
    // Re-encoding a decoded dict is canonical (sorted keys), matching any
    // well-formed metainfo this crate or standard tools produce.
    Ok(hex::encode(Sha1::digest(info.to_bytes())))
}

/// Verify local file/dir bytes against metainfo piece hashes.
/// Returns Ok(true) only if every piece matches and sizes agree.
pub fn verify_torrent(path: &Path, metainfo: &[u8]) -> Result<bool> {
    let (root, _) = bdecode(metainfo)?;
    let info = root.get(b"info").ok_or_else(|| Error::Invalid("metainfo has no info dict".into()))?;
    let piece_length = info
        .get(b"piece length")
        .and_then(|v| v.as_int())
        .filter(|p| *p > 0)
        .ok_or_else(|| Error::Invalid("metainfo: bad piece length".into()))? as u64;
    let pieces = info
        .get(b"pieces")
        .and_then(|v| v.as_bytes())
        .ok_or_else(|| Error::Invalid("metainfo: no pieces".into()))?;
    if pieces.len() % 20 != 0 {
        return invalid("metainfo: pieces not a multiple of 20");
    }

    // Expected file list: (relative path, length).
    let expected: Vec<(String, u64)> = if let Some(files) = info.get(b"files").and_then(|v| v.as_list()) {
        let mut v = Vec::new();
        for f in files {
            let len = f.get(b"length").and_then(|x| x.as_int()).unwrap_or(-1);
            let comps: Vec<String> = f
                .get(b"path")
                .and_then(|x| x.as_list())
                .map(|l| l.iter().filter_map(|c| c.as_bytes().map(|b| String::from_utf8_lossy(b).into_owned())).collect())
                .unwrap_or_default();
            if len < 0 || comps.is_empty() {
                return invalid("metainfo: bad file entry");
            }
            v.push((comps.join("/"), len as u64));
        }
        v
    } else {
        let len = info.get(b"length").and_then(|x| x.as_int()).unwrap_or(-1);
        if len < 0 {
            return invalid("metainfo: no length/files");
        }
        vec![(String::new(), len as u64)]
    };

    let local = list_files(path)?;
    let local_paths: Vec<(String, std::path::PathBuf)> = if path.is_dir() {
        local
    } else {
        vec![(String::new(), path.to_path_buf())]
    };
    if local_paths.len() != expected.len() {
        return Ok(false);
    }

    let mut piece_idx = 0usize;
    let mut piece = Sha1::new();
    let mut in_piece: u64 = 0;
    let mut buf = vec![0u8; 64 * 1024];
    for ((exp_rel, exp_len), (loc_rel, abs)) in expected.iter().zip(&local_paths) {
        if path.is_dir() && exp_rel != loc_rel {
            return Ok(false);
        }
        let mut f = std::fs::File::open(abs)?;
        let mut file_len = 0u64;
        loop {
            let n = f.read(&mut buf)?;
            if n == 0 {
                break;
            }
            file_len += n as u64;
            let mut chunk = &buf[..n];
            while !chunk.is_empty() {
                let take = ((piece_length - in_piece) as usize).min(chunk.len());
                piece.update(&chunk[..take]);
                in_piece += take as u64;
                chunk = &chunk[take..];
                if in_piece == piece_length {
                    let digest = piece.finalize_reset();
                    if pieces.get(piece_idx * 20..piece_idx * 20 + 20) != Some(&digest[..]) {
                        return Ok(false);
                    }
                    piece_idx += 1;
                    in_piece = 0;
                }
            }
        }
        if file_len != *exp_len {
            return Ok(false);
        }
    }
    if in_piece > 0 {
        let digest = piece.finalize();
        if pieces.get(piece_idx * 20..piece_idx * 20 + 20) != Some(&digest[..]) {
            return Ok(false);
        }
        piece_idx += 1;
    }
    Ok(piece_idx == pieces.len() / 20)
}
