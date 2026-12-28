//! Freeharbour shared types: identity, manifests, registry records, merge logic.
//! Canonical encoding for signing/hashing is deterministic JSON (serde_json
//! with BTreeMap-backed structs; field order fixed by struct definition).
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Deterministic bytes for a serializable value (used for signing + ids).
pub fn canonical<T: Serialize>(v: &T) -> Vec<u8> {
    serde_json::to_vec(v).expect("serializable")
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Identity {
    pub owner_id: String,      // sha256(pubkey)[..16] hex
    pub public_key: String,    // hex ed25519
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub secret_key: Option<String>, // hex; only in local keyring, never published
}

impl Identity {
    pub fn generate() -> Self {
        use ed25519_dalek::SigningKey;
        let mut rng = rand::rngs::OsRng;
        let sk = SigningKey::generate(&mut rng);
        Self::from_secret_bytes(&sk.to_bytes())
    }
    pub fn from_secret_bytes(secret: &[u8; 32]) -> Self {
        use ed25519_dalek::SigningKey;
        let sk = SigningKey::from_bytes(secret);
        let pk = sk.verifying_key().to_bytes();
        Identity {
            owner_id: sha256_hex(&pk)[..16].to_string(),
            public_key: hex::encode(pk),
            secret_key: Some(hex::encode(secret)),
        }
    }
    pub fn public(&self) -> Self {
        Identity { secret_key: None, ..self.clone() }
    }
    pub fn sign(&self, msg: &[u8]) -> String {
        use ed25519_dalek::{Signer, SigningKey};
        let secret = self.secret_key.as_ref().expect("signing requires secret key");
        let bytes: [u8; 32] = hex::decode(secret).unwrap().try_into().unwrap();
        hex::encode(SigningKey::from_bytes(&bytes).sign(msg).to_bytes())
    }
}

pub fn verify(public_key_hex: &str, msg: &[u8], sig_hex: &str) -> bool {
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};
    let (Ok(pk), Ok(sig)) = (hex::decode(public_key_hex), hex::decode(sig_hex)) else { return false };
    let (Ok(pk), Ok(sig)) = (<[u8; 32]>::try_from(pk.as_slice()), <[u8; 64]>::try_from(sig.as_slice())) else { return false };
    VerifyingKey::from_bytes(&pk)
        .map(|k| k.verify(msg, &Signature::from_bytes(&sig)).is_ok())
        .unwrap_or(false)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RepoKind { Model, Dataset, Space }

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CardMeta {
    pub licence: String,
    #[serde(default)] pub pipeline_tag: Option<String>,
    #[serde(default)] pub tags: Vec<String>,
    #[serde(default)] pub base_model: Option<String>,
    #[serde(default)] pub language: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Locator {
    #[serde(rename = "type")] pub kind: String, // https | iroh | bittorrent | freenet-chunk | local
    pub ref_: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct FileEntry {
    pub path: String,
    pub size: u64,
    pub sha256: String,
    #[serde(default)] pub chunks: Vec<String>, // chunk sha256 list, 1MiB chunks
    #[serde(default)] pub locators: Vec<Locator>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Manifest {
    pub v: u32,
    pub kind: RepoKind,
    pub repo_id: String,       // owner_id/slug
    pub slug: String,
    pub owner_id: String,
    pub public_key: String,
    #[serde(default)] pub parent: Option<String>,
    pub created_unix: u64,
    pub message: String,
    pub card: CardMeta,
    #[serde(default)] pub card_markdown: String,
    pub files: Vec<FileEntry>,
    pub tree_root: String,     // sha256 over sorted "path sha256 size" lines
    #[serde(default)] pub signature: String, // over canonical(manifest with signature="")
}

impl Manifest {
    pub fn compute_tree_root(files: &[FileEntry]) -> String {
        let mut sorted: Vec<_> = files.iter().collect();
        sorted.sort_by(|a, b| a.path.cmp(&b.path));
        let mut h = Sha256::new();
        for f in sorted { h.update(format!("{} {} {}\n", f.path, f.sha256, f.size).as_bytes()); }
        hex::encode(h.finalize())
    }
    pub fn unsigned_bytes(&self) -> Vec<u8> {
        let mut m = self.clone(); m.signature = String::new(); canonical(&m)
    }
    pub fn sign_with(&mut self, id: &Identity) { self.signature = id.sign(&self.unsigned_bytes()); }
    pub fn verify(&self) -> bool {
        self.tree_root == Self::compute_tree_root(&self.files)
            && verify(&self.public_key, &self.unsigned_bytes(), &self.signature)
    }
    pub fn rev_id(&self) -> String { sha256_hex(&canonical(self)) }
}

/// Registry listing record (what registry shards store).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Listing {
    pub repo_id: String,
    pub slug: String,
    pub owner_id: String,
    pub public_key: String,
    pub kind: RepoKind,
    pub card: CardMeta,
    pub latest_rev: String,
    pub manifest: Manifest,
    pub updated_unix: u64,
    #[serde(default)] pub signature: String,
}
impl Listing {
    pub fn unsigned_bytes(&self) -> Vec<u8> { let mut l = self.clone(); l.signature = String::new(); canonical(&l) }
    pub fn sign_with(&mut self, id: &Identity) { self.signature = id.sign(&self.unsigned_bytes()); }
    pub fn verify(&self) -> bool {
        self.manifest.verify() && verify(&self.public_key, &self.unsigned_bytes(), &self.signature)
    }
}

/// Registry shard state: merge = union, per repo keep highest updated_unix
/// (tie-break: larger latest_rev) — associative/commutative/idempotent.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct RegistryState {
    pub listings: BTreeMap<String, Listing>,
}
impl RegistryState {
    pub fn merge(&mut self, other: RegistryState) {
        for (k, v) in other.listings {
            match self.listings.get(&k) {
                Some(cur) if (cur.updated_unix, &cur.latest_rev) >= (v.updated_unix, &v.latest_rev) => {}
                _ => { self.listings.insert(k, v); }
            }
        }
    }
    pub fn shard_of(repo_id: &str) -> u8 { u8::from_str_radix(&sha256_hex(repo_id.as_bytes())[..2], 16).unwrap_or(0) }
}

/// Profile state: single-writer LWW by version.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ProfileState {
    pub owner_id: String,
    pub public_key: String,
    pub display_name: String,
    #[serde(default)] pub bio: String,
    pub version: u64,
    #[serde(default)] pub tombstone: bool,
    #[serde(default)] pub signature: String,
}
impl ProfileState {
    pub fn unsigned_bytes(&self) -> Vec<u8> { let mut p = self.clone(); p.signature = String::new(); canonical(&p) }
    pub fn verify(&self) -> bool { verify(&self.public_key, &self.unsigned_bytes(), &self.signature) }
    pub fn merge(&mut self, other: ProfileState) {
        if (other.version, &other.signature) > (self.version, &self.signature) { *self = other; }
    }
}

/// Repo state: append-only signed version set + LWW branch pointers.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct RepoState {
    pub repo_id: String,
    pub versions: BTreeMap<String, Manifest>, // rev_id -> manifest
    pub branches: BTreeMap<String, BranchPointer>,
    #[serde(default)] pub tombstones: BTreeSet<String>,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct BranchPointer { pub rev: String, pub counter: u64, pub signature: String }
impl RepoState {
    pub fn merge(&mut self, other: RepoState) {
        for (k, v) in other.versions { self.versions.entry(k).or_insert(v); }
        for (k, v) in other.branches {
            match self.branches.get(&k) {
                Some(cur) if (cur.counter, &cur.rev) >= (v.counter, &v.rev) => {}
                _ => { self.branches.insert(k, v); }
            }
        }
        self.tombstones.extend(other.tombstones);
    }
}

/// Curator list state.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct CuratorState {
    pub curator_id: String,
    pub public_key: String,
    pub verdicts: BTreeMap<String, Verdict>, // repo_id -> verdict
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Verdict {
    pub action: String, // endorse | hide | flag
    pub reason: String,
    pub updated_unix: u64,
    #[serde(default)] pub signature: String,
}
impl CuratorState {
    pub fn merge(&mut self, other: CuratorState) {
        for (k, v) in other.verdicts {
            match self.verdicts.get(&k) {
                Some(cur) if cur.updated_unix >= v.updated_unix => {}
                _ => { self.verdicts.insert(k, v); }
            }
        }
    }
}

/// Chunk contract state: content-addressed bytes, validate = hash check.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ChunkState {
    pub sha256: String,
    pub data_hex: String,
}
impl ChunkState {
    pub fn new(data: &[u8]) -> Self { ChunkState { sha256: sha256_hex(data), data_hex: hex::encode(data) } }
    pub fn validate(&self) -> bool {
        hex::decode(&self.data_hex).map(|d| sha256_hex(&d) == self.sha256).unwrap_or(false)
    }
    pub fn merge(&mut self, other: ChunkState) { if other.validate() { *self = other; } }
}

pub const CHUNK_SIZE: usize = 1024 * 1024;
pub fn chunk_hashes(data: &[u8]) -> Vec<String> {
    if data.is_empty() { return vec![sha256_hex(&[])]; }
    data.chunks(CHUNK_SIZE).map(sha256_hex).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    fn manifest(id: &Identity) -> Manifest {
        let files = vec![FileEntry { path: "model.gguf".into(), size: 3, sha256: sha256_hex(b"abc"),
            chunks: chunk_hashes(b"abc"), locators: vec![Locator{kind:"https".into(), ref_:"https://example.com/m".into()}] }];
        let mut m = Manifest { v: 1, kind: RepoKind::Model, repo_id: format!("{}/tiny", id.owner_id),
            slug: "tiny".into(), owner_id: id.owner_id.clone(), public_key: id.public_key.clone(),
            parent: None, created_unix: 1, message: "init".into(),
            card: CardMeta { licence: "apache-2.0".into(), pipeline_tag: Some("text-generation".into()),
                tags: vec![], base_model: None, language: vec!["en".into()] },
            card_markdown: "# Tiny".into(), tree_root: Manifest::compute_tree_root(&files),
            files, signature: String::new() };
        m.sign_with(id); m
    }
    #[test] fn sign_verify_and_tamper() {
        let id = Identity::generate(); let m = manifest(&id);
        assert!(m.verify());
        let mut bad = m.clone(); bad.files[0].size = 99; assert!(!bad.verify());
        let mut bad2 = m.clone(); bad2.slug = "evil".into(); assert!(!bad2.verify());
    }
    #[test] fn registry_merge_idempotent_commutative() {
        let id = Identity::generate(); let m = manifest(&id);
        let mut l = Listing { repo_id: m.repo_id.clone(), slug: "tiny".into(), owner_id: id.owner_id.clone(),
            public_key: id.public_key.clone(), kind: RepoKind::Model, card: m.card.clone(),
            latest_rev: m.rev_id(), manifest: m, updated_unix: 10, signature: String::new() };
        l.sign_with(&id); assert!(l.verify());
        let mut a = RegistryState::default(); a.listings.insert(l.repo_id.clone(), l.clone());
        let mut b = a.clone(); b.merge(a.clone()); assert_eq!(a, b);
        let mut c = RegistryState::default(); c.merge(b.clone()); c.merge(a.clone()); assert_eq!(b, c);
    }
    #[test] fn chunk_validate() {
        let c = ChunkState::new(b"hello"); assert!(c.validate());
        let mut bad = c.clone(); bad.data_hex = hex::encode(b"evil!"); assert!(!bad.validate());
    }
}
