//! Freeharbour shared types: identity, manifests, registry records, merge logic.
//! Canonical encoding for signing/hashing is deterministic JSON (serde_json
//! with BTreeMap-backed structs; field order fixed by struct definition).
//!
//! Contract-safety batch (GAPS.md G-8..G-11, G-14, G-17, G-22):
//! - Every signed record carries a signature/identity *version* slot
//!   (`sig_version`, default 1 = Ed25519). It is omitted from the JSON when
//!   it is 1, so pre-batch signed records still verify byte-for-byte; a
//!   future hybrid (Ed25519+ML-DSA) record serializes `sig_version: 2` and
//!   is covered by its signature. Verifiers reject unknown versions.
//! - Last-writer-wins is counter-first (`seq`), timestamps only break ties
//!   between equal counters, so a future-dated record cannot pin itself
//!   against a later honest update that increments `seq`. Legacy records
//!   deserialize with `seq = 0` (omitted from JSON at 0, same trick).
//! - Registry listings and social posts/comments carry proof-of-work
//!   ([`ProofOfWork`], [`mint_pow`]/[`verify_pow`]); difficulty is a
//!   contract-params value defaulting to [`DEFAULT_REGISTRY_POW_BITS`] /
//!   [`DEFAULT_SOCIAL_POW_BITS`].
//! - Signed tombstones/blocklist entries ([`RepoTombstone`],
//!   [`CuratorTombstone`], [`HashBlock`]) replace the old unsigned
//!   tombstone set; the old JSON array form still *parses* (entries are
//!   dropped as unauthenticated) so old states load instead of wiping.
//! - Merge helpers here use exactly the contracts' total orders, and
//!   `trim_to_cap` implements the deterministic eviction the contracts
//!   apply so a merge can never produce over-cap state (G-9).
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

pub fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Reason codes on tombstones/blocklist entries: short machine-readable
/// slugs (`spam`, `malware`, `retracted`, `legal`, ...), never free text.
pub fn valid_reason_code(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

// ---- signature / identity versioning (G-17) ----

/// Current signature format: 1 = bare Ed25519, owner_id = sha256(pk)[..16].
pub const SIG_VERSION: u32 = 1;
pub fn default_sig_version() -> u32 { SIG_VERSION }
pub fn is_default_sig_version(v: &u32) -> bool { *v == SIG_VERSION }
pub fn is_zero_u64(v: &u64) -> bool { *v == 0 }
fn default_true() -> bool { true }
fn is_true(v: &bool) -> bool { *v }

// ---- proof of work (G-10) ----

/// Default difficulty for a registry listing: ~65k hashes, well under a
/// second on a laptop, expensive at spam scale. Contract params may raise
/// or lower it per instance; clients mint for the params they publish to.
pub const DEFAULT_REGISTRY_POW_BITS: u32 = 16;
/// Default difficulty for a social thread/comment: ~16k hashes.
pub const DEFAULT_SOCIAL_POW_BITS: u32 = 14;
/// Params asking for more than this are rejected as unusable/DoS bait.
pub const MAX_POW_BITS: u32 = 28;
pub fn default_registry_pow_bits() -> u32 { DEFAULT_REGISTRY_POW_BITS }
pub fn default_social_pow_bits() -> u32 { DEFAULT_SOCIAL_POW_BITS }

/// A proof-of-work stamp: `sha256(challenge || nonce_be)` must have at
/// least `bits` leading zero bits. The challenge binds the stamp to one
/// record's content (see `Listing::pow_challenge`), and the record's
/// signature covers the stamp, so stamps cannot be transplanted.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProofOfWork {
    pub nonce: u64,
    pub bits: u32,
}

pub fn leading_zero_bits(hash: &[u8]) -> u32 {
    let mut n = 0;
    for b in hash {
        if *b == 0 { n += 8; } else { n += b.leading_zeros(); break; }
    }
    n
}

fn pow_hash(challenge: &[u8], nonce: u64) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"freeharbour-pow-v1");
    h.update(challenge);
    h.update(nonce.to_be_bytes());
    h.finalize().into()
}

/// Mint a stamp for `challenge` at `bits` difficulty (client-side only;
/// contracts only verify). Deterministic: smallest winning nonce.
pub fn mint_pow(challenge: &[u8], bits: u32) -> ProofOfWork {
    let mut nonce = 0u64;
    loop {
        if leading_zero_bits(&pow_hash(challenge, nonce)) >= bits {
            return ProofOfWork { nonce, bits };
        }
        nonce += 1;
    }
}

/// Verify a stamp meets `required_bits`. The claimed `bits` must itself be
/// honest (hash really has that many leading zeros) and within sane bounds.
pub fn verify_pow(challenge: &[u8], pow: &ProofOfWork, required_bits: u32) -> bool {
    pow.bits >= required_bits
        && pow.bits <= MAX_POW_BITS
        && leading_zero_bits(&pow_hash(challenge, pow.nonce)) >= pow.bits
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Identity {
    pub owner_id: String,      // sha256(pubkey)[..16] hex
    pub public_key: String,    // hex ed25519
    /// Identity format version (1 = Ed25519 derivation above). Omitted
    /// from JSON at 1 so existing keyring files are unchanged.
    #[serde(default = "default_sig_version", skip_serializing_if = "is_default_sig_version")]
    pub identity_version: u32,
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
            identity_version: SIG_VERSION,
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
    #[serde(default = "default_sig_version", skip_serializing_if = "is_default_sig_version")]
    pub sig_version: u32,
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
        self.sig_version == SIG_VERSION
            && self.tree_root == Self::compute_tree_root(&self.files)
            && verify(&self.public_key, &self.unsigned_bytes(), &self.signature)
    }
    pub fn rev_id(&self) -> String { sha256_hex(&canonical(self)) }
}

/// Registry listing record (what registry shards store). Slim by contract
/// rule: the registry caps embedded card markdown well below the repo
/// contract's cap; the full card lives in the repo contract (G-14).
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
    /// Per-repo update counter, incremented by the publisher on every
    /// listing update. Merge is seq-first (G-22); legacy listings are 0.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub seq: u64,
    /// Anti-spam stamp over [`Listing::pow_challenge`]; required by the
    /// registry contract at the params' difficulty (G-10).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pow: Option<ProofOfWork>,
    #[serde(default = "default_sig_version", skip_serializing_if = "is_default_sig_version")]
    pub sig_version: u32,
    #[serde(default)] pub signature: String,
}
impl Listing {
    pub fn unsigned_bytes(&self) -> Vec<u8> { let mut l = self.clone(); l.signature = String::new(); canonical(&l) }
    /// Bytes the PoW stamp is minted over: the listing with stamp and
    /// signature blanked, so the stamp binds repo, rev, seq and content.
    pub fn pow_challenge(&self) -> Vec<u8> {
        let mut l = self.clone(); l.signature = String::new(); l.pow = None; canonical(&l)
    }
    /// Mint (or keep, if already strong enough) a stamp at `bits`.
    /// Invalidates any existing signature — sign afterwards.
    pub fn mint_pow(&mut self, bits: u32) {
        let ok = self.pow.as_ref().map_or(false, |p| verify_pow(&self.pow_challenge(), p, bits));
        if !ok { self.pow = Some(mint_pow(&self.pow_challenge(), bits)); }
    }
    pub fn verify_pow(&self, required_bits: u32) -> bool {
        required_bits == 0
            || self.pow.as_ref().map_or(false, |p| verify_pow(&self.pow_challenge(), p, required_bits))
    }
    /// Sign, minting a default-difficulty stamp first if needed, so
    /// existing client flows produce registry-valid listings unchanged.
    pub fn sign_with(&mut self, id: &Identity) { self.sign_with_pow(id, DEFAULT_REGISTRY_POW_BITS) }
    pub fn sign_with_pow(&mut self, id: &Identity, bits: u32) {
        self.mint_pow(bits);
        self.signature = id.sign(&self.unsigned_bytes());
    }
    /// Signature validity only (manifest + listing). PoW is checked
    /// separately against the target instance's params: [`Listing::verify_pow`].
    pub fn verify(&self) -> bool {
        self.sig_version == SIG_VERSION
            && self.manifest.verify()
            && verify(&self.public_key, &self.unsigned_bytes(), &self.signature)
    }
}

/// Total merge order for listings, shared by common and the registry
/// contract: seq first, then timestamp, then deterministic tie-breaks.
pub fn listing_merge_key(l: &Listing) -> (u64, u64, String, String, String) {
    (l.seq, l.updated_unix, l.latest_rev.clone(), l.signature.clone(), sha256_hex(&canonical(l)))
}

/// Registry shard state: merge = union, per repo keep the listing with the
/// highest [`listing_merge_key`] — associative/commutative/idempotent
/// (before trimming; see `trim_to_cap`).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct RegistryState {
    pub listings: BTreeMap<String, Listing>,
}
impl RegistryState {
    pub fn merge(&mut self, other: RegistryState) {
        for (k, v) in other.listings {
            match self.listings.get(&k) {
                Some(cur) if listing_merge_key(cur) >= listing_merge_key(&v) => {}
                _ => { self.listings.insert(k, v); }
            }
        }
    }
    pub fn shard_of(repo_id: &str) -> u8 { Self::shard_of_version(repo_id, 1) }
    /// Shard assignment per scheme version (G-14). Only v1 (first byte of
    /// sha256(repo_id), 256 shards) exists; a future re-shard bumps the
    /// params' `shard_version` instead of silently re-keying by accident.
    pub fn shard_of_version(repo_id: &str, _shard_version: u32) -> u8 {
        u8::from_str_radix(&sha256_hex(repo_id.as_bytes())[..2], 16).unwrap_or(0)
    }
    /// Deterministic trim-to-cap (G-9): evict oldest/lowest-priority
    /// listings first — ascending `(seq, updated_unix, latest_rev,
    /// repo_id)` — until the encoded state fits `cap`. Pure function of
    /// the listing set, so every peer trims identically regardless of
    /// merge order; the result always fits (possibly empty if a single
    /// listing exceeds the cap, which per-listing caps prevent).
    /// Returns the number evicted.
    pub fn trim_to_cap(&mut self, cap: usize) -> usize {
        let mut total = canonical(self).len();
        if total <= cap { return 0; }
        let mut order: Vec<(u64, u64, String, String)> = self.listings.iter()
            .map(|(k, l)| (l.seq, l.updated_unix, l.latest_rev.clone(), k.clone())).collect();
        order.sort();
        let mut evicted = 0;
        for (_, _, _, repo_id) in order {
            if total <= cap { break; }
            if let Some(l) = self.listings.remove(&repo_id) {
                total = total.saturating_sub(repo_id.len() + canonical(&l).len() + 4);
                evicted += 1;
            }
        }
        // Estimation drift (commas/braces): exact-check, evict more if needed.
        while canonical(self).len() > cap {
            let Some(victim) = self.listings.iter()
                .min_by_key(|(k, l)| (l.seq, l.updated_unix, l.latest_rev.clone(), (*k).clone()))
                .map(|(k, _)| k.clone()) else { break };
            self.listings.remove(&victim);
            evicted += 1;
        }
        evicted
    }
}

/// Profile state: single-writer LWW by version counter.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ProfileState {
    pub owner_id: String,
    pub public_key: String,
    pub display_name: String,
    #[serde(default)] pub bio: String,
    pub version: u64,
    #[serde(default)] pub tombstone: bool,
    #[serde(default = "default_sig_version", skip_serializing_if = "is_default_sig_version")]
    pub sig_version: u32,
    #[serde(default)] pub signature: String,
}
impl ProfileState {
    pub fn unsigned_bytes(&self) -> Vec<u8> { let mut p = self.clone(); p.signature = String::new(); canonical(&p) }
    pub fn verify(&self) -> bool {
        self.sig_version == SIG_VERSION
            && verify(&self.public_key, &self.unsigned_bytes(), &self.signature)
    }
    pub fn merge(&mut self, other: ProfileState) {
        let key = |p: &ProfileState| (p.version, p.signature.clone(), sha256_hex(&canonical(p)));
        if key(&other) > key(self) { *self = other; }
    }
}

/// Signed publisher retraction of one repo version (G-11). Retained in
/// state alongside the version (deleting the version would break merge
/// idempotence — a stale peer would resurrect it); clients must treat an
/// `active` tombstone's rev as retracted. A higher-`seq` record with
/// `active: false` undoes the retraction.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RepoTombstone {
    pub repo_id: String,
    pub rev_id: String,
    pub reason_code: String,
    #[serde(default)] pub reason: String,
    pub created_unix: u64,
    pub seq: u64,
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub active: bool,
    pub sig_version: u32,
    #[serde(default)] pub signature: String,
}
impl RepoTombstone {
    pub fn new(repo_id: &str, rev_id: &str, reason_code: &str, created_unix: u64, seq: u64) -> Self {
        RepoTombstone {
            repo_id: repo_id.into(), rev_id: rev_id.into(), reason_code: reason_code.into(),
            reason: String::new(), created_unix, seq, active: true,
            sig_version: SIG_VERSION, signature: String::new(),
        }
    }
    pub fn unsigned_bytes(&self) -> Vec<u8> { let mut t = self.clone(); t.signature = String::new(); canonical(&t) }
    pub fn sign_with(&mut self, id: &Identity) { self.signature = id.sign(&self.unsigned_bytes()); }
    pub fn verify(&self, public_key: &str) -> bool {
        self.sig_version == SIG_VERSION
            && valid_reason_code(&self.reason_code)
            && is_hex64(&self.rev_id)
            && !self.signature.is_empty()
            && verify(public_key, &self.unsigned_bytes(), &self.signature)
    }
}
pub fn repo_tombstone_merge_key(t: &RepoTombstone) -> (u64, u64, String, String) {
    (t.seq, t.created_unix, t.signature.clone(), sha256_hex(&canonical(t)))
}

/// Legacy tombstones were a bare JSON array of rev-id strings (unsigned,
/// unauthenticated). Parse that form as empty — dropping them — instead
/// of failing the whole state decode and wiping the repo (G-9/G-11).
fn de_repo_tombstones<'de, D>(d: D) -> Result<BTreeMap<String, RepoTombstone>, D::Error>
where D: serde::Deserializer<'de> {
    let v = serde_json::Value::deserialize(d)?;
    match v {
        serde_json::Value::Object(_) => serde_json::from_value(v).map_err(serde::de::Error::custom),
        _ => Ok(BTreeMap::new()),
    }
}

/// Repo state: append-only signed version set + LWW branch pointers +
/// signed version tombstones (key = rev_id).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct RepoState {
    pub repo_id: String,
    pub versions: BTreeMap<String, Manifest>, // rev_id -> manifest
    pub branches: BTreeMap<String, BranchPointer>,
    #[serde(default, deserialize_with = "de_repo_tombstones")]
    pub tombstones: BTreeMap<String, RepoTombstone>,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct BranchPointer {
    pub rev: String,
    pub counter: u64,
    #[serde(default = "default_sig_version", skip_serializing_if = "is_default_sig_version")]
    pub sig_version: u32,
    pub signature: String,
}
pub fn branch_merge_key(p: &BranchPointer) -> (u64, String, String, String) {
    (p.counter, p.rev.clone(), p.signature.clone(), sha256_hex(&canonical(p)))
}
impl RepoState {
    pub fn merge(&mut self, other: RepoState) {
        for (k, v) in other.versions {
            match self.versions.get(&k) {
                Some(cur) if sha256_hex(&canonical(cur)) >= sha256_hex(&canonical(&v)) => {}
                _ => { self.versions.insert(k, v); }
            }
        }
        for (k, v) in other.branches {
            match self.branches.get(&k) {
                Some(cur) if branch_merge_key(cur) >= branch_merge_key(&v) => {}
                _ => { self.branches.insert(k, v); }
            }
        }
        for (k, v) in other.tombstones {
            match self.tombstones.get(&k) {
                Some(cur) if repo_tombstone_merge_key(cur) >= repo_tombstone_merge_key(&v) => {}
                _ => { self.tombstones.insert(k, v); }
            }
        }
    }
    /// Is this rev actively retracted by a signed tombstone?
    pub fn is_tombstoned(&self, rev_id: &str) -> bool {
        self.tombstones.get(rev_id).map_or(false, |t| t.active)
    }
    /// Deterministic trim-to-cap (G-9). Eviction order, lowest priority
    /// first: (1) oldest versions no branch points at, (2) oldest
    /// branch-pointed versions (their branch pointers go with them, so
    /// the result never has a dangling pointer), (3) remaining branch
    /// pointers by ascending counter, (4) tombstones by ascending seq —
    /// tombstones are tiny and safety-critical, so they go last.
    /// Returns the number of records evicted.
    pub fn trim_to_cap(&mut self, cap: usize) -> usize {
        let mut total = canonical(self).len();
        if total <= cap { return 0; }
        let pointed: BTreeSet<&str> = self.branches.values().map(|p| p.rev.as_str()).collect();
        let mut versions: Vec<(bool, u64, String)> = self.versions.iter()
            .map(|(rev, m)| (pointed.contains(rev.as_str()), m.created_unix, rev.clone())).collect();
        versions.sort();
        let mut evicted = 0;
        for (_, _, rev) in versions {
            if total <= cap { break; }
            if let Some(m) = self.versions.remove(&rev) {
                total = total.saturating_sub(rev.len() + canonical(&m).len() + 4);
                evicted += 1;
                let dangling: Vec<String> = self.branches.iter()
                    .filter(|(_, p)| p.rev == rev).map(|(n, _)| n.clone()).collect();
                for name in dangling {
                    if let Some(p) = self.branches.remove(&name) {
                        total = total.saturating_sub(name.len() + canonical(&p).len() + 4);
                        evicted += 1;
                    }
                }
            }
        }
        if total > cap {
            let mut branches: Vec<(u64, String)> = self.branches.iter()
                .map(|(n, p)| (p.counter, n.clone())).collect();
            branches.sort();
            for (_, name) in branches {
                if total <= cap { break; }
                if let Some(p) = self.branches.remove(&name) {
                    total = total.saturating_sub(name.len() + canonical(&p).len() + 4);
                    evicted += 1;
                }
            }
        }
        if total > cap {
            let mut tombs: Vec<(u64, u64, String)> = self.tombstones.values()
                .map(|t| (t.seq, t.created_unix, t.rev_id.clone())).collect();
            tombs.sort();
            for (_, _, rev) in tombs {
                if total <= cap { break; }
                if let Some(t) = self.tombstones.remove(&rev) {
                    total = total.saturating_sub(rev.len() + canonical(&t).len() + 4);
                    evicted += 1;
                }
            }
        }
        while canonical(self).len() > cap {
            // Exact-check fallback: shed tombstones, then anything left.
            if let Some(k) = self.tombstones.keys().next().cloned() { self.tombstones.remove(&k); }
            else if let Some(k) = self.branches.keys().next().cloned() { self.branches.remove(&k); }
            else if let Some(k) = self.versions.keys().next().cloned() { self.versions.remove(&k); }
            else { break; }
            evicted += 1;
        }
        evicted
    }
}

/// Curator verdict actions. `remove` is the signed verdict-removal record
/// (G-11): retained in the map at a higher seq so a stale endorse/hide
/// cannot resurrect; clients treat it as "no verdict". `feature` is the
/// featured list, distinct from `endorse` (G-8).
pub const ACTION_ENDORSE: &str = "endorse";
pub const ACTION_FEATURE: &str = "feature";
pub const ACTION_FLAG: &str = "flag";
pub const ACTION_HIDE: &str = "hide";
pub const ACTION_REMOVE: &str = "remove";
pub const CURATOR_ACTIONS: [&str; 5] =
    [ACTION_ENDORSE, ACTION_FEATURE, ACTION_FLAG, ACTION_HIDE, ACTION_REMOVE];

/// One hash-blocklist entry (G-8): a file/chunk sha256 the curator says
/// clients/gateways must never fetch or serve, whatever repo lists it.
/// `blocked: false` at a higher seq unblocks. Key = sha256.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct HashBlock {
    pub curator_id: String,
    pub sha256: String,
    pub reason_code: String,
    #[serde(default)] pub reason: String,
    pub created_unix: u64,
    pub seq: u64,
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub blocked: bool,
    pub sig_version: u32,
    #[serde(default)] pub signature: String,
}
impl HashBlock {
    pub fn new(curator_id: &str, sha256: &str, reason_code: &str, created_unix: u64, seq: u64) -> Self {
        HashBlock {
            curator_id: curator_id.into(), sha256: sha256.into(), reason_code: reason_code.into(),
            reason: String::new(), created_unix, seq, blocked: true,
            sig_version: SIG_VERSION, signature: String::new(),
        }
    }
    pub fn unsigned_bytes(&self) -> Vec<u8> { let mut b = self.clone(); b.signature = String::new(); canonical(&b) }
    pub fn sign_with(&mut self, id: &Identity) { self.signature = id.sign(&self.unsigned_bytes()); }
    pub fn verify(&self, public_key: &str) -> bool {
        self.sig_version == SIG_VERSION
            && valid_reason_code(&self.reason_code)
            && is_hex64(&self.sha256)
            && !self.signature.is_empty()
            && verify(public_key, &self.unsigned_bytes(), &self.signature)
    }
}
pub fn hash_block_merge_key(b: &HashBlock) -> (u64, u64, String, String) {
    (b.seq, b.created_unix, b.signature.clone(), sha256_hex(&canonical(b)))
}

/// Structured curator tombstone (G-8): repo id + manifest hash + reason
/// code + date, signed. `manifest_hash` empty tombstones the whole repo;
/// otherwise only that revision. `active: false` at higher seq undoes it.
/// Key = [`curator_tombstone_key`].
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CuratorTombstone {
    pub curator_id: String,
    pub repo_id: String,
    #[serde(default)] pub manifest_hash: String,
    pub reason_code: String,
    #[serde(default)] pub reason: String,
    pub created_unix: u64,
    pub seq: u64,
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub active: bool,
    pub sig_version: u32,
    #[serde(default)] pub signature: String,
}
pub fn curator_tombstone_key(repo_id: &str, manifest_hash: &str) -> String {
    format!("{repo_id}@{manifest_hash}")
}
impl CuratorTombstone {
    pub fn new(curator_id: &str, repo_id: &str, manifest_hash: &str, reason_code: &str,
               created_unix: u64, seq: u64) -> Self {
        CuratorTombstone {
            curator_id: curator_id.into(), repo_id: repo_id.into(),
            manifest_hash: manifest_hash.into(), reason_code: reason_code.into(),
            reason: String::new(), created_unix, seq, active: true,
            sig_version: SIG_VERSION, signature: String::new(),
        }
    }
    pub fn key(&self) -> String { curator_tombstone_key(&self.repo_id, &self.manifest_hash) }
    pub fn unsigned_bytes(&self) -> Vec<u8> { let mut t = self.clone(); t.signature = String::new(); canonical(&t) }
    pub fn sign_with(&mut self, id: &Identity) { self.signature = id.sign(&self.unsigned_bytes()); }
    pub fn verify(&self, public_key: &str) -> bool {
        self.sig_version == SIG_VERSION
            && valid_reason_code(&self.reason_code)
            && (self.manifest_hash.is_empty() || is_hex64(&self.manifest_hash))
            && !self.signature.is_empty()
            && verify(public_key, &self.unsigned_bytes(), &self.signature)
    }
}
pub fn curator_tombstone_merge_key(t: &CuratorTombstone) -> (u64, u64, String, String) {
    (t.seq, t.created_unix, t.signature.clone(), sha256_hex(&canonical(t)))
}

/// Curator list state: verdicts + hash blocklist + structured tombstones.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct CuratorState {
    pub curator_id: String,
    pub public_key: String,
    pub verdicts: BTreeMap<String, Verdict>, // repo_id -> verdict
    #[serde(default)]
    pub blocklist: BTreeMap<String, HashBlock>, // sha256 -> entry
    #[serde(default)]
    pub tombstones: BTreeMap<String, CuratorTombstone>, // curator_tombstone_key -> entry
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Verdict {
    pub action: String, // endorse | feature | flag | hide | remove
    pub reason: String,
    pub updated_unix: u64,
    /// Per-repo counter, incremented on every verdict change (incl.
    /// removal). Merge is seq-first (G-22); legacy verdicts are 0.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub seq: u64,
    #[serde(default = "default_sig_version", skip_serializing_if = "is_default_sig_version")]
    pub sig_version: u32,
    #[serde(default)] pub signature: String,
}
pub fn verdict_merge_key(v: &Verdict) -> (u64, u64, String, String) {
    (v.seq, v.updated_unix, v.signature.clone(), sha256_hex(&canonical(v)))
}
impl CuratorState {
    pub fn merge(&mut self, other: CuratorState) {
        for (k, v) in other.verdicts {
            match self.verdicts.get(&k) {
                Some(cur) if verdict_merge_key(cur) >= verdict_merge_key(&v) => {}
                _ => { self.verdicts.insert(k, v); }
            }
        }
        for (k, v) in other.blocklist {
            match self.blocklist.get(&k) {
                Some(cur) if hash_block_merge_key(cur) >= hash_block_merge_key(&v) => {}
                _ => { self.blocklist.insert(k, v); }
            }
        }
        for (k, v) in other.tombstones {
            match self.tombstones.get(&k) {
                Some(cur) if curator_tombstone_merge_key(cur) >= curator_tombstone_merge_key(&v) => {}
                _ => { self.tombstones.insert(k, v); }
            }
        }
    }
    /// Effective verdict for a repo: `None` if absent or removed.
    pub fn verdict_for(&self, repo_id: &str) -> Option<&Verdict> {
        self.verdicts.get(repo_id).filter(|v| v.action != ACTION_REMOVE)
    }
    pub fn is_blocked(&self, sha256: &str) -> bool {
        self.blocklist.get(sha256).map_or(false, |b| b.blocked)
    }
    /// Whole-repo or specific-revision active tombstone?
    pub fn is_tombstoned(&self, repo_id: &str, manifest_hash: &str) -> bool {
        [curator_tombstone_key(repo_id, ""), curator_tombstone_key(repo_id, manifest_hash)]
            .iter().any(|k| self.tombstones.get(k).map_or(false, |t| t.active))
    }
    /// Deterministic trim-to-cap (G-9). Eviction order, lowest priority
    /// first: endorse verdicts, then flag, feature, hide, remove
    /// (removals must outlive what they remove), then blocklist entries,
    /// then tombstones — safety records go last. Within a class, oldest
    /// `(seq, updated_unix/created_unix, key)` first. Returns evicted count.
    pub fn trim_to_cap(&mut self, cap: usize) -> usize {
        let mut total = canonical(self).len();
        if total <= cap { return 0; }
        fn class(action: &str) -> u8 {
            match action {
                ACTION_ENDORSE => 0, ACTION_FLAG => 1, ACTION_FEATURE => 2,
                ACTION_HIDE => 3, ACTION_REMOVE => 4, _ => 0,
            }
        }
        // (class, seq, time, kind, key) — kind: 0 verdict, 1 block, 2 tombstone.
        let mut order: Vec<(u8, u64, u64, u8, String)> = Vec::new();
        for (k, v) in &self.verdicts { order.push((class(&v.action), v.seq, v.updated_unix, 0, k.clone())); }
        for (k, b) in &self.blocklist { order.push((5, b.seq, b.created_unix, 1, k.clone())); }
        for (k, t) in &self.tombstones { order.push((6, t.seq, t.created_unix, 2, k.clone())); }
        order.sort();
        let mut evicted = 0;
        for (_, _, _, kind, key) in order {
            if total <= cap { break; }
            let removed_len = match kind {
                0 => self.verdicts.remove(&key).map(|v| canonical(&v).len()),
                1 => self.blocklist.remove(&key).map(|b| canonical(&b).len()),
                _ => self.tombstones.remove(&key).map(|t| canonical(&t).len()),
            };
            if let Some(n) = removed_len {
                total = total.saturating_sub(key.len() + n + 4);
                evicted += 1;
            }
        }
        while canonical(self).len() > cap {
            if let Some(k) = self.verdicts.keys().next().cloned() { self.verdicts.remove(&k); }
            else if let Some(k) = self.blocklist.keys().next().cloned() { self.blocklist.remove(&k); }
            else if let Some(k) = self.tombstones.keys().next().cloned() { self.tombstones.remove(&k); }
            else { break; }
            evicted += 1;
        }
        evicted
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
            files, sig_version: SIG_VERSION, signature: String::new() };
        m.sign_with(id); m
    }
    fn listing(id: &Identity, seq: u64, updated_unix: u64) -> Listing {
        let m = manifest(id);
        let mut l = Listing { repo_id: m.repo_id.clone(), slug: "tiny".into(), owner_id: id.owner_id.clone(),
            public_key: id.public_key.clone(), kind: RepoKind::Model, card: m.card.clone(),
            latest_rev: m.rev_id(), manifest: m, updated_unix, seq,
            pow: None, sig_version: SIG_VERSION, signature: String::new() };
        l.sign_with_pow(id, 8); l
    }
    #[test] fn sign_verify_and_tamper() {
        let id = Identity::generate(); let m = manifest(&id);
        assert!(m.verify());
        let mut bad = m.clone(); bad.files[0].size = 99; assert!(!bad.verify());
        let mut bad2 = m.clone(); bad2.slug = "evil".into(); assert!(!bad2.verify());
    }
    #[test] fn registry_merge_idempotent_commutative() {
        let id = Identity::generate();
        let l = listing(&id, 1, 10);
        assert!(l.verify() && l.verify_pow(8));
        let mut a = RegistryState::default(); a.listings.insert(l.repo_id.clone(), l.clone());
        let mut b = a.clone(); b.merge(a.clone()); assert_eq!(a, b);
        let mut c = RegistryState::default(); c.merge(b.clone()); c.merge(a.clone()); assert_eq!(b, c);
    }
    #[test] fn seq_beats_future_timestamp() {
        // G-22: a future-dated seq-1 listing must not pin against seq 2.
        let id = Identity::generate();
        let future = listing(&id, 1, u64::MAX / 2);
        let honest = listing(&id, 2, 10);
        for (first, second) in [(future.clone(), honest.clone()), (honest.clone(), future)] {
            let mut s = RegistryState::default();
            s.listings.insert(first.repo_id.clone(), first);
            let mut o = RegistryState::default();
            o.listings.insert(second.repo_id.clone(), second);
            s.merge(o);
            assert_eq!(s.listings.values().next().unwrap().seq, 2);
        }
    }
    #[test] fn pow_mint_verify_and_transplant_fails() {
        let stamp = mint_pow(b"challenge-a", 12);
        assert!(verify_pow(b"challenge-a", &stamp, 12));
        assert!(!verify_pow(b"challenge-b", &stamp, 12));
        assert!(!verify_pow(b"challenge-a", &stamp, 13));
        let lying = ProofOfWork { nonce: stamp.nonce, bits: 24 };
        assert!(!verify_pow(b"challenge-a", &lying, 12));
        // Listing stamp is bound to content: changing seq breaks it.
        let id = Identity::generate();
        let mut l = listing(&id, 1, 10);
        assert!(l.verify_pow(8));
        l.seq = 2;
        assert!(!l.verify_pow(8) || l.pow.as_ref().unwrap().bits < 8);
    }
    #[test] fn sig_version_and_seq_serde_defaults() {
        // Pre-batch JSON (no sig_version/seq/pow) parses with defaults and
        // a v1 record serializes without the new slots, so old signatures
        // over canonical bytes still verify.
        let id = Identity::generate();
        let m = manifest(&id);
        let json = serde_json::to_string(&m).unwrap();
        assert!(!json.contains("sig_version"));
        let back: Manifest = serde_json::from_str(&json).unwrap();
        assert_eq!(back.sig_version, 1);
        assert!(back.verify());
        let mut v2 = m.clone(); v2.sig_version = 2;
        assert!(serde_json::to_string(&v2).unwrap().contains("\"sig_version\":2"));
        assert!(!v2.verify()); // unknown version rejected, not silently accepted
        let l = listing(&id, 0, 10);
        let json = serde_json::to_string(&l).unwrap();
        assert!(!json.contains("\"seq\""));
        let back: Listing = serde_json::from_str(&json).unwrap();
        assert_eq!(back.seq, 0);
        assert!(back.verify());
        // Identity keyring JSON without identity_version still loads.
        let legacy = format!("{{\"owner_id\":\"{}\",\"public_key\":\"{}\"}}", id.owner_id, id.public_key);
        let parsed: Identity = serde_json::from_str(&legacy).unwrap();
        assert_eq!(parsed.identity_version, 1);
    }
    #[test] fn tombstones_blocklist_sign_merge_and_legacy_parse() {
        let id = Identity::generate();
        let rev = sha256_hex(b"rev");
        let mut t = RepoTombstone::new("o/tiny", &rev, "retracted", 10, 1);
        t.sign_with(&id);
        assert!(t.verify(&id.public_key));
        let mut bad = t.clone(); bad.reason_code = "spam".into();
        assert!(!bad.verify(&id.public_key));
        // Undo at higher seq wins either merge order.
        let mut undo = RepoTombstone::new("o/tiny", &rev, "retracted", 9, 2);
        undo.active = false; undo.sign_with(&id);
        let mut a = RepoState { repo_id: "o/tiny".into(), ..Default::default() };
        a.tombstones.insert(rev.clone(), t);
        let mut b = RepoState { repo_id: "o/tiny".into(), ..Default::default() };
        b.tombstones.insert(rev.clone(), undo);
        let (mut ab, mut ba) = (a.clone(), b.clone());
        ab.merge(b); ba.merge(a);
        assert_eq!(ab, ba);
        assert!(!ab.is_tombstoned(&rev));
        // Legacy unsigned tombstone array parses (dropped), state survives.
        let legacy = format!(
            "{{\"repo_id\":\"o/tiny\",\"versions\":{{}},\"branches\":{{}},\"tombstones\":[\"{rev}\"]}}");
        let parsed: RepoState = serde_json::from_str(&legacy).unwrap();
        assert!(parsed.tombstones.is_empty());
        // Curator blocklist + tombstone + removal semantics.
        let hash = sha256_hex(b"evil");
        let mut block = HashBlock::new(&id.owner_id, &hash, "malware", 10, 1);
        block.sign_with(&id);
        assert!(block.verify(&id.public_key));
        let mut ct = CuratorTombstone::new(&id.owner_id, "o/tiny", &rev, "legal", 10, 1);
        ct.sign_with(&id);
        assert!(ct.verify(&id.public_key));
        let mut cs = CuratorState { curator_id: id.owner_id.clone(),
            public_key: id.public_key.clone(), ..Default::default() };
        cs.blocklist.insert(hash.clone(), block);
        cs.tombstones.insert(ct.key(), ct);
        cs.verdicts.insert("o/tiny".into(), Verdict { action: ACTION_REMOVE.into(),
            reason: String::new(), updated_unix: 10, seq: 3, sig_version: 1, signature: "x".into() });
        assert!(cs.is_blocked(&hash));
        assert!(cs.is_tombstoned("o/tiny", &rev));
        assert!(cs.verdict_for("o/tiny").is_none());
    }
    #[test] fn trim_to_cap_evicts_oldest_first() {
        let id = Identity::generate();
        let mut s = RegistryState::default();
        for i in 0..20u64 {
            let mut l = listing(&id, i, i);
            l.repo_id = format!("{}/r{i}", id.owner_id);
            l.slug = format!("r{i}");
            s.listings.insert(l.repo_id.clone(), l);
        }
        let full = canonical(&s).len();
        let evicted = s.trim_to_cap(full / 2);
        assert!(evicted > 0);
        assert!(canonical(&s).len() <= full / 2);
        assert!(!s.listings.is_empty());
        // Newest (highest seq) survives; oldest is gone.
        assert!(s.listings.keys().any(|k| k.ends_with("/r19")));
        assert!(!s.listings.keys().any(|k| k.ends_with("/r0")));
        // Idempotent: trimming again evicts nothing.
        assert_eq!(s.trim_to_cap(full / 2), 0);
    }
    #[test] fn chunk_validate() {
        let c = ChunkState::new(b"hello"); assert!(c.validate());
        let mut bad = c.clone(); bad.data_hex = hex::encode(b"evil!"); assert!(!bad.validate());
    }
}
