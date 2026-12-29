//! Freeharbour repo contract (Freenet 1.0, freenet-stdlib 0.12.4).
//!
//! One instance per repo; parameters bind it to `repo_id` (`owner_id/slug`)
//! and the owner's key. State is a [`RepoState`] (serde_json bytes):
//! an append-only set of signed version manifests (key = rev id = manifest
//! hash), signed last-writer-wins branch pointers, and signed publisher
//! tombstones retracting individual versions (G-11; the version itself is
//! retained so merge stays idempotent — clients treat an active
//! tombstone's rev as retracted, and a higher-seq `active: false` record
//! undoes it). Merge is set union for versions, max-by-`(counter, rev,
//! signature, hash)` per branch, max-by-`(seq, created_unix, signature,
//! hash)` per tombstone, then deterministic trim-to-cap (oldest
//! unreferenced versions first, tombstones last) so a merge can never
//! produce over-cap state that sanitizes to empty (G-9). Empty state
//! bytes are the uninitialized state and validate as Valid.
//!
//! Branch pointers: common's `BranchPointer` carries a signature but does
//! not define its payload; this crate defines it (see
//! [`branch_pointer_unsigned_bytes`]) and provides [`sign_branch_pointer`]
//! and [`sign_repo_tombstone`] for clients.
//!
//! Pure byte-level core first (unit-tested natively), thin `#[contract]`
//! wrapper at the bottom.

use freeharbour_common::{
    branch_merge_key, canonical, repo_tombstone_merge_key, sha256_hex, verify, BranchPointer,
    Identity, Manifest, RepoState, RepoTombstone, SIG_VERSION,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[cfg(feature = "contract")]
use freenet_stdlib::prelude::*;

/// Hard cap on serialized state (guidance: well under 4 MiB per instance).
pub const MAX_STATE_BYTES: usize = 3 * 1024 * 1024;
/// Merge inputs larger than the cap are decoded (to this bound) and
/// trimmed instead of sanitizing to empty (G-9).
pub const MAX_MERGE_INPUT_BYTES: usize = 4 * MAX_STATE_BYTES;
pub const MAX_TOMBSTONE_REASON_CHARS: usize = 2048;
pub const MAX_CARD_MARKDOWN_BYTES: usize = 64 * 1024;
pub const MAX_FILES_PER_MANIFEST: usize = 4096;
pub const MAX_BRANCHES: usize = 256;
pub const MAX_BRANCH_NAME_CHARS: usize = 128;

/// Contract parameters: the repo and owner this instance belongs to.
/// `owner_id` must be `sha256(public_key)[..16]` hex and `repo_id` must be
/// `owner_id/slug`, so neither can be claimed by another key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoParams {
    pub repo_id: String,
    pub owner_id: String,
    pub public_key: String,
    /// Signature/identity format version (G-17); omitted at 1.
    #[serde(
        default = "freeharbour_common::default_sig_version",
        skip_serializing_if = "freeharbour_common::is_default_sig_version"
    )]
    pub sig_version: u32,
}

impl RepoParams {
    pub fn new(id: &Identity, slug: &str) -> Self {
        RepoParams {
            repo_id: format!("{}/{}", id.owner_id, slug),
            owner_id: id.owner_id.clone(),
            public_key: id.public_key.clone(),
            sig_version: SIG_VERSION,
        }
    }
    pub fn to_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(self).expect("serializable")
    }
    fn parse(bytes: &[u8]) -> Option<Self> {
        let p: RepoParams = serde_json::from_slice(bytes).ok()?;
        let slug = p.repo_id.strip_prefix(&format!("{}/", p.owner_id))?;
        (!slug.is_empty()
            && !slug.contains('/')
            && p.sig_version == SIG_VERSION
            && owner_id_matches(&p.public_key, &p.owner_id))
        .then_some(p)
    }
}

/// Summary sent to peers: version rev ids held + branch merge keys.
/// Much smaller than state (no manifests).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoSummary {
    pub versions: BTreeSet<String>,
    pub branches: BTreeMap<String, BranchSummary>,
    #[serde(default)]
    pub tombstones: BTreeMap<String, TombstoneSummary>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TombstoneSummary {
    pub seq: u64,
    pub created_unix: u64,
    pub signature: String,
    pub hash: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BranchSummary {
    pub counter: u64,
    pub rev: String,
    pub signature: String,
    /// sha256 of the canonical pointer bytes (final merge tie-break).
    pub hash: String,
}

/// Canonical bytes a branch-pointer signature covers. Binding repo + branch
/// name prevents replaying a pointer into another repo or branch.
pub fn branch_pointer_unsigned_bytes(repo_id: &str, branch: &str, rev: &str, counter: u64) -> Vec<u8> {
    branch_pointer_unsigned_bytes_v(repo_id, branch, rev, counter, SIG_VERSION)
}

fn branch_pointer_unsigned_bytes_v(
    repo_id: &str, branch: &str, rev: &str, counter: u64, sig_version: u32,
) -> Vec<u8> {
    #[derive(Serialize)]
    struct Unsigned<'a> {
        repo_id: &'a str,
        branch: &'a str,
        rev: &'a str,
        counter: u64,
        // Omitted at v1 so pre-batch pointer signatures still verify.
        #[serde(skip_serializing_if = "freeharbour_common::is_default_sig_version")]
        sig_version: u32,
    }
    canonical(&Unsigned { repo_id, branch, rev, counter, sig_version })
}

/// Build and sign a branch pointer for clients (CLI/delegate).
pub fn sign_branch_pointer(
    id: &Identity,
    repo_id: &str,
    branch: &str,
    rev: &str,
    counter: u64,
) -> BranchPointer {
    BranchPointer {
        rev: rev.to_string(),
        counter,
        sig_version: SIG_VERSION,
        signature: id.sign(&branch_pointer_unsigned_bytes(repo_id, branch, rev, counter)),
    }
}

pub fn verify_branch_pointer(
    public_key: &str,
    repo_id: &str,
    branch: &str,
    pointer: &BranchPointer,
) -> bool {
    pointer.sig_version == SIG_VERSION
        && !pointer.signature.is_empty()
        && verify(
            public_key,
            &branch_pointer_unsigned_bytes_v(
                repo_id, branch, &pointer.rev, pointer.counter, pointer.sig_version),
            &pointer.signature,
        )
}

/// Build and sign a publisher tombstone retracting `rev_id` (G-11).
/// `seq` is per-rev: increment it to supersede (e.g. undo with
/// `active: false` via [`sign_repo_tombstone_active`]).
pub fn sign_repo_tombstone(
    id: &Identity, repo_id: &str, rev_id: &str, reason_code: &str, created_unix: u64, seq: u64,
) -> RepoTombstone {
    sign_repo_tombstone_active(id, repo_id, rev_id, reason_code, created_unix, seq, true)
}

pub fn sign_repo_tombstone_active(
    id: &Identity, repo_id: &str, rev_id: &str, reason_code: &str,
    created_unix: u64, seq: u64, active: bool,
) -> RepoTombstone {
    let mut t = RepoTombstone::new(repo_id, rev_id, reason_code, created_unix, seq);
    t.active = active;
    t.sign_with(id);
    t
}

pub fn encode_state(state: &RepoState) -> Vec<u8> {
    serde_json::to_vec(state).expect("serializable")
}

fn manifest_valid(params: &RepoParams, rev_id: &str, m: &Manifest) -> bool {
    rev_id == m.rev_id()
        && m.repo_id == params.repo_id
        && m.owner_id == params.owner_id
        && m.public_key == params.public_key
        && params.repo_id == format!("{}/{}", m.owner_id, m.slug)
        && m.card_markdown.len() <= MAX_CARD_MARKDOWN_BYTES
        && m.files.len() <= MAX_FILES_PER_MANIFEST
        && m.files.iter().all(|f| !f.path.is_empty() && is_hex64(&f.sha256))
        && m.verify() // signature + tree root
}

fn branch_valid(
    params: &RepoParams,
    name: &str,
    p: &BranchPointer,
    versions: &BTreeMap<String, Manifest>,
) -> bool {
    !name.is_empty()
        && name.chars().count() <= MAX_BRANCH_NAME_CHARS
        && versions.contains_key(&p.rev)
        && verify_branch_pointer(&params.public_key, &params.repo_id, name, p)
}

fn decode(state: &[u8]) -> Option<RepoState> {
    decode_capped(state, MAX_STATE_BYTES)
}

fn decode_for_merge(state: &[u8]) -> Option<RepoState> {
    decode_capped(state, MAX_MERGE_INPUT_BYTES)
}

fn decode_capped(state: &[u8], cap: usize) -> Option<RepoState> {
    if state.len() > cap {
        return None;
    }
    if state.is_empty() {
        return Some(RepoState::default());
    }
    serde_json::from_slice(state).ok()
}

fn tombstone_valid(params: &RepoParams, rev_id: &str, t: &RepoTombstone) -> bool {
    rev_id == t.rev_id
        && t.repo_id == params.repo_id
        && t.reason.chars().count() <= MAX_TOMBSTONE_REASON_CHARS
        && t.verify(&params.public_key)
}

/// Valid versions/tombstones from a state, plus its raw branch pointers
/// (branches are filtered later, against the merged version set, so a
/// pointer arriving before its manifest in a delta is not lost).
fn sanitize_parts(
    params: &RepoParams,
    state: &[u8],
) -> (BTreeMap<String, Manifest>, BTreeMap<String, BranchPointer>, Vec<RepoTombstone>) {
    let mut versions = BTreeMap::new();
    let mut branches = BTreeMap::new();
    let mut tombstones = Vec::new();
    if let Some(s) = decode_for_merge(state) {
        if s.repo_id.is_empty() || s.repo_id == params.repo_id {
            for (rev, m) in s.versions {
                if manifest_valid(params, &rev, &m) {
                    versions.insert(rev, m);
                }
            }
            branches = s.branches;
            for (rev, t) in s.tombstones {
                if tombstone_valid(params, &rev, &t) {
                    tombstones.push(t);
                }
            }
        }
    }
    (versions, branches, tombstones)
}

fn assemble(
    params: &RepoParams,
    versions: BTreeMap<String, Manifest>,
    raw_branches: Vec<(String, BranchPointer)>,
    raw_tombstones: Vec<RepoTombstone>,
) -> RepoState {
    assemble_capped(params, versions, raw_branches, raw_tombstones, MAX_STATE_BYTES)
}

fn assemble_capped(
    params: &RepoParams,
    versions: BTreeMap<String, Manifest>,
    raw_branches: Vec<(String, BranchPointer)>,
    raw_tombstones: Vec<RepoTombstone>,
    cap: usize,
) -> RepoState {
    // Filter invalid pointers BEFORE taking the per-branch max, so an
    // unsigned high-counter pointer cannot evict a valid one.
    let mut branches: BTreeMap<String, BranchPointer> = BTreeMap::new();
    for (name, p) in raw_branches {
        if branch_valid(params, &name, &p, &versions) {
            match branches.get(&name) {
                Some(cur) if branch_merge_key(cur) >= branch_merge_key(&p) => {}
                _ => {
                    branches.insert(name, p);
                }
            }
        }
    }
    // Deterministic cap: keep the first MAX_BRANCHES branch names.
    while branches.len() > MAX_BRANCHES {
        let last = branches.keys().next_back().unwrap().clone();
        branches.remove(&last);
    }
    // Per-rev max by seq-first total order; a tombstone for a version we
    // do not hold is retained, so the retraction cannot be outrun by the
    // version arriving later.
    let mut tombstones: BTreeMap<String, RepoTombstone> = BTreeMap::new();
    for t in raw_tombstones {
        match tombstones.get(&t.rev_id) {
            Some(cur) if repo_tombstone_merge_key(cur) >= repo_tombstone_merge_key(&t) => {}
            _ => {
                tombstones.insert(t.rev_id.clone(), t);
            }
        }
    }
    let mut state = RepoState {
        repo_id: params.repo_id.clone(),
        versions,
        branches,
        tombstones,
    };
    // G-9: never emit over-cap state. Eviction order documented on
    // RepoState::trim_to_cap (oldest unreferenced versions first,
    // tombstones last).
    state.trim_to_cap(cap);
    state
}

fn sanitize(params: &RepoParams, state: &[u8]) -> RepoState {
    let (versions, branches, tombstones) = sanitize_parts(params, state);
    assemble(params, versions, branches.into_iter().collect(), tombstones)
}

pub fn validate_state_bytes(params: &[u8], state: &[u8]) -> bool {
    let Some(params) = RepoParams::parse(params) else { return false };
    if state.is_empty() {
        return true; // uninitialized
    }
    let Some(s) = decode(state) else { return false };
    if s.versions.is_empty() && s.branches.is_empty() && s.tombstones.is_empty() {
        return s.repo_id.is_empty() || s.repo_id == params.repo_id;
    }
    s.repo_id == params.repo_id
        && s.branches.len() <= MAX_BRANCHES
        && s.tombstones.iter().all(|(rev, t)| tombstone_valid(&params, rev, t))
        && s.versions.iter().all(|(rev, m)| manifest_valid(&params, rev, m))
        && s.branches
            .iter()
            .all(|(name, p)| branch_valid(&params, name, p, &s.versions))
}

/// Merge `delta` (partial/full [`RepoState`], or empty) into `state`.
/// Invalid manifests/pointers/tombstones are dropped; the result is
/// trimmed to the cap (G-9).
pub fn update_state_bytes(params: &[u8], state: &[u8], delta: &[u8]) -> Vec<u8> {
    update_state_bytes_capped(params, state, delta, MAX_STATE_BYTES)
}

fn update_state_bytes_capped(params: &[u8], state: &[u8], delta: &[u8], cap: usize) -> Vec<u8> {
    let Some(params) = RepoParams::parse(params) else { return Vec::new() };
    let (mut versions, branches, mut tombstones) = sanitize_parts(&params, state);
    let (delta_versions, delta_branches, delta_tombstones) = sanitize_parts(&params, delta);
    tombstones.extend(delta_tombstones);
    for (rev, m) in delta_versions {
        // Same rev id = same manifest hash; keep the deterministic winner
        // if contents somehow differ.
        match versions.get(&rev) {
            Some(cur) if sha256_hex(&canonical(cur)) >= sha256_hex(&canonical(&m)) => {}
            _ => {
                versions.insert(rev, m);
            }
        }
    }
    let candidates: Vec<(String, BranchPointer)> =
        branches.into_iter().chain(delta_branches).collect();
    let merged = assemble_capped(&params, versions, candidates, tombstones, cap);
    if merged.versions.is_empty() && merged.branches.is_empty() && merged.tombstones.is_empty() {
        Vec::new()
    } else {
        encode_state(&merged)
    }
}

pub fn summarize_state_bytes(params: &[u8], state: &[u8]) -> Vec<u8> {
    let summary = match RepoParams::parse(params) {
        Some(params) => {
            let s = sanitize(&params, state);
            RepoSummary {
                versions: s.versions.keys().cloned().collect(),
                branches: s
                    .branches
                    .iter()
                    .map(|(name, p)| {
                        let (counter, rev, signature, hash) = branch_merge_key(p);
                        (name.clone(), BranchSummary { counter, rev, signature, hash })
                    })
                    .collect(),
                tombstones: s
                    .tombstones
                    .iter()
                    .map(|(rev, t)| {
                        let (seq, created_unix, signature, hash) = repo_tombstone_merge_key(t);
                        (rev.clone(), TombstoneSummary { seq, created_unix, signature, hash })
                    })
                    .collect(),
            }
        }
        None => RepoSummary::default(),
    };
    serde_json::to_vec(&summary).expect("serializable")
}

/// Delta for a peer holding `summary`: manifests they lack + branch
/// pointers that would win against theirs; empty when up to date.
pub fn get_state_delta_bytes(params: &[u8], state: &[u8], summary: &[u8]) -> Vec<u8> {
    let Some(params) = RepoParams::parse(params) else { return Vec::new() };
    let peer: RepoSummary = serde_json::from_slice(summary).unwrap_or_default();
    let ours = sanitize(&params, state);
    let mut delta = RepoState {
        repo_id: params.repo_id.clone(),
        versions: BTreeMap::new(),
        branches: BTreeMap::new(),
        tombstones: BTreeMap::new(),
    };
    for (rev, m) in ours.versions {
        if !peer.versions.contains(&rev) {
            delta.versions.insert(rev, m);
        }
    }
    for (name, p) in ours.branches {
        let needed = match peer.branches.get(&name) {
            None => true,
            Some(b) => {
                branch_merge_key(&p)
                    > (b.counter, b.rev.clone(), b.signature.clone(), b.hash.clone())
            }
        };
        if needed {
            delta.branches.insert(name, p);
        }
    }
    for (rev, t) in ours.tombstones {
        let needed = match peer.tombstones.get(&rev) {
            None => true,
            Some(p) => {
                repo_tombstone_merge_key(&t)
                    > (p.seq, p.created_unix, p.signature.clone(), p.hash.clone())
            }
        };
        if needed {
            delta.tombstones.insert(rev, t);
        }
    }
    if delta.versions.is_empty() && delta.branches.is_empty() && delta.tombstones.is_empty() {
        Vec::new()
    } else {
        encode_state(&delta)
    }
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

/// owner_id is defined as the first 16 hex chars of sha256(public_key).
fn owner_id_matches(public_key_hex: &str, owner_id: &str) -> bool {
    match hex_decode(public_key_hex) {
        Some(pk) if pk.len() == 32 => &sha256_hex(&pk)[..16] == owner_id,
        _ => false,
    }
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

pub struct Contract;

#[cfg(feature = "contract")]
#[contract]
impl ContractInterface for Contract {
    fn validate_state(
        parameters: Parameters<'static>,
        state: State<'static>,
        _related: RelatedContracts<'static>,
    ) -> Result<ValidateResult, ContractError> {
        Ok(if validate_state_bytes(parameters.as_ref(), state.as_ref()) {
            ValidateResult::Valid
        } else {
            ValidateResult::Invalid
        })
    }

    fn update_state(
        parameters: Parameters<'static>,
        state: State<'static>,
        data: Vec<UpdateData<'static>>,
    ) -> Result<UpdateModification<'static>, ContractError> {
        let mut current: Vec<u8> = state.to_vec();
        for item in data {
            match item {
                UpdateData::State(s) => {
                    current = update_state_bytes(parameters.as_ref(), &current, s.as_ref());
                }
                UpdateData::Delta(d) => {
                    current = update_state_bytes(parameters.as_ref(), &current, d.as_ref());
                }
                UpdateData::StateAndDelta { state, delta } => {
                    current = update_state_bytes(parameters.as_ref(), &current, state.as_ref());
                    current = update_state_bytes(parameters.as_ref(), &current, delta.as_ref());
                }
                _ => {} // related-contract updates: none expected
            }
        }
        Ok(UpdateModification::valid(current.into()))
    }

    fn summarize_state(
        parameters: Parameters<'static>,
        state: State<'static>,
    ) -> Result<StateSummary<'static>, ContractError> {
        Ok(StateSummary::from(summarize_state_bytes(parameters.as_ref(), state.as_ref())))
    }

    fn get_state_delta(
        parameters: Parameters<'static>,
        state: State<'static>,
        summary: StateSummary<'static>,
    ) -> Result<StateDelta<'static>, ContractError> {
        Ok(StateDelta::from(get_state_delta_bytes(
            parameters.as_ref(),
            state.as_ref(),
            summary.as_ref(),
        )))
    }
}

/// Deterministic-contract guard: no randomness source exists in the Freenet
/// WASM host, and merge/validate must never depend on one. Key generation
/// happens client-side (CLI/delegate), never inside a contract.
#[cfg(target_arch = "wasm32")]
mod no_randomness {
    fn unsupported(_buf: &mut [u8]) -> Result<(), getrandom::Error> {
        Err(getrandom::Error::UNSUPPORTED)
    }
    getrandom::register_custom_getrandom!(unsupported);
}

#[cfg(test)]
mod tests {
    use super::*;
    use freeharbour_common::{chunk_hashes, CardMeta, FileEntry, Locator, RepoKind};

    fn manifest(id: &Identity, slug: &str, parent: Option<String>, created: u64) -> Manifest {
        let files = vec![FileEntry {
            path: "model.gguf".into(),
            size: 3,
            sha256: sha256_hex(b"abc"),
            chunks: chunk_hashes(b"abc"),
            locators: vec![Locator { kind: "https".into(), ref_: "https://example.com/m".into() }],
        }];
        let mut m = Manifest {
            v: 1,
            kind: RepoKind::Model,
            repo_id: format!("{}/{}", id.owner_id, slug),
            slug: slug.into(),
            owner_id: id.owner_id.clone(),
            public_key: id.public_key.clone(),
            parent,
            created_unix: created,
            message: format!("rev {created}"),
            card: CardMeta {
                licence: "apache-2.0".into(),
                pipeline_tag: None,
                tags: vec![],
                base_model: None,
                language: vec![],
            },
            card_markdown: "# Tiny".into(),
            tree_root: Manifest::compute_tree_root(&files),
            files,
            sig_version: SIG_VERSION,
            signature: String::new(),
        };
        m.sign_with(id);
        m
    }

    fn state_with(id: &Identity, slug: &str, manifests: Vec<Manifest>, main_counter: u64) -> Vec<u8> {
        let mut s = RepoState {
            repo_id: format!("{}/{}", id.owner_id, slug),
            versions: BTreeMap::new(),
            branches: BTreeMap::new(),
            tombstones: BTreeMap::new(),
        };
        let mut latest = String::new();
        for m in manifests {
            latest = m.rev_id();
            s.versions.insert(latest.clone(), m);
        }
        if main_counter > 0 {
            let p = sign_branch_pointer(id, &s.repo_id, "main", &latest, main_counter);
            s.branches.insert("main".into(), p);
        }
        encode_state(&s)
    }

    #[test]
    fn empty_state_validates_and_adopts_delta() {
        let id = Identity::generate();
        let params = RepoParams::new(&id, "tiny").to_bytes();
        let s = state_with(&id, "tiny", vec![manifest(&id, "tiny", None, 1)], 1);
        assert!(validate_state_bytes(&params, b""));
        assert!(validate_state_bytes(&params, &s));
        assert_eq!(update_state_bytes(&params, b"", &s), s);
    }

    #[test]
    fn merge_idempotent_and_commutative() {
        let id = Identity::generate();
        let params = RepoParams::new(&id, "tiny").to_bytes();
        let m1 = manifest(&id, "tiny", None, 1);
        let m2 = manifest(&id, "tiny", Some(m1.rev_id()), 2);
        let s1 = state_with(&id, "tiny", vec![m1.clone()], 1);
        let s2 = state_with(&id, "tiny", vec![m1, m2], 2);
        assert_eq!(update_state_bytes(&params, &s2, &s2), s2);
        let ab = update_state_bytes(&params, &s1, &s2);
        let ba = update_state_bytes(&params, &s2, &s1);
        assert_eq!(ab, ba);
        assert_eq!(ab, s2);
        assert_eq!(update_state_bytes(&params, &ab, &s1), ab);
    }

    #[test]
    fn tampered_unsigned_and_tombstone_rejected() {
        let id = Identity::generate();
        let params = RepoParams::new(&id, "tiny").to_bytes();
        let m1 = manifest(&id, "tiny", None, 1);
        let good = state_with(&id, "tiny", vec![m1.clone()], 1);

        // Tampered manifest (file size changed after signing).
        let mut bad_m = m1.clone();
        bad_m.files[0].size = 99;
        let bad = state_with(&id, "tiny", vec![bad_m], 0);
        assert!(!validate_state_bytes(&params, &bad));
        assert_eq!(update_state_bytes(&params, &good, &bad), good);

        // Unsigned branch pointer trying to move main.
        let mut s: RepoState = serde_json::from_slice(&good).unwrap();
        s.branches.insert(
            "main".into(),
            BranchPointer { rev: m1.rev_id(), counter: 99, sig_version: SIG_VERSION, signature: String::new() },
        );
        let unsigned = encode_state(&s);
        assert!(!validate_state_bytes(&params, &unsigned));
        assert_eq!(update_state_bytes(&params, &good, &unsigned), good);

        // Pointer signed by another key.
        let other = Identity::generate();
        let mut s: RepoState = serde_json::from_slice(&good).unwrap();
        s.branches.insert(
            "main".into(),
            sign_branch_pointer(&other, &s.repo_id, "main", &m1.rev_id(), 99),
        );
        assert!(!validate_state_bytes(&params, &encode_state(&s)));

        // Unsigned tombstone record (signed shape, blank signature).
        let mut s: RepoState = serde_json::from_slice(&good).unwrap();
        let mut unsigned_tomb =
            RepoTombstone::new(&s.repo_id, &m1.rev_id(), "retracted", 5, 1);
        unsigned_tomb.signature = String::new();
        s.tombstones.insert(m1.rev_id(), unsigned_tomb);
        let tomb = encode_state(&s);
        assert!(!validate_state_bytes(&params, &tomb));
        assert_eq!(update_state_bytes(&params, &good, &tomb), good);
        // Legacy unsigned tombstone array: parses, dropped, versions kept.
        let legacy = format!(
            "{{\"repo_id\":\"{}\",\"versions\":{{}},\"branches\":{{}},\"tombstones\":[\"{}\"]}}",
            s.repo_id, m1.rev_id());
        assert_eq!(update_state_bytes(&params, &good, legacy.as_bytes()), good);
    }

    #[test]
    fn delta_roundtrip_and_empty_when_current() {
        let id = Identity::generate();
        let params = RepoParams::new(&id, "tiny").to_bytes();
        let m1 = manifest(&id, "tiny", None, 1);
        let m2 = manifest(&id, "tiny", Some(m1.rev_id()), 2);
        let peer = state_with(&id, "tiny", vec![m1.clone()], 1);
        let ours = state_with(&id, "tiny", vec![m1, m2], 2);
        let delta = get_state_delta_bytes(&params, &ours, &summarize_state_bytes(&params, &peer));
        assert!(!delta.is_empty() && delta.len() < ours.len());
        assert_eq!(update_state_bytes(&params, &peer, &delta), ours);
        assert!(get_state_delta_bytes(&params, &ours, &summarize_state_bytes(&params, &ours)).is_empty());
        let delta = get_state_delta_bytes(&params, &ours, &summarize_state_bytes(&params, b""));
        assert_eq!(update_state_bytes(&params, b"", &delta), ours);
    }

    #[test]
    fn signed_tombstone_retracts_and_undoes() {
        let id = Identity::generate();
        let params = RepoParams::new(&id, "tiny").to_bytes();
        let m1 = manifest(&id, "tiny", None, 1);
        let good = state_with(&id, "tiny", vec![m1.clone()], 1);
        let repo_id = format!("{}/tiny", id.owner_id);
        // Publisher retracts m1; version retained, tombstone recorded.
        let mut s: RepoState = serde_json::from_slice(&good).unwrap();
        let tomb = sign_repo_tombstone(&id, &repo_id, &m1.rev_id(), "compromised", 10, 1);
        s.tombstones.insert(m1.rev_id(), tomb);
        let retracted = encode_state(&s);
        assert!(validate_state_bytes(&params, &retracted));
        let merged = update_state_bytes(&params, &good, &retracted);
        let merged_state: RepoState = serde_json::from_slice(&merged).unwrap();
        assert!(merged_state.is_tombstoned(&m1.rev_id()));
        assert!(merged_state.versions.contains_key(&m1.rev_id()));
        // Stale good state cannot resurrect (drop the tombstone).
        assert_eq!(update_state_bytes(&params, &merged, &good), merged);
        // Undo at higher seq, even with an older timestamp, wins.
        let mut s2 = merged_state.clone();
        let undo = sign_repo_tombstone_active(
            &id, &repo_id, &m1.rev_id(), "compromised", 5, 2, false);
        s2.tombstones.insert(m1.rev_id(), undo);
        let undone = update_state_bytes(&params, &merged, &encode_state(&s2));
        let undone_state: RepoState = serde_json::from_slice(&undone).unwrap();
        assert!(!undone_state.is_tombstoned(&m1.rev_id()));
        // Foreign-signed tombstone is dropped.
        let other = Identity::generate();
        let mut s3: RepoState = serde_json::from_slice(&good).unwrap();
        let foreign = sign_repo_tombstone(&other, &repo_id, &m1.rev_id(), "spam", 99, 99);
        s3.tombstones.insert(m1.rev_id(), foreign);
        assert!(!validate_state_bytes(&params, &encode_state(&s3)));
        assert_eq!(update_state_bytes(&params, &good, &encode_state(&s3)), good);
        // Delta carries tombstones to a peer that lacks them.
        let delta = get_state_delta_bytes(
            &params, &retracted, &summarize_state_bytes(&params, &good));
        assert_eq!(update_state_bytes(&params, &good, &delta), retracted);
    }

    #[test]
    fn merge_trims_to_cap_instead_of_wiping() {
        // G-9 at a small cap (same code path): max-card versions overflow;
        // branch points at newest, oldest unreferenced evicted first.
        let id = Identity::generate();
        let params = RepoParams::new(&id, "tiny").to_bytes();
        let mut manifests = Vec::new();
        for i in 0..6u64 {
            let mut m = manifest(&id, "tiny", None, i + 1);
            m.card_markdown = "x".repeat(MAX_CARD_MARKDOWN_BYTES);
            m.message = format!("rev {}", i + 1);
            m.sign_with(&id);
            manifests.push(m);
        }
        let newest = manifests.last().unwrap().rev_id();
        let oldest = manifests.first().unwrap().rev_id();
        let cap = 200 * 1024;
        let (a, b) = manifests.split_at(3);
        let sa = state_with(&id, "tiny", a.to_vec(), 0);
        let sb = state_with(&id, "tiny", b.to_vec(), 1);
        let ab = update_state_bytes_capped(&params, &sa, &sb, cap);
        let ba = update_state_bytes_capped(&params, &sb, &sa, cap);
        assert_eq!(ab, ba);
        assert!(!ab.is_empty() && ab.len() <= cap);
        assert!(validate_state_bytes(&params, &ab));
        assert_eq!(update_state_bytes_capped(&params, &ab, &ab, cap), ab);
        let merged: RepoState = serde_json::from_slice(&ab).unwrap();
        assert!(merged.versions.len() < 6);
        assert!(!merged.versions.contains_key(&oldest));
        assert!(merged.versions.contains_key(&newest));
        assert_eq!(merged.branches["main"].rev, newest);
    }

}
