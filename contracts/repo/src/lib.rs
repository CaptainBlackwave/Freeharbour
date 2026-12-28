//! Freeharbour repo contract (Freenet 1.0, freenet-stdlib 0.12.4).
//!
//! One instance per repo; parameters bind it to `repo_id` (`owner_id/slug`)
//! and the owner's key. State is a [`RepoState`] (serde_json bytes):
//! an append-only set of signed version manifests (key = rev id = manifest
//! hash) plus signed last-writer-wins branch pointers. Merge is set union
//! for versions and max-by-`(counter, rev, signature, hash)` per branch —
//! associative/commutative/idempotent. Empty state bytes are the
//! uninitialized state and validate as Valid. State capped well under 4 MiB.
//!
//! Branch pointers: common's `BranchPointer` carries a signature but does
//! not define its payload; this crate defines it (see
//! [`branch_pointer_unsigned_bytes`]) and provides [`sign_branch_pointer`]
//! for clients. Tombstones in common's `RepoState` are bare rev-id strings
//! with no signature, so they cannot be authenticated: a state containing
//! tombstones is Invalid, and update drops them. Signed tombstones need a
//! common-type change (recorded for the coordinator).
//!
//! Pure byte-level core first (unit-tested natively), thin `#[contract]`
//! wrapper at the bottom.

use freeharbour_common::{
    canonical, sha256_hex, verify, BranchPointer, Identity, Manifest, RepoState,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[cfg(feature = "contract")]
use freenet_stdlib::prelude::*;

/// Hard cap on serialized state (guidance: well under 4 MiB per instance).
pub const MAX_STATE_BYTES: usize = 3 * 1024 * 1024;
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
}

impl RepoParams {
    pub fn new(id: &Identity, slug: &str) -> Self {
        RepoParams {
            repo_id: format!("{}/{}", id.owner_id, slug),
            owner_id: id.owner_id.clone(),
            public_key: id.public_key.clone(),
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
    #[derive(Serialize)]
    struct Unsigned<'a> {
        repo_id: &'a str,
        branch: &'a str,
        rev: &'a str,
        counter: u64,
    }
    canonical(&Unsigned { repo_id, branch, rev, counter })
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
        signature: id.sign(&branch_pointer_unsigned_bytes(repo_id, branch, rev, counter)),
    }
}

pub fn verify_branch_pointer(
    public_key: &str,
    repo_id: &str,
    branch: &str,
    pointer: &BranchPointer,
) -> bool {
    !pointer.signature.is_empty()
        && verify(
            public_key,
            &branch_pointer_unsigned_bytes(repo_id, branch, &pointer.rev, pointer.counter),
            &pointer.signature,
        )
}

pub fn encode_state(state: &RepoState) -> Vec<u8> {
    serde_json::to_vec(state).expect("serializable")
}

fn branch_merge_key(p: &BranchPointer) -> (u64, String, String, String) {
    (p.counter, p.rev.clone(), p.signature.clone(), sha256_hex(&canonical(p)))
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
    if state.len() > MAX_STATE_BYTES {
        return None;
    }
    if state.is_empty() {
        return Some(RepoState::default());
    }
    serde_json::from_slice(state).ok()
}

/// Valid versions from a state, plus its raw branch pointers (branches are
/// filtered later, against the merged version set, so a pointer arriving
/// before its manifest in a delta is not lost).
fn sanitize_parts(
    params: &RepoParams,
    state: &[u8],
) -> (BTreeMap<String, Manifest>, BTreeMap<String, BranchPointer>) {
    let mut versions = BTreeMap::new();
    let mut branches = BTreeMap::new();
    if let Some(s) = decode(state) {
        if s.repo_id.is_empty() || s.repo_id == params.repo_id {
            for (rev, m) in s.versions {
                if manifest_valid(params, &rev, &m) {
                    versions.insert(rev, m);
                }
            }
            branches = s.branches;
        }
    }
    (versions, branches)
}

fn assemble(
    params: &RepoParams,
    versions: BTreeMap<String, Manifest>,
    raw_branches: Vec<(String, BranchPointer)>,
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
    RepoState {
        repo_id: params.repo_id.clone(),
        versions,
        branches,
        tombstones: BTreeSet::new(), // unsigned in common types: never stored
    }
}

fn sanitize(params: &RepoParams, state: &[u8]) -> RepoState {
    let (versions, branches) = sanitize_parts(params, state);
    assemble(params, versions, branches.into_iter().collect())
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
        && s.tombstones.is_empty() // unsigned records are rejected
        && s.branches.len() <= MAX_BRANCHES
        && s.versions.iter().all(|(rev, m)| manifest_valid(&params, rev, m))
        && s.branches
            .iter()
            .all(|(name, p)| branch_valid(&params, name, p, &s.versions))
}

/// Merge `delta` (partial/full [`RepoState`], or empty) into `state`.
/// Invalid manifests/pointers and unsigned tombstones are dropped.
pub fn update_state_bytes(params: &[u8], state: &[u8], delta: &[u8]) -> Vec<u8> {
    let Some(params) = RepoParams::parse(params) else { return Vec::new() };
    let (mut versions, branches) = sanitize_parts(&params, state);
    let (delta_versions, delta_branches) = sanitize_parts(&params, delta);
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
    let merged = assemble(&params, versions, candidates);
    if merged.versions.is_empty() && merged.branches.is_empty() {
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
        tombstones: BTreeSet::new(),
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
    if delta.versions.is_empty() && delta.branches.is_empty() {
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
            tombstones: BTreeSet::new(),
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
            BranchPointer { rev: m1.rev_id(), counter: 99, signature: String::new() },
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

        // Unsigned tombstone record.
        let mut s: RepoState = serde_json::from_slice(&good).unwrap();
        s.tombstones.insert(m1.rev_id());
        let tomb = encode_state(&s);
        assert!(!validate_state_bytes(&params, &tomb));
        assert_eq!(update_state_bytes(&params, &good, &tomb), good);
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
}
