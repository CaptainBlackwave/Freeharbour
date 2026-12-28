//! Freeharbour registry-shard contract (Freenet 1.0, freenet-stdlib 0.12.4).
//!
//! Discovery is sharded: 256 instances, parameters carry the shard byte and
//! a listing belongs to shard `RegistryState::shard_of(repo_id)`. State is a
//! [`RegistryState`] (serde_json bytes) of signed [`Listing`] records, each
//! embedding its signed manifest. Merge is union; per repo the record with
//! the highest `(updated_unix, latest_rev, signature, hash)` wins, which is
//! associative/commutative/idempotent. Empty state bytes are the
//! uninitialized state and validate as Valid. State is capped well under
//! the 4 MiB guidance; a full shard is a signal to re-shard, not to grow.
//!
//! Pure byte-level core first (unit-tested natively), thin `#[contract]`
//! wrapper at the bottom.

use freeharbour_common::{canonical, sha256_hex, Listing, RegistryState};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[cfg(feature = "contract")]
use freenet_stdlib::prelude::*;

/// Hard cap on serialized state (guidance: well under 4 MiB per instance).
pub const MAX_STATE_BYTES: usize = 3 * 1024 * 1024;
pub const MAX_CARD_MARKDOWN_BYTES: usize = 64 * 1024;
pub const MAX_FILES_PER_MANIFEST: usize = 4096;

/// Contract parameters: which of the 256 registry shards this instance is.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistryParams {
    pub shard: u8,
}

impl RegistryParams {
    pub fn for_repo(repo_id: &str) -> Self {
        RegistryParams { shard: RegistryState::shard_of(repo_id) }
    }
    pub fn to_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(self).expect("serializable")
    }
    fn parse(bytes: &[u8]) -> Option<Self> {
        serde_json::from_slice(bytes).ok()
    }
}

/// Per-listing summary entry: the merge key, so a peer can tell exactly
/// which listings it is missing or holds stale copies of.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListingSummary {
    pub updated_unix: u64,
    pub latest_rev: String,
    pub signature: String,
    /// sha256 of the canonical listing bytes (final merge tie-break).
    pub hash: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistrySummary {
    pub listings: BTreeMap<String, ListingSummary>,
}

pub fn encode_state(state: &RegistryState) -> Vec<u8> {
    serde_json::to_vec(state).expect("serializable")
}

fn merge_key(l: &Listing) -> (u64, String, String, String) {
    (
        l.updated_unix,
        l.latest_rev.clone(),
        l.signature.clone(),
        sha256_hex(&canonical(l)),
    )
}

fn summary_of(l: &Listing) -> ListingSummary {
    let (updated_unix, latest_rev, signature, hash) = merge_key(l);
    ListingSummary { updated_unix, latest_rev, signature, hash }
}

/// A listing is well-formed iff every field is signature-covered and
/// internally consistent: listing and embedded manifest agree on repo,
/// owner, key, slug, kind and card; `latest_rev` is the manifest's rev id;
/// `owner_id` is derived from the public key (no claiming another owner);
/// sizes are capped.
fn listing_valid(key: &str, l: &Listing) -> bool {
    let m = &l.manifest;
    key == l.repo_id
        && !l.slug.is_empty()
        && !l.slug.contains('/')
        && l.repo_id == format!("{}/{}", l.owner_id, l.slug)
        && owner_id_matches(&l.public_key, &l.owner_id)
        && !l.signature.is_empty()
        && m.repo_id == l.repo_id
        && m.owner_id == l.owner_id
        && m.public_key == l.public_key
        && m.slug == l.slug
        && m.kind == l.kind
        && m.card == l.card
        && l.latest_rev == m.rev_id()
        && m.card_markdown.len() <= MAX_CARD_MARKDOWN_BYTES
        && m.files.len() <= MAX_FILES_PER_MANIFEST
        && m.files.iter().all(|f| !f.path.is_empty() && is_hex64(&f.sha256))
        && l.verify() // manifest signature + tree root + listing signature
}

fn decode(state: &[u8]) -> Option<RegistryState> {
    if state.len() > MAX_STATE_BYTES {
        return None;
    }
    if state.is_empty() {
        return Some(RegistryState::default());
    }
    serde_json::from_slice(state).ok()
}

/// State with every invalid or wrong-shard listing dropped. Merge operates
/// on sanitized states only, so a tampered record can never propagate.
fn sanitize(params: &RegistryParams, state: &[u8]) -> RegistryState {
    let mut out = RegistryState::default();
    if let Some(s) = decode(state) {
        for (k, l) in s.listings {
            if RegistryState::shard_of(&k) == params.shard && listing_valid(&k, &l) {
                out.listings.insert(k, l);
            }
        }
    }
    out
}

pub fn validate_state_bytes(params: &[u8], state: &[u8]) -> bool {
    let Some(params) = RegistryParams::parse(params) else { return false };
    if state.is_empty() {
        return true; // uninitialized
    }
    match decode(state) {
        Some(s) => s.listings.iter().all(|(k, l)| {
            RegistryState::shard_of(k) == params.shard && listing_valid(k, l)
        }),
        None => false,
    }
}

/// Merge `delta` (a partial or full [`RegistryState`], or empty) into
/// `state`. Invalid/wrong-shard listings are dropped from both sides.
pub fn update_state_bytes(params: &[u8], state: &[u8], delta: &[u8]) -> Vec<u8> {
    let Some(params) = RegistryParams::parse(params) else { return Vec::new() };
    let mut merged = sanitize(&params, state);
    for (k, l) in sanitize(&params, delta).listings {
        match merged.listings.get(&k) {
            Some(cur) if merge_key(cur) >= merge_key(&l) => {}
            _ => {
                merged.listings.insert(k, l);
            }
        }
    }
    if merged.listings.is_empty() {
        Vec::new()
    } else {
        encode_state(&merged)
    }
}

pub fn summarize_state_bytes(params: &[u8], state: &[u8]) -> Vec<u8> {
    let summary = match RegistryParams::parse(params) {
        Some(params) => RegistrySummary {
            listings: sanitize(&params, state)
                .listings
                .iter()
                .map(|(k, l)| (k.clone(), summary_of(l)))
                .collect(),
        },
        None => RegistrySummary::default(),
    };
    serde_json::to_vec(&summary).expect("serializable")
}

/// Delta for a peer holding `summary`: only the listings they lack or hold
/// stale copies of; empty bytes when they are up to date.
pub fn get_state_delta_bytes(params: &[u8], state: &[u8], summary: &[u8]) -> Vec<u8> {
    let Some(params) = RegistryParams::parse(params) else { return Vec::new() };
    let peer: RegistrySummary = serde_json::from_slice(summary).unwrap_or_default();
    let mut delta = RegistryState::default();
    for (k, l) in sanitize(&params, state).listings {
        let needed = match peer.listings.get(&k) {
            None => true,
            Some(p) => {
                merge_key(&l)
                    > (p.updated_unix, p.latest_rev.clone(), p.signature.clone(), p.hash.clone())
            }
        };
        if needed {
            delta.listings.insert(k, l);
        }
    }
    if delta.listings.is_empty() {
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
    use freeharbour_common::{
        chunk_hashes, CardMeta, FileEntry, Identity, Locator, Manifest, RepoKind,
    };

    fn listing(id: &Identity, slug: &str, updated_unix: u64) -> Listing {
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
            parent: None,
            created_unix: updated_unix,
            message: "init".into(),
            card: CardMeta {
                licence: "apache-2.0".into(),
                pipeline_tag: Some("text-generation".into()),
                tags: vec![],
                base_model: None,
                language: vec!["en".into()],
            },
            card_markdown: "# Tiny".into(),
            tree_root: Manifest::compute_tree_root(&files),
            files,
            signature: String::new(),
        };
        m.sign_with(id);
        let mut l = Listing {
            repo_id: m.repo_id.clone(),
            slug: slug.into(),
            owner_id: id.owner_id.clone(),
            public_key: id.public_key.clone(),
            kind: RepoKind::Model,
            card: m.card.clone(),
            latest_rev: m.rev_id(),
            manifest: m,
            updated_unix,
            signature: String::new(),
        };
        l.sign_with(id);
        l
    }

    fn state_of(listings: Vec<Listing>) -> Vec<u8> {
        let mut s = RegistryState::default();
        for l in listings {
            s.listings.insert(l.repo_id.clone(), l);
        }
        encode_state(&s)
    }

    /// Two listings that land in the same shard (search slugs until so).
    fn same_shard_pair(id: &Identity) -> (Listing, Listing, Vec<u8>) {
        let a = listing(id, "alpha", 10);
        let shard = RegistryState::shard_of(&a.repo_id);
        for i in 0..10000 {
            let b = listing(id, &format!("beta-{i}"), 10);
            if RegistryState::shard_of(&b.repo_id) == shard {
                return (a, b, RegistryParams { shard }.to_bytes());
            }
        }
        panic!("no same-shard slug found");
    }

    #[test]
    fn empty_state_validates_and_adopts_delta() {
        let id = Identity::generate();
        let (a, _b, params) = same_shard_pair(&id);
        let s = state_of(vec![a]);
        assert!(validate_state_bytes(&params, b""));
        assert!(validate_state_bytes(&params, &s));
        assert_eq!(update_state_bytes(&params, b"", &s), s);
    }

    #[test]
    fn merge_idempotent_and_commutative() {
        let id = Identity::generate();
        let (a, b, params) = same_shard_pair(&id);
        let sa = state_of(vec![a.clone()]);
        let sb = state_of(vec![b]);
        assert_eq!(update_state_bytes(&params, &sa, &sa), sa);
        let ab = update_state_bytes(&params, &sa, &sb);
        let ba = update_state_bytes(&params, &sb, &sa);
        assert_eq!(ab, ba);
        assert_eq!(update_state_bytes(&params, &ab, &sa), ab);
        assert_eq!(update_state_bytes(&params, &ab, &sb), ab);
        // Newer record for the same repo wins in either order.
        let a_new = listing(&id, "alpha", 20);
        let s_new = state_of(vec![a_new]);
        assert_eq!(update_state_bytes(&params, &sa, &s_new), s_new);
        assert_eq!(update_state_bytes(&params, &s_new, &sa), s_new);
        let _ = a;
    }

    #[test]
    fn tampered_unsigned_and_wrong_shard_rejected() {
        let id = Identity::generate();
        let (a, _b, params) = same_shard_pair(&id);
        let good = state_of(vec![a.clone()]);

        let mut bad = a.clone();
        bad.updated_unix = 9999; // not covered by the original signature
        let bad_state = state_of(vec![bad]);
        assert!(!validate_state_bytes(&params, &bad_state));
        assert_eq!(update_state_bytes(&params, &good, &bad_state), good);

        let mut unsigned = a.clone();
        unsigned.signature = String::new();
        assert!(!validate_state_bytes(&params, &state_of(vec![unsigned])));

        // A valid listing in the wrong shard instance is invalid there.
        let wrong = RegistryParams { shard: RegistryState::shard_of(&a.repo_id) ^ 0xff }.to_bytes();
        assert!(!validate_state_bytes(&wrong, &good));
        assert!(update_state_bytes(&wrong, b"", &good).is_empty());

        // Claiming another owner's id with our key fails derivation+verify.
        let other = Identity::generate();
        let mut squat = listing(&id, "alpha", 10);
        squat.owner_id = other.owner_id.clone();
        squat.repo_id = format!("{}/alpha", other.owner_id);
        squat.sign_with(&id);
        let squat_params = RegistryParams::for_repo(&squat.repo_id).to_bytes();
        assert!(!validate_state_bytes(&squat_params, &state_of(vec![squat])));
    }

    #[test]
    fn delta_roundtrip_and_empty_when_current() {
        let id = Identity::generate();
        let (a, b, params) = same_shard_pair(&id);
        let peer = state_of(vec![a.clone()]);
        let ours = update_state_bytes(&params, &peer, &state_of(vec![b]));
        let delta = get_state_delta_bytes(&params, &ours, &summarize_state_bytes(&params, &peer));
        assert!(!delta.is_empty());
        assert!(delta.len() < ours.len()); // only the missing listing ships
        assert_eq!(update_state_bytes(&params, &peer, &delta), ours);
        // Up-to-date peer: empty delta.
        assert!(get_state_delta_bytes(&params, &ours, &summarize_state_bytes(&params, &ours)).is_empty());
        // Peer with nothing gets everything.
        let delta = get_state_delta_bytes(&params, &ours, &summarize_state_bytes(&params, b""));
        assert_eq!(update_state_bytes(&params, b"", &delta), ours);
    }
}
