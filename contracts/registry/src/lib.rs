//! Freeharbour registry-shard contract (Freenet 1.0, freenet-stdlib 0.12.4).
//!
//! Discovery is sharded: 256 instances, parameters carry the shard byte,
//! a `shard_version` (scheme version, default 1) and the proof-of-work
//! difficulty listings must meet; a listing belongs to shard
//! `RegistryState::shard_of(repo_id)`. State is a [`RegistryState`]
//! (serde_json bytes) of signed, PoW-stamped [`Listing`] records, each
//! embedding its signed manifest with a slimmed card cap (full card lives
//! in the repo contract). Merge is union; per repo the record with the
//! highest `(seq, updated_unix, latest_rev, signature, hash)` wins
//! (counter-first, so future timestamps cannot pin a listing), then the
//! merged state is deterministically trimmed to the size cap — oldest /
//! lowest-seq listings evicted first — so a merge can never produce
//! over-cap state that would sanitize to empty (G-9). Empty state bytes
//! are the uninitialized state and validate as Valid.
//!
//! Pure byte-level core first (unit-tested natively), thin `#[contract]`
//! wrapper at the bottom.

use freeharbour_common::{
    listing_merge_key, sha256_hex, Listing, RegistryState, DEFAULT_REGISTRY_POW_BITS,
    MAX_POW_BITS,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[cfg(feature = "contract")]
use freenet_stdlib::prelude::*;

/// Hard cap on serialized state (guidance: well under 4 MiB per instance).
pub const MAX_STATE_BYTES: usize = 3 * 1024 * 1024;
/// Merge inputs larger than the cap are still decoded (up to this bound)
/// and trimmed, instead of sanitizing to empty and wiping the shard.
pub const MAX_MERGE_INPUT_BYTES: usize = 4 * MAX_STATE_BYTES;
/// Slim listing (G-14): registry cards are excerpts; the repo contract
/// holds the full card (64 KiB cap there).
pub const MAX_CARD_MARKDOWN_BYTES: usize = 16 * 1024;
pub const MAX_FILES_PER_MANIFEST: usize = 1024;
/// A single listing may not approach the shard cap on its own.
pub const MAX_LISTING_BYTES: usize = 256 * 1024;
pub const SHARD_VERSION: u32 = 1;

/// Contract parameters: which of the 256 registry shards this instance is.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistryParams {
    pub shard: u8,
    /// Shard-scheme version; old params JSON without it means v1.
    #[serde(default = "default_shard_version")]
    pub shard_version: u32,
    /// Proof-of-work difficulty (leading zero bits) listings must meet.
    /// Part of the params, so raising it is a deliberate re-key, and a
    /// zero-difficulty instance is a different instance clients won't pin.
    #[serde(default = "freeharbour_common::default_registry_pow_bits")]
    pub pow_bits: u32,
}

fn default_shard_version() -> u32 { SHARD_VERSION }

impl RegistryParams {
    pub fn new(shard: u8) -> Self {
        RegistryParams { shard, shard_version: SHARD_VERSION, pow_bits: DEFAULT_REGISTRY_POW_BITS }
    }
    pub fn for_repo(repo_id: &str) -> Self {
        Self::new(RegistryState::shard_of(repo_id))
    }
    pub fn with_pow_bits(mut self, pow_bits: u32) -> Self {
        self.pow_bits = pow_bits;
        self
    }
    pub fn to_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(self).expect("serializable")
    }
    fn parse(bytes: &[u8]) -> Option<Self> {
        let p: RegistryParams = serde_json::from_slice(bytes).ok()?;
        (p.shard_version == SHARD_VERSION && p.pow_bits <= MAX_POW_BITS).then_some(p)
    }
}

/// Per-listing summary entry: the merge key, so a peer can tell exactly
/// which listings it is missing or holds stale copies of.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListingSummary {
    #[serde(default)]
    pub seq: u64,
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

fn summary_of(l: &Listing) -> ListingSummary {
    let (seq, updated_unix, latest_rev, signature, hash) = listing_merge_key(l);
    ListingSummary { seq, updated_unix, latest_rev, signature, hash }
}

/// A listing is well-formed iff every field is signature-covered and
/// internally consistent: listing and embedded manifest agree on repo,
/// owner, key, slug, kind and card; `latest_rev` is the manifest's rev id;
/// `owner_id` is derived from the public key (no claiming another owner);
/// sizes are capped.
fn listing_valid(params: &RegistryParams, key: &str, l: &Listing) -> bool {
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
        && freeharbour_common::canonical(l).len() <= MAX_LISTING_BYTES
        && l.verify_pow(params.pow_bits)
        && l.verify() // manifest signature + tree root + listing signature
}

fn decode(state: &[u8]) -> Option<RegistryState> {
    decode_capped(state, MAX_STATE_BYTES)
}

/// Decode for merging: oversized inputs are salvaged and trimmed by the
/// caller rather than treated as empty (G-9).
fn decode_for_merge(state: &[u8]) -> Option<RegistryState> {
    decode_capped(state, MAX_MERGE_INPUT_BYTES)
}

fn decode_capped(state: &[u8], cap: usize) -> Option<RegistryState> {
    if state.len() > cap {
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
    if let Some(s) = decode_for_merge(state) {
        for (k, l) in s.listings {
            if RegistryState::shard_of(&k) == params.shard && listing_valid(params, &k, &l) {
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
            RegistryState::shard_of(k) == params.shard && listing_valid(&params, k, l)
        }),
        None => false,
    }
}

/// Merge `delta` (a partial or full [`RegistryState`], or empty) into
/// `state`. Invalid/wrong-shard listings are dropped from both sides.
pub fn update_state_bytes(params: &[u8], state: &[u8], delta: &[u8]) -> Vec<u8> {
    update_state_bytes_capped(params, state, delta, MAX_STATE_BYTES)
}

/// Cap-parameterized core so trim behaviour is testable at small caps
/// without minting megabytes of signed listings.
fn update_state_bytes_capped(params: &[u8], state: &[u8], delta: &[u8], cap: usize) -> Vec<u8> {
    let Some(params) = RegistryParams::parse(params) else { return Vec::new() };
    let mut merged = sanitize(&params, state);
    merged.merge(sanitize(&params, delta));
    // G-9: never emit over-cap state (it would sanitize to empty next
    // update and wipe the shard). Evict oldest/lowest-seq first.
    merged.trim_to_cap(cap);
    if merged.listings.is_empty() {
        Vec::new()
    } else {
        encode_state(&merged)
    }
}

/// Sanitized state trimmed to the cap: the state this contract would
/// actually store, so summaries/deltas never advertise evicted listings.
fn trimmed(params: &RegistryParams, state: &[u8]) -> RegistryState {
    let mut s = sanitize(params, state);
    s.trim_to_cap(MAX_STATE_BYTES);
    s
}

pub fn summarize_state_bytes(params: &[u8], state: &[u8]) -> Vec<u8> {
    let summary = match RegistryParams::parse(params) {
        Some(params) => RegistrySummary {
            listings: trimmed(&params, state)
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
    for (k, l) in trimmed(&params, state).listings {
        let needed = match peer.listings.get(&k) {
            None => true,
            Some(p) => {
                listing_merge_key(&l)
                    > (p.seq, p.updated_unix, p.latest_rev.clone(), p.signature.clone(), p.hash.clone())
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
            sig_version: freeharbour_common::SIG_VERSION,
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
            seq: updated_unix,
            pow: None,
            sig_version: freeharbour_common::SIG_VERSION,
            signature: String::new(),
        };
        l.sign_with_pow(id, 8); // test difficulty; pair params match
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
        // Search by repo_id string first: signing+PoW per candidate is slow.
        for i in 0..10000 {
            let slug = format!("beta-{i}");
            if RegistryState::shard_of(&format!("{}/{slug}", id.owner_id)) == shard {
                let b = listing(id, &slug, 10);
                return (a, b, RegistryParams::new(shard).with_pow_bits(8).to_bytes());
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
        let wrong = RegistryParams::new(RegistryState::shard_of(&a.repo_id) ^ 0xff).to_bytes();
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

    #[test]
    fn pow_required_and_params_versioning() {
        let id = Identity::generate();
        let (a, _b, params) = same_shard_pair(&id);
        // Old params JSON (shard only) parses as v1 + default difficulty.
        let shard = RegistryState::shard_of(&a.repo_id);
        let legacy_params = format!("{{\"shard\":{shard}}}").into_bytes();
        // Legacy params mean default difficulty: needs a default stamp.
        let mut default_stamped = a.clone();
        default_stamped.pow = None;
        default_stamped.sign_with(&id);
        assert!(validate_state_bytes(&legacy_params, &state_of(vec![default_stamped])));
        // Unknown shard version is rejected, not silently reinterpreted.
        let v2 = format!("{{\"shard\":{shard},\"shard_version\":2}}").into_bytes();
        assert!(!validate_state_bytes(&v2, b""));
        // No PoW stamp: invalid at default difficulty, valid at pow_bits=0.
        let mut unstamped = a.clone();
        unstamped.pow = None;
        unstamped.signature = String::new();
        // Re-sign without minting: sign the unsigned bytes directly.
        unstamped.signature = id.sign(&unstamped.unsigned_bytes());
        assert!(unstamped.verify());
        assert!(!validate_state_bytes(&params, &state_of(vec![unstamped.clone()])));
        let zero = RegistryParams::new(shard).with_pow_bits(0).to_bytes();
        assert!(validate_state_bytes(&zero, &state_of(vec![unstamped])));
        // Tampered nonce fails.
        let mut bad = a.clone();
        bad.pow.as_mut().unwrap().nonce += 1;
        bad.signature = id.sign(&bad.unsigned_bytes());
        assert!(!validate_state_bytes(&params, &state_of(vec![bad])));
    }

    #[test]
    fn seq_wins_over_future_timestamp() {
        let id = Identity::generate();
        let mut future = listing(&id, "alpha", 10);
        future.seq = 1;
        future.updated_unix = u64::MAX / 2;
        future.pow = None;
        future.sign_with(&id);
        let mut honest = listing(&id, "alpha", 20);
        honest.seq = 2;
        honest.updated_unix = 20;
        honest.pow = None;
        honest.sign_with(&id);
        let params = RegistryParams::for_repo(&future.repo_id).to_bytes();
        let sf = state_of(vec![future]);
        let sh = state_of(vec![honest]);
        assert_eq!(update_state_bytes(&params, &sf, &sh), sh);
        assert_eq!(update_state_bytes(&params, &sh, &sf), sh);
    }

    #[test]
    fn merge_trims_to_cap_instead_of_wiping() {
        // G-9 regression at a small cap (same code path as MAX_STATE_BYTES):
        // max-card listings overflow, merge trims instead of wiping.
        // pow_bits=0 instance keeps the test fast; trim logic is identical.
        let id = Identity::generate();
        let shard = RegistryState::shard_of(&format!("{}/r0", id.owner_id));
        let params = RegistryParams::new(shard).with_pow_bits(0).to_bytes();
        let mut listings = Vec::new();
        let mut i = 0u64;
        while listings.len() < 12 {
            let slug = format!("r{i}");
            i += 1;
            if RegistryState::shard_of(&format!("{}/{slug}", id.owner_id)) != shard {
                continue;
            }
            let mut l = listing(&id, &slug, listings.len() as u64 + 1);
            l.manifest.card_markdown = "x".repeat(MAX_CARD_MARKDOWN_BYTES);
            l.manifest.sign_with(&id);
            l.latest_rev = l.manifest.rev_id();
            l.card = l.manifest.card.clone();
            l.pow = None;
            l.sign_with_pow(&id, 0);
            listings.push(l);
        }
        let cap = 100 * 1024;
        let (half_a, half_b) = listings.split_at(6);
        let sa = state_of(half_a.to_vec());
        let sb = state_of(half_b.to_vec());
        assert!(sa.len() + sb.len() > cap);
        let ab = update_state_bytes_capped(&params, &sa, &sb, cap);
        let ba = update_state_bytes_capped(&params, &sb, &sa, cap);
        assert_eq!(ab, ba); // commutative even when trimming
        assert!(!ab.is_empty() && ab.len() <= cap);
        assert!(validate_state_bytes(&params, &ab));
        assert_eq!(update_state_bytes_capped(&params, &ab, &ab, cap), ab); // idempotent
        let merged: RegistryState = serde_json::from_slice(&ab).unwrap();
        assert!(merged.listings.len() < 12);
        assert!(merged.listings.values().all(|l| l.seq > 1)); // oldest evicted
        assert!(merged.listings.values().any(|l| l.seq == 12)); // newest kept
        // An over-cap delta is salvaged+trimmed, not sanitized to empty.
        let big_delta = state_of(listings);
        assert!(big_delta.len() > cap);
        let salvaged = update_state_bytes_capped(&params, b"", &big_delta, cap);
        assert!(!salvaged.is_empty() && salvaged.len() <= cap);
        assert!(validate_state_bytes(&params, &salvaged));
    }

}
