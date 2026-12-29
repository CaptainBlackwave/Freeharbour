//! Freeharbour profile contract (Freenet 1.0, freenet-stdlib 0.12.4).
//!
//! One contract instance per owner. Parameters bind the instance to an
//! owner identity; state is a single signed [`ProfileState`] record
//! (serde_json bytes), merged last-writer-wins by `(version, signature)`.
//! Empty state bytes are the uninitialized state and validate as Valid.
//!
//! The pure byte-level core (`validate_state_bytes`, `update_state_bytes`,
//! `summarize_state_bytes`, `get_state_delta_bytes`) carries all logic and
//! is unit-tested natively; the `#[contract]` impl is a thin wrapper.

use freeharbour_common::{sha256_hex, Identity, ProfileState, SIG_VERSION};
#[cfg(feature = "contract")]
use freenet_stdlib::prelude::*;
use serde::{Deserialize, Serialize};

/// Hard cap on serialized state. Profiles are tiny; keep state << 4 MiB.
pub const MAX_STATE_BYTES: usize = 64 * 1024;
pub const MAX_DISPLAY_NAME_CHARS: usize = 128;
pub const MAX_BIO_CHARS: usize = 4096;

/// Contract parameters: the identity this profile instance belongs to.
/// `owner_id` must be `sha256(public_key)[..16]` hex (see common::Identity),
/// so the id is self-certifying and cannot be claimed by another key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileParams {
    pub owner_id: String,
    pub public_key: String,
    #[serde(
        default = "freeharbour_common::default_sig_version",
        skip_serializing_if = "freeharbour_common::is_default_sig_version"
    )]
    pub sig_version: u32,
}

impl ProfileParams {
    pub fn from_identity(id: &Identity) -> Self {
        ProfileParams { owner_id: id.owner_id.clone(), public_key: id.public_key.clone(), sig_version: SIG_VERSION }
    }
    pub fn to_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(self).expect("serializable")
    }
    fn parse(bytes: &[u8]) -> Option<Self> {
        let p: ProfileParams = serde_json::from_slice(bytes).ok()?;
        (p.sig_version == SIG_VERSION && owner_id_matches(&p.public_key, &p.owner_id)).then_some(p)
    }
}

/// Summary sent to peers: enough to decide whether they need our record.
/// Much smaller than state (no display name / bio).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileSummary {
    pub version: u64,
    pub signature: String,
    /// sha256 of the canonical state bytes; catches same-version divergence.
    pub state_hash: String,
}

/// Build and sign a profile record for `id`.
pub fn sign_profile(
    id: &Identity,
    display_name: &str,
    bio: &str,
    version: u64,
    tombstone: bool,
) -> ProfileState {
    let mut p = ProfileState {
        owner_id: id.owner_id.clone(),
        public_key: id.public_key.clone(),
        display_name: display_name.to_string(),
        bio: bio.to_string(),
        version,
        tombstone,
        sig_version: SIG_VERSION,
        signature: String::new(),
    };
    p.signature = id.sign(&p.unsigned_bytes());
    p
}

pub fn encode_state(state: &ProfileState) -> Vec<u8> {
    serde_json::to_vec(state).expect("serializable")
}

/// A record is well-formed iff it is size-capped, its owner_id is derived
/// from its public key, and the signature verifies over every field.
fn record_valid(p: &ProfileState) -> bool {
    p.display_name.chars().count() <= MAX_DISPLAY_NAME_CHARS
        && p.bio.chars().count() <= MAX_BIO_CHARS
        && (p.tombstone || !p.display_name.is_empty())
        && !p.signature.is_empty()
        && owner_id_matches(&p.public_key, &p.owner_id)
        && p.verify()
}

/// Decode state bytes; `None` for empty (uninitialized) or invalid state.
fn decode_valid(state: &[u8]) -> Option<ProfileState> {
    if state.is_empty() || state.len() > MAX_STATE_BYTES {
        return None;
    }
    let p: ProfileState = serde_json::from_slice(state).ok()?;
    record_valid(&p).then_some(p)
}

/// Total order for merge: highest version wins; signature then canonical
/// state hash breaks ties deterministically (commutative/idempotent/associative).
fn merge_key(p: &ProfileState) -> (u64, String, String) {
    (p.version, p.signature.clone(), sha256_hex(&encode_state(p)))
}

pub fn validate_state_bytes(params: &[u8], state: &[u8]) -> bool {
    let Some(params) = ProfileParams::parse(params) else { return false };
    if state.is_empty() {
        return true; // uninitialized
    }
    match decode_valid(state) {
        Some(p) => p.owner_id == params.owner_id && p.public_key == params.public_key,
        None => false,
    }
}

/// Merge `delta` (a full profile record, or empty) into `state`.
/// Records that fail validation or belong to another identity are dropped,
/// never merged; the result is always a valid state for these params
/// (possibly the empty/uninitialized state).
pub fn update_state_bytes(params: &[u8], state: &[u8], delta: &[u8]) -> Vec<u8> {
    let Some(params) = ProfileParams::parse(params) else {
        return Vec::new();
    };
    let keep = |p: &ProfileState| p.owner_id == params.owner_id && p.public_key == params.public_key;
    let cur = decode_valid(state).filter(keep);
    let inc = decode_valid(delta).filter(keep);
    let winner = match (cur, inc) {
        (Some(a), Some(b)) => Some(if merge_key(&b) > merge_key(&a) { b } else { a }),
        (a, b) => a.or(b),
    };
    winner.map(|p| encode_state(&p)).unwrap_or_default()
}

pub fn summarize_state_bytes(_params: &[u8], state: &[u8]) -> Vec<u8> {
    let summary = match decode_valid(state) {
        Some(p) => ProfileSummary {
            version: p.version,
            signature: p.signature.clone(),
            state_hash: sha256_hex(&encode_state(&p)),
        },
        None => ProfileSummary::default(),
    };
    serde_json::to_vec(&summary).expect("serializable")
}

/// Delta for a peer holding `summary`: our full record if it is newer than
/// (or divergent from) theirs, empty bytes if they are up to date or ahead.
pub fn get_state_delta_bytes(_params: &[u8], state: &[u8], summary: &[u8]) -> Vec<u8> {
    let Some(p) = decode_valid(state) else { return Vec::new() };
    let peer: ProfileSummary = serde_json::from_slice(summary).unwrap_or_default();
    // Send our record iff it would win the merge against the peer's;
    // an up-to-date or ahead peer gets an empty (negligible) delta.
    if merge_key(&p) > (peer.version, peer.signature, peer.state_hash) {
        encode_state(&p)
    } else {
        Vec::new()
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
        Ok(StateDelta::from(get_state_delta_bytes(parameters.as_ref(), state.as_ref(), summary.as_ref())))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> (Identity, Vec<u8>, Vec<u8>, Vec<u8>) {
        let id = Identity::generate();
        let params = ProfileParams::from_identity(&id).to_bytes();
        let v1 = encode_state(&sign_profile(&id, "Ada", "bio one", 1, false));
        let v2 = encode_state(&sign_profile(&id, "Ada L.", "bio two", 2, false));
        (id, params, v1, v2)
    }

    #[test]
    fn empty_state_validates_and_adopts_delta() {
        let (_id, params, v1, _v2) = fixture();
        assert!(validate_state_bytes(&params, b""));
        assert_eq!(update_state_bytes(&params, b"", &v1), v1);
        assert!(validate_state_bytes(&params, &v1));
    }

    #[test]
    fn merge_idempotent_and_commutative() {
        let (_id, params, v1, v2) = fixture();
        assert_eq!(update_state_bytes(&params, &v2, &v2), v2);
        assert_eq!(update_state_bytes(&params, &v1, &v1), v1);
        let ab = update_state_bytes(&params, &v1, &v2);
        let ba = update_state_bytes(&params, &v2, &v1);
        assert_eq!(ab, ba);
        assert_eq!(ab, v2); // higher version wins either order
        // Re-merging the result with either input changes nothing.
        assert_eq!(update_state_bytes(&params, &ab, &v1), ab);
        assert_eq!(update_state_bytes(&params, &ab, &v2), ab);
    }

    #[test]
    fn tampered_and_unsigned_rejected() {
        let (id, params, v1, _v2) = fixture();
        let mut bad = sign_profile(&id, "Ada", "bio one", 1, false);
        bad.display_name = "Mallory".into(); // signature no longer covers fields
        let bad = encode_state(&bad);
        assert!(!validate_state_bytes(&params, &bad));
        assert_eq!(update_state_bytes(&params, &v1, &bad), v1); // dropped, not merged

        let mut unsigned = sign_profile(&id, "Ada", "bio", 9, false);
        unsigned.signature = String::new();
        let unsigned = encode_state(&unsigned);
        assert!(!validate_state_bytes(&params, &unsigned));
        assert_eq!(update_state_bytes(&params, &v1, &unsigned), v1);
    }

    #[test]
    fn other_identity_rejected() {
        let (_id, params, v1, _v2) = fixture();
        let other = Identity::generate();
        let foreign = encode_state(&sign_profile(&other, "Eve", "", 99, false));
        assert!(!validate_state_bytes(&params, &foreign));
        assert_eq!(update_state_bytes(&params, &v1, &foreign), v1);
        // Params claiming an owner_id not derived from the key are invalid.
        let squat = ProfileParams {
            owner_id: "0000000000000000".into(),
            public_key: other.public_key.clone(),
            sig_version: SIG_VERSION,
        };
        assert!(!validate_state_bytes(&squat.to_bytes(), b""));
    }

    #[test]
    fn delta_roundtrip_and_empty_when_current() {
        let (_id, params, v1, v2) = fixture();
        // Peer at v1, we hold v2: delta brings peer to v2.
        let delta = get_state_delta_bytes(&params, &v2, &summarize_state_bytes(&params, &v1));
        assert!(!delta.is_empty());
        assert_eq!(update_state_bytes(&params, &v1, &delta), v2);
        // Peer already at v2: negligible (empty) delta.
        assert!(get_state_delta_bytes(&params, &v2, &summarize_state_bytes(&params, &v2)).is_empty());
        // Peer ahead of us: empty delta (their record wins via their delta).
        assert!(get_state_delta_bytes(&params, &v1, &summarize_state_bytes(&params, &v2)).is_empty());
        // Peer with nothing: full record.
        let delta = get_state_delta_bytes(&params, &v1, &summarize_state_bytes(&params, b""));
        assert_eq!(update_state_bytes(&params, b"", &delta), v1);
        // Summary is much smaller than a state with a long bio.
        let id = Identity::generate();
        let big = encode_state(&sign_profile(&id, "Ada", &"x".repeat(4000), 1, false));
        assert!(summarize_state_bytes(&params, &big).len() < big.len() / 4);
    }

    #[test]
    fn sig_version_defaults_and_unknown_rejected() {
        let (id, params, v1, _v2) = fixture();
        // Pre-batch state JSON has no sig_version and still validates.
        assert!(!String::from_utf8_lossy(&v1).contains("sig_version"));
        assert!(validate_state_bytes(&params, &v1));
        // A record claiming an unknown signature version is rejected even
        // if re-signed, so a future format can't be silently misread.
        let mut future = sign_profile(&id, "Ada", "bio", 9, false);
        future.sig_version = 2;
        future.signature = id.sign(&future.unsigned_bytes());
        let future = encode_state(&future);
        assert!(String::from_utf8_lossy(&future).contains("\"sig_version\":2"));
        assert!(!validate_state_bytes(&params, &future));
        assert_eq!(update_state_bytes(&params, &v1, &future), v1);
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
