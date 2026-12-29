//! Freeharbour chunk contract (Freenet 1.0, freenet-stdlib 0.12.4).
//!
//! Content-addressed bytes for small artifacts only (cards, configs,
//! LoRAs, tiny models): parameters carry the chunk's sha256, state is a
//! [`ChunkState`] (serde_json bytes, data hex-encoded — note the 2x size
//! cost of hex in JSON; a binary encoding is a v2 concern). Immutable by
//! construction: validation is `sha256(data) == params.sha256`, so merge
//! of two valid states is the identity. Empty state bytes are the
//! uninitialized state and validate as Valid. One chunk is at most
//! [`CHUNK_SIZE`] (1 MiB) of data, well under the 4 MiB guidance.
//!
//! Pure byte-level core first (unit-tested natively), thin `#[contract]`
//! wrapper at the bottom.

use freeharbour_common::{ChunkState, CHUNK_SIZE};
use serde::{Deserialize, Serialize};

#[cfg(feature = "contract")]
use freenet_stdlib::prelude::*;

/// Hard cap on serialized state: hex data (2x) plus JSON overhead.
pub const MAX_STATE_BYTES: usize = 2 * CHUNK_SIZE + 4096;

/// Contract parameters: the sha256 (hex) of the chunk this instance holds.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChunkParams {
    pub sha256: String,
    /// Encoding version (1 = hex-in-JSON); omitted at 1 so existing
    /// params bytes/keys are unchanged. A binary encoding bumps this.
    #[serde(
        default = "freeharbour_common::default_sig_version",
        skip_serializing_if = "freeharbour_common::is_default_sig_version"
    )]
    pub version: u32,
}

impl ChunkParams {
    pub fn for_data(data: &[u8]) -> Self {
        ChunkParams { sha256: freeharbour_common::sha256_hex(data), version: freeharbour_common::SIG_VERSION }
    }
    pub fn to_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(self).expect("serializable")
    }
    fn parse(bytes: &[u8]) -> Option<Self> {
        let p: ChunkParams = serde_json::from_slice(bytes).ok()?;
        (is_hex64(&p.sha256) && p.version == freeharbour_common::SIG_VERSION).then_some(p)
    }
}

/// Summary sent to peers: whether we hold the chunk, and its data length.
/// Constant size regardless of chunk size.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChunkSummary {
    pub sha256: String,
    pub present: bool,
    pub size: u64,
}

pub fn encode_state(state: &ChunkState) -> Vec<u8> {
    serde_json::to_vec(state).expect("serializable")
}

/// State bytes for raw chunk data (client helper).
pub fn make_state(data: &[u8]) -> Vec<u8> {
    encode_state(&ChunkState::new(data))
}

/// Decode state that is valid for these params; `None` otherwise
/// (including empty/uninitialized).
fn decode_valid(params: &ChunkParams, state: &[u8]) -> Option<ChunkState> {
    if state.is_empty() || state.len() > MAX_STATE_BYTES {
        return None;
    }
    let s: ChunkState = serde_json::from_slice(state).ok()?;
    (s.sha256 == params.sha256
        && s.data_hex.len() <= 2 * CHUNK_SIZE
        && s.data_hex.len() % 2 == 0
        && s.data_hex.bytes().all(|b| b.is_ascii_hexdigit())
        && s.validate()) // sha256(data) == s.sha256 == params.sha256
    .then_some(s)
}

pub fn validate_state_bytes(params: &[u8], state: &[u8]) -> bool {
    let Some(params) = ChunkParams::parse(params) else { return false };
    state.is_empty() || decode_valid(&params, state).is_some()
}

/// Merge `delta` (full chunk state, or empty) into `state`. Both sides are
/// validated against the params hash; anything else is dropped. Two valid
/// states hold identical data, so merge is trivially associative,
/// commutative and idempotent.
pub fn update_state_bytes(params: &[u8], state: &[u8], delta: &[u8]) -> Vec<u8> {
    let Some(params) = ChunkParams::parse(params) else { return Vec::new() };
    match decode_valid(&params, state).or_else(|| decode_valid(&params, delta)) {
        Some(s) => encode_state(&s),
        None => Vec::new(),
    }
}

pub fn summarize_state_bytes(params: &[u8], state: &[u8]) -> Vec<u8> {
    let summary = match ChunkParams::parse(params) {
        Some(params) => match decode_valid(&params, state) {
            Some(s) => ChunkSummary {
                sha256: params.sha256,
                present: true,
                size: (s.data_hex.len() / 2) as u64,
            },
            None => ChunkSummary { sha256: params.sha256, present: false, size: 0 },
        },
        None => ChunkSummary::default(),
    };
    serde_json::to_vec(&summary).expect("serializable")
}

/// Delta for a peer holding `summary`: the full chunk if they lack it,
/// empty bytes if they already hold it (or we don't).
pub fn get_state_delta_bytes(params: &[u8], state: &[u8], summary: &[u8]) -> Vec<u8> {
    let Some(params) = ChunkParams::parse(params) else { return Vec::new() };
    let Some(s) = decode_valid(&params, state) else { return Vec::new() };
    let peer: ChunkSummary = serde_json::from_slice(summary).unwrap_or_default();
    if peer.present && peer.sha256 == params.sha256 {
        Vec::new()
    } else {
        encode_state(&s)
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

    #[test]
    fn empty_state_validates_and_adopts_delta() {
        let params = ChunkParams::for_data(b"hello chunk").to_bytes();
        let s = make_state(b"hello chunk");
        assert!(validate_state_bytes(&params, b""));
        assert!(validate_state_bytes(&params, &s));
        assert_eq!(update_state_bytes(&params, b"", &s), s);
    }

    #[test]
    fn merge_idempotent_and_commutative() {
        let params = ChunkParams::for_data(b"hello chunk").to_bytes();
        let s = make_state(b"hello chunk");
        assert_eq!(update_state_bytes(&params, &s, &s), s);
        assert_eq!(
            update_state_bytes(&params, b"", &s),
            update_state_bytes(&params, &s, b"")
        );
        assert_eq!(update_state_bytes(&params, &s, b""), s);
    }

    #[test]
    fn tampered_and_wrong_hash_rejected() {
        let params = ChunkParams::for_data(b"hello chunk").to_bytes();
        let good = make_state(b"hello chunk");

        // Data swapped under the same claimed hash.
        let mut bad = ChunkState::new(b"hello chunk");
        bad.data_hex = ChunkState::new(b"evil chunk!").data_hex;
        let bad = encode_state(&bad);
        assert!(!validate_state_bytes(&params, &bad));
        assert_eq!(update_state_bytes(&params, &good, &bad), good);
        assert!(update_state_bytes(&params, b"", &bad).is_empty());

        // A perfectly valid chunk, but for a different params hash.
        let other = make_state(b"other data");
        assert!(!validate_state_bytes(&params, &other));
        assert_eq!(update_state_bytes(&params, &good, &other), good);

        // Oversized chunk (> CHUNK_SIZE) rejected even with matching hash.
        let big = vec![7u8; CHUNK_SIZE + 1];
        let big_params = ChunkParams::for_data(&big).to_bytes();
        assert!(!validate_state_bytes(&big_params, &make_state(&big)));
    }

    #[test]
    fn delta_roundtrip_and_empty_when_current() {
        let data = vec![42u8; 100_000];
        let params = ChunkParams::for_data(&data).to_bytes();
        let s = make_state(&data);
        // Peer lacks the chunk: delta is the chunk, summary is tiny.
        let summary = summarize_state_bytes(&params, b"");
        assert!(summary.len() < 200);
        let delta = get_state_delta_bytes(&params, &s, &summary);
        assert_eq!(update_state_bytes(&params, b"", &delta), s);
        // Peer already holds it: empty delta.
        let summary = summarize_state_bytes(&params, &s);
        assert!(get_state_delta_bytes(&params, &s, &summary).is_empty());
        // We hold nothing: nothing to send.
        assert!(get_state_delta_bytes(&params, b"", &summarize_state_bytes(&params, b"")).is_empty());
    }

    #[test]
    fn params_version_defaults_and_unknown_rejected() {
        let params = ChunkParams::for_data(b"hello chunk");
        // v1 params serialize exactly as before (no version slot).
        assert!(!String::from_utf8_lossy(&params.to_bytes()).contains("version"));
        let legacy = format!("{{\"sha256\":\"{}\"}}", params.sha256).into_bytes();
        assert!(validate_state_bytes(&legacy, &make_state(b"hello chunk")));
        let future = format!("{{\"sha256\":\"{}\",\"version\":2}}", params.sha256).into_bytes();
        assert!(!validate_state_bytes(&future, b""));
    }
}
