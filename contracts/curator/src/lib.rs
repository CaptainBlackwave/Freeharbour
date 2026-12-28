//! Freeharbour curator contract (Freenet 1.0, freenet-stdlib 0.12.4).
//!
//! One instance per curator; parameters bind it to the curator's identity.
//! State is a [`CuratorState`] (serde_json bytes): signed verdicts
//! (endorse/hide/flag) keyed by repo_id. Clients subscribe to curators they
//! trust and apply verdicts locally — moderation without a gatekeeper.
//! Merge per repo is max-by-`(updated_unix, signature, hash)`:
//! associative/commutative/idempotent. (Common's `CuratorState::merge`
//! keeps the existing record on timestamp ties, which is not commutative
//! for same-timestamp differing verdicts, so this crate merges with a
//! total order instead.) Empty state bytes are the uninitialized state and
//! validate as Valid. State capped well under 4 MiB.
//!
//! Verdict signing payload is defined here (common's `Verdict` carries a
//! signature but no payload definition); clients use [`sign_verdict`].
//!
//! Pure byte-level core first (unit-tested natively), thin `#[contract]`
//! wrapper at the bottom.

use freeharbour_common::{canonical, sha256_hex, verify, CuratorState, Identity, Verdict};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[cfg(feature = "contract")]
use freenet_stdlib::prelude::*;

/// Hard cap on serialized state (guidance: well under 4 MiB per instance).
pub const MAX_STATE_BYTES: usize = 1024 * 1024;
pub const MAX_REASON_CHARS: usize = 2048;
pub const MAX_REPO_ID_CHARS: usize = 256;
pub const ACTIONS: [&str; 3] = ["endorse", "hide", "flag"];

/// Contract parameters: the curator identity this instance belongs to.
/// `curator_id` must be `sha256(public_key)[..16]` hex (same derivation as
/// owner_id), so it cannot be claimed by another key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CuratorParams {
    pub curator_id: String,
    pub public_key: String,
}

impl CuratorParams {
    pub fn from_identity(id: &Identity) -> Self {
        CuratorParams { curator_id: id.owner_id.clone(), public_key: id.public_key.clone() }
    }
    pub fn to_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(self).expect("serializable")
    }
    fn parse(bytes: &[u8]) -> Option<Self> {
        let p: CuratorParams = serde_json::from_slice(bytes).ok()?;
        owner_id_matches(&p.public_key, &p.curator_id).then_some(p)
    }
}

/// Summary sent to peers: per-repo verdict merge keys (no reasons).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CuratorSummary {
    pub verdicts: BTreeMap<String, VerdictSummary>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerdictSummary {
    pub updated_unix: u64,
    pub signature: String,
    /// sha256 of the canonical verdict bytes (final merge tie-break).
    pub hash: String,
}

/// Canonical bytes a verdict signature covers. Binding curator + repo
/// prevents replaying a verdict under another curator or repo.
pub fn verdict_unsigned_bytes(
    curator_id: &str,
    repo_id: &str,
    action: &str,
    reason: &str,
    updated_unix: u64,
) -> Vec<u8> {
    #[derive(Serialize)]
    struct Unsigned<'a> {
        curator_id: &'a str,
        repo_id: &'a str,
        action: &'a str,
        reason: &'a str,
        updated_unix: u64,
    }
    canonical(&Unsigned { curator_id, repo_id, action, reason, updated_unix })
}

/// Build and sign a verdict for clients (CLI/delegate). The curator_id is
/// the identity's owner_id.
pub fn sign_verdict(
    id: &Identity,
    repo_id: &str,
    action: &str,
    reason: &str,
    updated_unix: u64,
) -> Verdict {
    Verdict {
        action: action.to_string(),
        reason: reason.to_string(),
        updated_unix,
        signature: id.sign(&verdict_unsigned_bytes(
            &id.owner_id,
            repo_id,
            action,
            reason,
            updated_unix,
        )),
    }
}

pub fn encode_state(state: &CuratorState) -> Vec<u8> {
    serde_json::to_vec(state).expect("serializable")
}

fn merge_key(v: &Verdict) -> (u64, String, String) {
    (v.updated_unix, v.signature.clone(), sha256_hex(&canonical(v)))
}

fn verdict_valid(params: &CuratorParams, repo_id: &str, v: &Verdict) -> bool {
    !repo_id.is_empty()
        && repo_id.chars().count() <= MAX_REPO_ID_CHARS
        && ACTIONS.contains(&v.action.as_str())
        && v.reason.chars().count() <= MAX_REASON_CHARS
        && !v.signature.is_empty()
        && verify(
            &params.public_key,
            &verdict_unsigned_bytes(&params.curator_id, repo_id, &v.action, &v.reason, v.updated_unix),
            &v.signature,
        )
}

fn decode(state: &[u8]) -> Option<CuratorState> {
    if state.len() > MAX_STATE_BYTES {
        return None;
    }
    if state.is_empty() {
        return Some(CuratorState::default());
    }
    serde_json::from_slice(state).ok()
}

/// State with invalid verdicts (and foreign-curator states) dropped.
fn sanitize(params: &CuratorParams, state: &[u8]) -> CuratorState {
    let mut out = CuratorState {
        curator_id: params.curator_id.clone(),
        public_key: params.public_key.clone(),
        verdicts: BTreeMap::new(),
    };
    if let Some(s) = decode(state) {
        let identity_ok = (s.curator_id.is_empty() && s.public_key.is_empty())
            || (s.curator_id == params.curator_id && s.public_key == params.public_key);
        if identity_ok {
            for (repo_id, v) in s.verdicts {
                if verdict_valid(params, &repo_id, &v) {
                    out.verdicts.insert(repo_id, v);
                }
            }
        }
    }
    out
}

pub fn validate_state_bytes(params: &[u8], state: &[u8]) -> bool {
    let Some(params) = CuratorParams::parse(params) else { return false };
    if state.is_empty() {
        return true; // uninitialized
    }
    let Some(s) = decode(state) else { return false };
    if s.verdicts.is_empty() {
        return (s.curator_id.is_empty() && s.public_key.is_empty())
            || (s.curator_id == params.curator_id && s.public_key == params.public_key);
    }
    s.curator_id == params.curator_id
        && s.public_key == params.public_key
        && s.verdicts.iter().all(|(repo_id, v)| verdict_valid(&params, repo_id, v))
}

/// Merge `delta` (partial/full [`CuratorState`], or empty) into `state`.
/// Invalid or foreign-curator verdicts are dropped, never merged.
pub fn update_state_bytes(params: &[u8], state: &[u8], delta: &[u8]) -> Vec<u8> {
    let Some(params) = CuratorParams::parse(params) else { return Vec::new() };
    let mut merged = sanitize(&params, state);
    for (repo_id, v) in sanitize(&params, delta).verdicts {
        match merged.verdicts.get(&repo_id) {
            Some(cur) if merge_key(cur) >= merge_key(&v) => {}
            _ => {
                merged.verdicts.insert(repo_id, v);
            }
        }
    }
    if merged.verdicts.is_empty() {
        Vec::new()
    } else {
        encode_state(&merged)
    }
}

pub fn summarize_state_bytes(params: &[u8], state: &[u8]) -> Vec<u8> {
    let summary = match CuratorParams::parse(params) {
        Some(params) => CuratorSummary {
            verdicts: sanitize(&params, state)
                .verdicts
                .iter()
                .map(|(repo_id, v)| {
                    let (updated_unix, signature, hash) = merge_key(v);
                    (repo_id.clone(), VerdictSummary { updated_unix, signature, hash })
                })
                .collect(),
        },
        None => CuratorSummary::default(),
    };
    serde_json::to_vec(&summary).expect("serializable")
}

/// Delta for a peer holding `summary`: verdicts they lack or hold stale
/// copies of; empty bytes when they are up to date.
pub fn get_state_delta_bytes(params: &[u8], state: &[u8], summary: &[u8]) -> Vec<u8> {
    let Some(params) = CuratorParams::parse(params) else { return Vec::new() };
    let peer: CuratorSummary = serde_json::from_slice(summary).unwrap_or_default();
    let mut delta = CuratorState {
        curator_id: params.curator_id.clone(),
        public_key: params.public_key.clone(),
        verdicts: BTreeMap::new(),
    };
    for (repo_id, v) in sanitize(&params, state).verdicts {
        let needed = match peer.verdicts.get(&repo_id) {
            None => true,
            Some(p) => merge_key(&v) > (p.updated_unix, p.signature.clone(), p.hash.clone()),
        };
        if needed {
            delta.verdicts.insert(repo_id, v);
        }
    }
    if delta.verdicts.is_empty() {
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

/// curator_id/owner_id is the first 16 hex chars of sha256(public_key).
fn owner_id_matches(public_key_hex: &str, id: &str) -> bool {
    match hex_decode(public_key_hex) {
        Some(pk) if pk.len() == 32 => &sha256_hex(&pk)[..16] == id,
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

    fn state_of(id: &Identity, verdicts: Vec<(&str, Verdict)>) -> Vec<u8> {
        encode_state(&CuratorState {
            curator_id: id.owner_id.clone(),
            public_key: id.public_key.clone(),
            verdicts: verdicts.into_iter().map(|(r, v)| (r.to_string(), v)).collect(),
        })
    }

    #[test]
    fn empty_state_validates_and_adopts_delta() {
        let id = Identity::generate();
        let params = CuratorParams::from_identity(&id).to_bytes();
        let s = state_of(&id, vec![("owner/tiny", sign_verdict(&id, "owner/tiny", "endorse", "good", 10))]);
        assert!(validate_state_bytes(&params, b""));
        assert!(validate_state_bytes(&params, &s));
        assert_eq!(update_state_bytes(&params, b"", &s), s);
    }

    #[test]
    fn merge_idempotent_and_commutative() {
        let id = Identity::generate();
        let params = CuratorParams::from_identity(&id).to_bytes();
        let sa = state_of(&id, vec![("o/a", sign_verdict(&id, "o/a", "endorse", "", 10))]);
        let sb = state_of(&id, vec![("o/b", sign_verdict(&id, "o/b", "hide", "spam", 10))]);
        assert_eq!(update_state_bytes(&params, &sa, &sa), sa);
        let ab = update_state_bytes(&params, &sa, &sb);
        let ba = update_state_bytes(&params, &sb, &sa);
        assert_eq!(ab, ba);
        assert_eq!(update_state_bytes(&params, &ab, &sa), ab);
        // Same timestamp, differing verdicts for one repo: deterministic
        // winner either order (common's merge would keep the first seen).
        let s1 = state_of(&id, vec![("o/a", sign_verdict(&id, "o/a", "endorse", "", 10))]);
        let s2 = state_of(&id, vec![("o/a", sign_verdict(&id, "o/a", "hide", "changed", 10))]);
        assert_eq!(
            update_state_bytes(&params, &s1, &s2),
            update_state_bytes(&params, &s2, &s1)
        );
        // Newer verdict wins either order.
        let s_new = state_of(&id, vec![("o/a", sign_verdict(&id, "o/a", "flag", "", 20))]);
        assert_eq!(update_state_bytes(&params, &s1, &s_new), s_new);
        assert_eq!(update_state_bytes(&params, &s_new, &s1), s_new);
    }

    #[test]
    fn tampered_unsigned_and_foreign_rejected() {
        let id = Identity::generate();
        let params = CuratorParams::from_identity(&id).to_bytes();
        let good = state_of(&id, vec![("o/a", sign_verdict(&id, "o/a", "endorse", "", 10))]);

        let mut bad_v = sign_verdict(&id, "o/a", "endorse", "", 10);
        bad_v.action = "hide".into(); // signature no longer covers action
        let bad = state_of(&id, vec![("o/a", bad_v)]);
        assert!(!validate_state_bytes(&params, &bad));
        assert_eq!(update_state_bytes(&params, &good, &bad), good);

        let mut unsigned = sign_verdict(&id, "o/a", "hide", "", 99);
        unsigned.signature = String::new();
        assert!(!validate_state_bytes(&params, &state_of(&id, vec![("o/a", unsigned)])));

        // Another curator's signed list is not valid in this instance.
        let other = Identity::generate();
        let foreign = state_of(
            &other,
            vec![("o/a", sign_verdict(&other, "o/a", "hide", "", 99))],
        );
        assert!(!validate_state_bytes(&params, &foreign));
        assert_eq!(update_state_bytes(&params, &good, &foreign), good);

        // Unknown action, even signed, is invalid.
        let weird = state_of(&id, vec![("o/a", sign_verdict(&id, "o/a", "promote", "", 10))]);
        assert!(!validate_state_bytes(&params, &weird));
    }

    #[test]
    fn delta_roundtrip_and_empty_when_current() {
        let id = Identity::generate();
        let params = CuratorParams::from_identity(&id).to_bytes();
        let peer = state_of(&id, vec![("o/a", sign_verdict(&id, "o/a", "endorse", "", 10))]);
        let ours = update_state_bytes(
            &params,
            &peer,
            &state_of(&id, vec![("o/b", sign_verdict(&id, "o/b", "flag", "check", 10))]),
        );
        let delta = get_state_delta_bytes(&params, &ours, &summarize_state_bytes(&params, &peer));
        assert!(!delta.is_empty() && delta.len() < ours.len());
        assert_eq!(update_state_bytes(&params, &peer, &delta), ours);
        assert!(get_state_delta_bytes(&params, &ours, &summarize_state_bytes(&params, &ours)).is_empty());
        let delta = get_state_delta_bytes(&params, &ours, &summarize_state_bytes(&params, b""));
        assert_eq!(update_state_bytes(&params, b"", &delta), ours);
    }
}
