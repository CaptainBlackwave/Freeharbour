//! Freeharbour curator contract (Freenet 1.0, freenet-stdlib 0.12.4).
//!
//! One instance per curator; parameters bind it to the curator's identity.
//! State is a [`CuratorState`] (serde_json bytes): signed verdicts
//! (endorse/feature/flag/hide, plus `remove` as the signed verdict-removal
//! record) keyed by repo_id, a signed hash blocklist (file/chunk sha256
//! clients must never fetch/serve), and structured signed tombstones
//! (repo + manifest hash + reason code + date) — G-8/G-11. Clients
//! subscribe to curators they trust and apply records locally — moderation
//! without a gatekeeper. Merge per key is max-by-`(seq, timestamp,
//! signature, hash)` (counter-first, G-22), then deterministic trim-to-cap
//! (endorses evicted first, tombstones last) so a merge can never produce
//! over-cap state that sanitizes to empty (G-9). Empty state bytes are
//! the uninitialized state and validate as Valid.
//!
//! Verdict signing payload is defined here (common's `Verdict` carries a
//! signature but no payload definition); clients use [`sign_verdict`] /
//! [`sign_verdict_seq`] / [`sign_hash_block`] / [`sign_curator_tombstone`].
//!
//! Pure byte-level core first (unit-tested natively), thin `#[contract]`
//! wrapper at the bottom.

use freeharbour_common::{
    canonical, curator_tombstone_merge_key, hash_block_merge_key, sha256_hex, verdict_merge_key,
    verify, CuratorState, CuratorTombstone, HashBlock, Identity, Verdict, ACTION_REMOVE,
    CURATOR_ACTIONS, SIG_VERSION,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[cfg(feature = "contract")]
use freenet_stdlib::prelude::*;

/// Hard cap on serialized state (guidance: well under 4 MiB per instance).
pub const MAX_STATE_BYTES: usize = 1024 * 1024;
/// Merge inputs larger than the cap are decoded (to this bound) and
/// trimmed instead of sanitizing to empty (G-9).
pub const MAX_MERGE_INPUT_BYTES: usize = 4 * MAX_STATE_BYTES;
pub const MAX_REASON_CHARS: usize = 2048;
pub const MAX_REPO_ID_CHARS: usize = 256;
pub const ACTIONS: [&str; 5] = CURATOR_ACTIONS;

/// Contract parameters: the curator identity this instance belongs to.
/// `curator_id` must be `sha256(public_key)[..16]` hex (same derivation as
/// owner_id), so it cannot be claimed by another key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CuratorParams {
    pub curator_id: String,
    pub public_key: String,
    #[serde(
        default = "freeharbour_common::default_sig_version",
        skip_serializing_if = "freeharbour_common::is_default_sig_version"
    )]
    pub sig_version: u32,
}

impl CuratorParams {
    pub fn from_identity(id: &Identity) -> Self {
        CuratorParams { curator_id: id.owner_id.clone(), public_key: id.public_key.clone(), sig_version: SIG_VERSION }
    }
    pub fn to_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(self).expect("serializable")
    }
    fn parse(bytes: &[u8]) -> Option<Self> {
        let p: CuratorParams = serde_json::from_slice(bytes).ok()?;
        (p.sig_version == SIG_VERSION && owner_id_matches(&p.public_key, &p.curator_id)).then_some(p)
    }
}

/// Summary sent to peers: per-repo verdict merge keys (no reasons).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CuratorSummary {
    pub verdicts: BTreeMap<String, VerdictSummary>,
    #[serde(default)]
    pub blocklist: BTreeMap<String, RecordSummary>,
    #[serde(default)]
    pub tombstones: BTreeMap<String, RecordSummary>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerdictSummary {
    #[serde(default)]
    pub seq: u64,
    pub updated_unix: u64,
    pub signature: String,
    /// sha256 of the canonical verdict bytes (final merge tie-break).
    pub hash: String,
}

/// Merge key summary for blocklist/tombstone records.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordSummary {
    pub seq: u64,
    pub created_unix: u64,
    pub signature: String,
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
    verdict_unsigned_bytes_seq(curator_id, repo_id, action, reason, updated_unix, 0, SIG_VERSION)
}

pub fn verdict_unsigned_bytes_seq(
    curator_id: &str,
    repo_id: &str,
    action: &str,
    reason: &str,
    updated_unix: u64,
    seq: u64,
    sig_version: u32,
) -> Vec<u8> {
    #[derive(Serialize)]
    struct Unsigned<'a> {
        curator_id: &'a str,
        repo_id: &'a str,
        action: &'a str,
        reason: &'a str,
        updated_unix: u64,
        // Omitted at defaults so pre-batch verdict signatures still verify.
        #[serde(skip_serializing_if = "freeharbour_common::is_zero_u64")]
        seq: u64,
        #[serde(skip_serializing_if = "freeharbour_common::is_default_sig_version")]
        sig_version: u32,
    }
    canonical(&Unsigned { curator_id, repo_id, action, reason, updated_unix, seq, sig_version })
}

/// Build and sign a verdict for clients (CLI/delegate). The curator_id is
/// the identity's owner_id. Legacy form: `seq = 0`; prefer
/// [`sign_verdict_seq`] so updates cannot be pinned by future timestamps.
pub fn sign_verdict(
    id: &Identity,
    repo_id: &str,
    action: &str,
    reason: &str,
    updated_unix: u64,
) -> Verdict {
    sign_verdict_seq(id, repo_id, action, reason, updated_unix, 0)
}

/// Sign a verdict with a per-repo counter (increment on every change,
/// including removal). Merge is seq-first (G-22).
pub fn sign_verdict_seq(
    id: &Identity,
    repo_id: &str,
    action: &str,
    reason: &str,
    updated_unix: u64,
    seq: u64,
) -> Verdict {
    Verdict {
        action: action.to_string(),
        reason: reason.to_string(),
        updated_unix,
        seq,
        sig_version: SIG_VERSION,
        signature: id.sign(&verdict_unsigned_bytes_seq(
            &id.owner_id, repo_id, action, reason, updated_unix, seq, SIG_VERSION,
        )),
    }
}

/// Signed verdict-removal record (G-11): supersedes any verdict at a
/// lower seq and is retained so stale verdicts cannot resurrect.
pub fn sign_verdict_removal(id: &Identity, repo_id: &str, updated_unix: u64, seq: u64) -> Verdict {
    sign_verdict_seq(id, repo_id, ACTION_REMOVE, "", updated_unix, seq)
}

/// Sign a hash-blocklist entry (G-8). `blocked: false` unblocks at seq.
pub fn sign_hash_block(
    id: &Identity, sha256: &str, reason_code: &str, created_unix: u64, seq: u64, blocked: bool,
) -> HashBlock {
    let mut b = HashBlock::new(&id.owner_id, sha256, reason_code, created_unix, seq);
    b.blocked = blocked;
    b.sign_with(id);
    b
}

/// Sign a structured curator tombstone (G-8). Empty `manifest_hash`
/// tombstones the whole repo; `active: false` undoes at higher seq.
pub fn sign_curator_tombstone(
    id: &Identity, repo_id: &str, manifest_hash: &str, reason_code: &str,
    created_unix: u64, seq: u64, active: bool,
) -> CuratorTombstone {
    let mut t = CuratorTombstone::new(&id.owner_id, repo_id, manifest_hash, reason_code, created_unix, seq);
    t.active = active;
    t.sign_with(id);
    t
}

pub fn encode_state(state: &CuratorState) -> Vec<u8> {
    serde_json::to_vec(state).expect("serializable")
}

fn verdict_valid(params: &CuratorParams, repo_id: &str, v: &Verdict) -> bool {
    !repo_id.is_empty()
        && repo_id.chars().count() <= MAX_REPO_ID_CHARS
        && ACTIONS.contains(&v.action.as_str())
        && v.reason.chars().count() <= MAX_REASON_CHARS
        && v.sig_version == SIG_VERSION
        && !v.signature.is_empty()
        && verify(
            &params.public_key,
            &verdict_unsigned_bytes_seq(
                &params.curator_id, repo_id, &v.action, &v.reason,
                v.updated_unix, v.seq, v.sig_version),
            &v.signature,
        )
}

fn block_valid(params: &CuratorParams, key: &str, b: &HashBlock) -> bool {
    key == b.sha256
        && b.curator_id == params.curator_id
        && b.reason.chars().count() <= MAX_REASON_CHARS
        && b.verify(&params.public_key)
}

fn tombstone_valid(params: &CuratorParams, key: &str, t: &CuratorTombstone) -> bool {
    key == t.key()
        && t.curator_id == params.curator_id
        && !t.repo_id.is_empty()
        && t.repo_id.chars().count() <= MAX_REPO_ID_CHARS
        && t.reason.chars().count() <= MAX_REASON_CHARS
        && t.verify(&params.public_key)
}

fn decode(state: &[u8]) -> Option<CuratorState> {
    decode_capped(state, MAX_STATE_BYTES)
}

fn decode_for_merge(state: &[u8]) -> Option<CuratorState> {
    decode_capped(state, MAX_MERGE_INPUT_BYTES)
}

fn decode_capped(state: &[u8], cap: usize) -> Option<CuratorState> {
    if state.len() > cap {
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
        blocklist: BTreeMap::new(),
        tombstones: BTreeMap::new(),
    };
    if let Some(s) = decode_for_merge(state) {
        let identity_ok = (s.curator_id.is_empty() && s.public_key.is_empty())
            || (s.curator_id == params.curator_id && s.public_key == params.public_key);
        if identity_ok {
            for (repo_id, v) in s.verdicts {
                if verdict_valid(params, &repo_id, &v) {
                    out.verdicts.insert(repo_id, v);
                }
            }
            for (hash, b) in s.blocklist {
                if block_valid(params, &hash, &b) {
                    out.blocklist.insert(hash, b);
                }
            }
            for (key, t) in s.tombstones {
                if tombstone_valid(params, &key, &t) {
                    out.tombstones.insert(key, t);
                }
            }
        }
    }
    out
}

/// Sanitized + trimmed: the state this contract would actually store.
fn trimmed(params: &CuratorParams, state: &[u8]) -> CuratorState {
    let mut s = sanitize(params, state);
    s.trim_to_cap(MAX_STATE_BYTES);
    s
}

pub fn validate_state_bytes(params: &[u8], state: &[u8]) -> bool {
    let Some(params) = CuratorParams::parse(params) else { return false };
    if state.is_empty() {
        return true; // uninitialized
    }
    let Some(s) = decode(state) else { return false };
    if s.verdicts.is_empty() && s.blocklist.is_empty() && s.tombstones.is_empty() {
        return (s.curator_id.is_empty() && s.public_key.is_empty())
            || (s.curator_id == params.curator_id && s.public_key == params.public_key);
    }
    s.curator_id == params.curator_id
        && s.public_key == params.public_key
        && s.verdicts.iter().all(|(repo_id, v)| verdict_valid(&params, repo_id, v))
        && s.blocklist.iter().all(|(hash, b)| block_valid(&params, hash, b))
        && s.tombstones.iter().all(|(key, t)| tombstone_valid(&params, key, t))
}

/// Merge `delta` (partial/full [`CuratorState`], or empty) into `state`.
/// Invalid or foreign-curator verdicts are dropped, never merged.
pub fn update_state_bytes(params: &[u8], state: &[u8], delta: &[u8]) -> Vec<u8> {
    update_state_bytes_capped(params, state, delta, MAX_STATE_BYTES)
}

fn update_state_bytes_capped(params: &[u8], state: &[u8], delta: &[u8], cap: usize) -> Vec<u8> {
    let Some(params) = CuratorParams::parse(params) else { return Vec::new() };
    let mut merged = sanitize(&params, state);
    merged.merge(sanitize(&params, delta));
    // G-9: never emit over-cap state (endorses evicted first, safety
    // records last; see CuratorState::trim_to_cap).
    merged.trim_to_cap(cap);
    if merged.verdicts.is_empty() && merged.blocklist.is_empty() && merged.tombstones.is_empty() {
        Vec::new()
    } else {
        encode_state(&merged)
    }
}

pub fn summarize_state_bytes(params: &[u8], state: &[u8]) -> Vec<u8> {
    let summary = match CuratorParams::parse(params) {
        Some(params) => {
            let s = trimmed(&params, state);
            CuratorSummary {
                verdicts: s.verdicts.iter().map(|(repo_id, v)| {
                    let (seq, updated_unix, signature, hash) = verdict_merge_key(v);
                    (repo_id.clone(), VerdictSummary { seq, updated_unix, signature, hash })
                }).collect(),
                blocklist: s.blocklist.iter().map(|(k, b)| {
                    let (seq, created_unix, signature, hash) = hash_block_merge_key(b);
                    (k.clone(), RecordSummary { seq, created_unix, signature, hash })
                }).collect(),
                tombstones: s.tombstones.iter().map(|(k, t)| {
                    let (seq, created_unix, signature, hash) = curator_tombstone_merge_key(t);
                    (k.clone(), RecordSummary { seq, created_unix, signature, hash })
                }).collect(),
            }
        }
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
        blocklist: BTreeMap::new(),
        tombstones: BTreeMap::new(),
    };
    let ours = trimmed(&params, state);
    for (repo_id, v) in ours.verdicts {
        let needed = match peer.verdicts.get(&repo_id) {
            None => true,
            Some(p) => verdict_merge_key(&v)
                > (p.seq, p.updated_unix, p.signature.clone(), p.hash.clone()),
        };
        if needed {
            delta.verdicts.insert(repo_id, v);
        }
    }
    for (hash, b) in ours.blocklist {
        let needed = match peer.blocklist.get(&hash) {
            None => true,
            Some(p) => hash_block_merge_key(&b)
                > (p.seq, p.created_unix, p.signature.clone(), p.hash.clone()),
        };
        if needed {
            delta.blocklist.insert(hash, b);
        }
    }
    for (key, t) in ours.tombstones {
        let needed = match peer.tombstones.get(&key) {
            None => true,
            Some(p) => curator_tombstone_merge_key(&t)
                > (p.seq, p.created_unix, p.signature.clone(), p.hash.clone()),
        };
        if needed {
            delta.tombstones.insert(key, t);
        }
    }
    if delta.verdicts.is_empty() && delta.blocklist.is_empty() && delta.tombstones.is_empty() {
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
            blocklist: BTreeMap::new(),
            tombstones: BTreeMap::new(),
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

    #[test]
    fn blocklist_tombstone_removal_and_seq() {
        let id = Identity::generate();
        let params = CuratorParams::from_identity(&id).to_bytes();
        let hash = sha256_hex(b"evil-file");
        let manifest_hash = sha256_hex(b"rev1");
        let mut state = CuratorState {
            curator_id: id.owner_id.clone(), public_key: id.public_key.clone(),
            verdicts: BTreeMap::new(), blocklist: BTreeMap::new(), tombstones: BTreeMap::new(),
        };
        state.verdicts.insert("o/a".into(),
            sign_verdict_seq(&id, "o/a", "feature", "great", 10, 1));
        let block = sign_hash_block(&id, &hash, "malware", 10, 1, true);
        state.blocklist.insert(hash.clone(), block);
        let tomb = sign_curator_tombstone(&id, "o/bad", &manifest_hash, "legal", 10, 1, true);
        state.tombstones.insert(tomb.key(), tomb);
        let bytes = encode_state(&state);
        assert!(validate_state_bytes(&params, &bytes));
        assert_eq!(update_state_bytes(&params, b"", &bytes), bytes);
        let parsed: CuratorState = serde_json::from_slice(&bytes).unwrap();
        assert!(parsed.is_blocked(&hash));
        assert!(parsed.is_tombstoned("o/bad", &manifest_hash));
        assert!(!parsed.is_tombstoned("o/bad", &sha256_hex(b"rev2")));
        assert_eq!(parsed.verdict_for("o/a").unwrap().action, "feature");
        // Unblock + tombstone-undo at higher seq (older timestamps) win.
        let mut state2 = parsed.clone();
        state2.blocklist.insert(hash.clone(),
            sign_hash_block(&id, &hash, "malware", 5, 2, false));
        let undo = sign_curator_tombstone(&id, "o/bad", &manifest_hash, "legal", 5, 2, false);
        state2.tombstones.insert(undo.key(), undo);
        let merged = update_state_bytes(&params, &bytes, &encode_state(&state2));
        let merged: CuratorState = serde_json::from_slice(&merged).unwrap();
        assert!(!merged.is_blocked(&hash));
        assert!(!merged.is_tombstoned("o/bad", &manifest_hash));
        // Verdict removal: future-dated endorse seq1 cannot beat removal seq2,
        // and the stale endorse cannot resurrect after removal.
        let endorse = state_of(&id, vec![("o/a",
            sign_verdict_seq(&id, "o/a", "endorse", "", u64::MAX / 2, 1))]);
        let removal = state_of(&id, vec![("o/a", sign_verdict_removal(&id, "o/a", 10, 2))]);
        let m1 = update_state_bytes(&params, &endorse, &removal);
        assert_eq!(m1, removal);
        assert_eq!(update_state_bytes(&params, &m1, &endorse), removal);
        let parsed: CuratorState = serde_json::from_slice(&m1).unwrap();
        assert!(parsed.verdict_for("o/a").is_none());
        // Foreign blocklist entry dropped.
        let other = Identity::generate();
        let mut foreign = state.clone();
        let fb = sign_hash_block(&other, &hash, "malware", 99, 99, true);
        // curator_id inside record is other's; key still hash.
        foreign.blocklist.insert(hash.clone(), fb);
        assert!(!validate_state_bytes(&params, &encode_state(&foreign)));
        // Delta carries blocklist/tombstones.
        let peer = state_of(&id, vec![("o/a",
            sign_verdict_seq(&id, "o/a", "feature", "great", 10, 1))]);
        let delta = get_state_delta_bytes(&params, &bytes, &summarize_state_bytes(&params, &peer));
        assert_eq!(update_state_bytes(&params, &peer, &delta), bytes);
    }

    #[test]
    fn merge_trims_to_cap_instead_of_wiping() {
        // G-9 at a small cap (same code path): max-reason endorses
        // overflow; hide + blocklist survive, oldest endorses evicted.
        let id = Identity::generate();
        let params = CuratorParams::from_identity(&id).to_bytes();
        let reason = "x".repeat(MAX_REASON_CHARS);
        let mut verdicts = Vec::new();
        for i in 0..30u64 {
            let repo = format!("o/r{i}");
            verdicts.push((repo.clone(),
                sign_verdict_seq(&id, &repo, "endorse", &reason, i + 1, i + 1)));
        }
        let mut state = CuratorState {
            curator_id: id.owner_id.clone(), public_key: id.public_key.clone(),
            verdicts: verdicts.into_iter().collect(),
            blocklist: BTreeMap::new(), tombstones: BTreeMap::new(),
        };
        state.verdicts.insert("o/bad".into(),
            sign_verdict_seq(&id, "o/bad", "hide", "spam", 1, 1));
        let hash = sha256_hex(b"evil");
        state.blocklist.insert(hash.clone(),
            sign_hash_block(&id, &hash, "malware", 1, 1, true));
        let big = encode_state(&state);
        let cap = 30 * 1024;
        assert!(big.len() > cap);
        let merged = update_state_bytes_capped(&params, b"", &big, cap);
        assert!(!merged.is_empty() && merged.len() <= cap);
        assert!(validate_state_bytes(&params, &merged));
        assert_eq!(update_state_bytes_capped(&params, &merged, &merged, cap), merged);
        let parsed: CuratorState = serde_json::from_slice(&merged).unwrap();
        assert!(parsed.verdicts.len() < 31);
        assert!(parsed.verdict_for("o/bad").is_some()); // hide survives
        assert!(parsed.is_blocked(&hash)); // blocklist survives
        assert!(!parsed.verdicts.contains_key("o/r0")); // oldest endorse evicted
    }

}
