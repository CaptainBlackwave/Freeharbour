//! Freeharbour pointer contract (Freenet 1.0, freenet-stdlib 0.12.4).
//!
//! The stable root pointer: this contract's WASM is meant to (almost) never
//! change, because any change re-keys the contract and strands everyone who
//! pinned the old key. Clients pin *this* key and read the current addresses
//! of everything else (registry shards, curator, social, UI website) from
//! its state, so those contracts can be upgraded/re-keyed freely by
//! publishing a new signed pointer record. Keep this crate minimal.
//!
//! Parameters carry only the owner public key; only owner-signed updates
//! are accepted. State (serde_json bytes) is a [`PointerState`]:
//!
//! * `record` — the highest-sequence signed [`PointerRecord`] seen. Its
//!   signature covers every field, including `sequence` and its
//!   `legacy_addresses` list. Merge is last-writer-wins by
//!   `(sequence, signature, record_hash)`: a replayed lower-sequence record
//!   never replaces a newer one, and equal-sequence forks resolve to the
//!   same winner on every peer.
//! * `legacy` — an append-only union of individually owner-signed
//!   [`LegacyEntry`] values (old contract addresses clients may still hold).
//!   Entries are signed one by one, like curator verdicts, because the
//!   winning record's signature cannot cover legacy addresses unioned in
//!   from a losing record; per-entry signatures keep every unioned address
//!   owner-attested and make unsigned/forged legacy injection impossible.
//!   A record is only eligible to win if every address in its signed
//!   `legacy_addresses` list is present as a signed entry in the merged
//!   state ([`sign_pointer`] always emits those entries).
//!
//! Merge is therefore associative/commutative/idempotent: max record by a
//! total order, union of legacy entries. Forged, unsigned, tampered, or
//! foreign-key records/entries are dropped, never merged. Empty state bytes
//! are the uninitialized state and validate as Valid.
//!
//! Pure byte-level core first (unit-tested natively), thin `#[contract]`
//! wrapper at the bottom.

use freeharbour_common::{canonical, sha256_hex, verify, Identity, SIG_VERSION};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[cfg(feature = "contract")]
use freenet_stdlib::prelude::*;

/// Hard cap on serialized state. A pointer is tiny; keep state << 4 MiB.
/// (256 registry shards + 256 legacy entries fit comfortably inside this.)
pub const MAX_STATE_BYTES: usize = 256 * 1024;
/// Merge inputs larger than the cap are decoded (to this bound) and
/// trimmed instead of sanitizing to empty (G-9).
pub const MAX_MERGE_INPUT_BYTES: usize = 4 * MAX_STATE_BYTES;
pub const MAX_REGISTRY_SHARDS: usize = 1024;
pub const MAX_LEGACY_ADDRESSES: usize = 256;
pub const MAX_ADDRESS_CHARS: usize = 256;
pub const MAX_SHARD_KEY_CHARS: usize = 32;
pub const MAX_VERSION_CHARS: usize = 64;
pub const MAX_NOTE_CHARS: usize = 1024;

/// Domain tags for the two signing payloads, so a signature made for this
/// contract (or for a legacy entry) can never be replayed as another kind
/// of Freeharbour record. Versioned: a future incompatible payload would
/// bump the tag, but this contract is not supposed to change.
const RECORD_DOMAIN: &str = "freeharbour-pointer-v1";
const LEGACY_DOMAIN: &str = "freeharbour-pointer-legacy-v1";

/// Contract parameters: the owner identity allowed to sign updates.
/// Nothing else — the parameter bytes (with the WASM) determine the
/// contract key clients pin, so they must stay this small forever.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PointerParams {
    pub public_key: String,
}

impl PointerParams {
    pub fn from_identity(id: &Identity) -> Self {
        PointerParams { public_key: id.public_key.clone() }
    }
    pub fn to_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(self).expect("serializable")
    }
    fn parse(bytes: &[u8]) -> Option<Self> {
        let p: PointerParams = serde_json::from_slice(bytes).ok()?;
        is_public_key_hex(&p.public_key).then_some(p)
    }
}

/// One owner-signed pointer record: where everything currently lives.
/// `sequence` is a strictly increasing counter chosen by the owner (start
/// at 1); it, not wall-clock time, decides which record wins.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PointerRecord {
    /// Signer; must equal the parameters' public key.
    pub public_key: String,
    pub sequence: u64,
    /// Deployment/version label this pointer describes, e.g. "0.2.0".
    pub version: String,
    /// Registry shard id (e.g. "0".."255") -> registry contract key/address.
    /// String keys, not a fixed shard count, so the shard scheme can change
    /// without changing this contract.
    #[serde(default)]
    pub registry_shards: BTreeMap<String, String>,
    /// Curator contract key/address; empty string means unset.
    #[serde(default)]
    pub curator_address: String,
    /// Social contract key/address, if deployed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub social_address: Option<String>,
    /// UI website key/address; empty string means unset.
    #[serde(default)]
    pub ui_address: String,
    /// Legacy contract addresses known at this sequence, sorted and
    /// deduplicated. Covered by the record signature; the append-only
    /// union across records lives in [`PointerState::legacy`].
    #[serde(default)]
    pub legacy_addresses: Vec<String>,
    /// Human note about this update, e.g. "registry re-keyed for v0.3".
    #[serde(default)]
    pub note: String,
    /// Signature format version (G-17); omitted at 1 so existing signed
    /// records and this contract's pinned key are unaffected.
    #[serde(
        default = "freeharbour_common::default_sig_version",
        skip_serializing_if = "freeharbour_common::is_default_sig_version"
    )]
    pub sig_version: u32,
    /// Hex ed25519 signature over [`PointerRecord::unsigned_bytes`].
    #[serde(default)]
    pub signature: String,
}

impl PointerRecord {
    /// Canonical bytes the record signature covers: every field above
    /// except the signature itself, domain-tagged and bound to the signer.
    pub fn unsigned_bytes(&self) -> Vec<u8> {
        #[derive(Serialize)]
        struct Unsigned<'a> {
            domain: &'a str,
            public_key: &'a str,
            sequence: u64,
            version: &'a str,
            registry_shards: &'a BTreeMap<String, String>,
            curator_address: &'a str,
            social_address: &'a Option<String>,
            ui_address: &'a str,
            legacy_addresses: &'a [String],
            note: &'a str,
            #[serde(skip_serializing_if = "freeharbour_common::is_default_sig_version")]
            sig_version: u32,
        }
        canonical(&Unsigned {
            domain: RECORD_DOMAIN,
            public_key: &self.public_key,
            sequence: self.sequence,
            version: &self.version,
            registry_shards: &self.registry_shards,
            curator_address: &self.curator_address,
            social_address: &self.social_address,
            ui_address: &self.ui_address,
            legacy_addresses: &self.legacy_addresses,
            note: &self.note,
            sig_version: self.sig_version,
        })
    }

    pub fn verify(&self) -> bool {
        self.sig_version == SIG_VERSION
            && !self.signature.is_empty()
            && verify(&self.public_key, &self.unsigned_bytes(), &self.signature)
    }
}

/// One owner-attested legacy address. The signature covers only the
/// (domain, public key, address) triple, so the same entry is produced
/// every time and unioning deduplicates exactly.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct LegacyEntry {
    pub address: String,
    #[serde(
        default = "freeharbour_common::default_sig_version",
        skip_serializing_if = "freeharbour_common::is_default_sig_version"
    )]
    pub sig_version: u32,
    pub signature: String,
}

/// Canonical bytes a legacy-entry signature covers.
pub fn legacy_unsigned_bytes(public_key: &str, address: &str) -> Vec<u8> {
    legacy_unsigned_bytes_v(public_key, address, SIG_VERSION)
}

fn legacy_unsigned_bytes_v(public_key: &str, address: &str, sig_version: u32) -> Vec<u8> {
    #[derive(Serialize)]
    struct Unsigned<'a> {
        domain: &'a str,
        public_key: &'a str,
        address: &'a str,
        #[serde(skip_serializing_if = "freeharbour_common::is_default_sig_version")]
        sig_version: u32,
    }
    canonical(&Unsigned { domain: LEGACY_DOMAIN, public_key, address, sig_version })
}

/// Sign one legacy address for clients (CLI/delegate).
pub fn sign_legacy_entry(id: &Identity, address: &str) -> LegacyEntry {
    LegacyEntry {
        address: address.to_string(),
        sig_version: SIG_VERSION,
        signature: id.sign(&legacy_unsigned_bytes(&id.public_key, address)),
    }
}

/// Contract state: the winning signed record plus the legacy union.
/// `record: None` with legacy entries is a valid legacy-only state;
/// both empty is the uninitialized state (encoded as empty bytes).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PointerState {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub record: Option<PointerRecord>,
    #[serde(default)]
    pub legacy: BTreeSet<LegacyEntry>,
}

impl PointerState {
    /// Effective legacy addresses: the union set plus the winning record's
    /// signed list (the two agree in any state this contract produces),
    /// sorted and deduplicated.
    pub fn legacy_addresses(&self) -> Vec<String> {
        let mut addrs: BTreeSet<&str> = self.legacy.iter().map(|e| e.address.as_str()).collect();
        if let Some(r) = &self.record {
            addrs.extend(r.legacy_addresses.iter().map(|a| a.as_str()));
        }
        addrs.into_iter().map(|a| a.to_string()).collect()
    }

    fn is_empty(&self) -> bool {
        self.record.is_none() && self.legacy.is_empty()
    }
}

/// Fields for a new pointer update; see [`sign_pointer`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PointerUpdate {
    pub sequence: u64,
    pub version: String,
    pub registry_shards: BTreeMap<String, String>,
    pub curator_address: String,
    pub social_address: Option<String>,
    pub ui_address: String,
    /// Legacy addresses to carry; sorted/deduplicated and individually
    /// signed by [`sign_pointer`]. Include every previously known legacy
    /// address — the list is append-only in effect, and dropping one here
    /// does not remove it from peers that already unioned it.
    pub legacy_addresses: Vec<String>,
    pub note: String,
}

/// Build and sign a complete pointer state for `id`, ready to encode and
/// publish as an update/delta. This is the only supported way to mint an
/// update: it guarantees the legacy entries a record needs to be eligible.
pub fn sign_pointer(id: &Identity, update: PointerUpdate) -> PointerState {
    let legacy_addresses: Vec<String> =
        update.legacy_addresses.into_iter().collect::<BTreeSet<_>>().into_iter().collect();
    let legacy = legacy_addresses.iter().map(|a| sign_legacy_entry(id, a)).collect();
    let mut record = PointerRecord {
        public_key: id.public_key.clone(),
        sequence: update.sequence,
        version: update.version,
        registry_shards: update.registry_shards,
        curator_address: update.curator_address,
        social_address: update.social_address,
        ui_address: update.ui_address,
        legacy_addresses,
        note: update.note,
        sig_version: SIG_VERSION,
        signature: String::new(),
    };
    record.signature = id.sign(&record.unsigned_bytes());
    PointerState { record: Some(record), legacy }
}

pub fn encode_state(state: &PointerState) -> Vec<u8> {
    if state.is_empty() {
        Vec::new() // canonical uninitialized state
    } else {
        serde_json::to_vec(state).expect("serializable")
    }
}

/// Parse state bytes without validating signatures or parameters
/// (empty bytes parse as the default/uninitialized state). For clients
/// reading a state they fetched; use [`validate_state_bytes`] to trust it.
pub fn parse_state(state: &[u8]) -> Option<PointerState> {
    if state.is_empty() {
        return Some(PointerState::default());
    }
    if state.len() > MAX_STATE_BYTES {
        return None;
    }
    serde_json::from_slice(state).ok()
}

/// Summary sent to peers: the record merge key plus the legacy address set,
/// enough to decide whether they need our state. Much smaller than state
/// (no shard map, note, or signatures beyond the record's).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PointerSummary {
    pub sequence: u64,
    pub signature: String,
    /// sha256 of the canonical record bytes; catches same-sequence forks.
    pub record_hash: String,
    pub legacy_addresses: BTreeSet<String>,
}

fn is_public_key_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Addresses are contract keys / website keys: opaque strings, but never
/// whitespace- or control-bearing, and size-capped.
fn valid_address(s: &str, allow_empty: bool) -> bool {
    (allow_empty || !s.is_empty())
        && s.chars().count() <= MAX_ADDRESS_CHARS
        && !s.chars().any(|c| c.is_whitespace() || c.is_control())
}

fn record_valid(params: &PointerParams, r: &PointerRecord) -> bool {
    r.public_key == params.public_key
        && !r.version.is_empty()
        && r.version.chars().count() <= MAX_VERSION_CHARS
        && !r.version.chars().any(|c| c.is_whitespace() || c.is_control())
        && r.registry_shards.len() <= MAX_REGISTRY_SHARDS
        && r.registry_shards.iter().all(|(shard, addr)| {
            !shard.is_empty()
                && shard.chars().count() <= MAX_SHARD_KEY_CHARS
                && !shard.chars().any(|c| c.is_whitespace() || c.is_control())
                && valid_address(addr, false)
        })
        && valid_address(&r.curator_address, true)
        && r.social_address.as_deref().map_or(true, |a| valid_address(a, false))
        && valid_address(&r.ui_address, true)
        && r.legacy_addresses.len() <= MAX_LEGACY_ADDRESSES
        && r.legacy_addresses.iter().all(|a| valid_address(a, false))
        // Canonical form: sorted and deduplicated, as sign_pointer emits.
        && r.legacy_addresses.windows(2).all(|w| w[0] < w[1])
        && r.note.chars().count() <= MAX_NOTE_CHARS
        && !r.note.chars().any(|c| c.is_control())
        && r.verify()
}

fn legacy_entry_valid(params: &PointerParams, e: &LegacyEntry) -> bool {
    valid_address(&e.address, false)
        && e.sig_version == SIG_VERSION
        && !e.signature.is_empty()
        && verify(
            &params.public_key,
            &legacy_unsigned_bytes_v(&params.public_key, &e.address, e.sig_version),
            &e.signature,
        )
}

/// Total order for records: highest sequence wins; signature then record
/// hash break equal-sequence forks deterministically.
fn merge_key(r: &PointerRecord) -> (u64, String, String) {
    (r.sequence, r.signature.clone(), sha256_hex(&canonical(r)))
}

/// State with every invalid or foreign component dropped: a record that
/// fails validation, and legacy entries that fail validation (keeping the
/// smallest signature per address, so duplicates cannot bloat state).
/// The record's legacy-subset eligibility is checked by the caller against
/// the merged legacy union, not here.
fn sanitize(params: &PointerParams, state: &[u8]) -> PointerState {
    let mut out = PointerState::default();
    let parsed = if state.is_empty() {
        Some(PointerState::default())
    } else if state.len() <= MAX_MERGE_INPUT_BYTES {
        serde_json::from_slice(state).ok()
    } else {
        None
    };
    if let Some(s) = parsed {
        let mut by_address: BTreeMap<String, String> = BTreeMap::new();
        for e in s.legacy {
            if legacy_entry_valid(params, &e) {
                by_address
                    .entry(e.address)
                    .and_modify(|sig| {
                        if e.signature < *sig {
                            *sig = e.signature.clone();
                        }
                    })
                    .or_insert(e.signature);
            }
        }
        out.legacy = by_address
            .into_iter()
            .take(MAX_LEGACY_ADDRESSES)
            .map(|(address, signature)| LegacyEntry { address, sig_version: SIG_VERSION, signature })
            .collect();
        out.record = s.record.filter(|r| record_valid(params, r));
    }
    out
}

/// Deterministic trim-to-cap (G-9): evict legacy entries the record does
/// not reference (largest address first); if the signed record alone
/// still overflows it cannot be partially trimmed without breaking its
/// signature, so it is dropped and legacy entries are evicted largest
/// first. Never emits over-cap state.
fn trim_to_cap(mut state: PointerState) -> PointerState {
    if encode_state(&state).len() <= MAX_STATE_BYTES {
        return state;
    }
    let referenced: BTreeSet<String> = state.record.as_ref()
        .map(|r| r.legacy_addresses.iter().cloned().collect())
        .unwrap_or_default();
    let mut unreferenced: Vec<LegacyEntry> = state.legacy.iter()
        .filter(|e| !referenced.contains(&e.address)).cloned().collect();
    unreferenced.sort_by(|a, b| b.address.cmp(&a.address));
    for e in unreferenced {
        if encode_state(&state).len() <= MAX_STATE_BYTES { break; }
        state.legacy.remove(&e);
    }
    if encode_state(&state).len() > MAX_STATE_BYTES {
        state.record = None;
    }
    while encode_state(&state).len() > MAX_STATE_BYTES {
        match state.legacy.iter().max_by(|a, b| a.address.cmp(&b.address)).cloned() {
            Some(e) => { state.legacy.remove(&e); }
            None => break,
        }
    }
    state
}

/// Drop the record if its signed legacy list is not covered by the legacy
/// entries present, yielding a state that validates as-is.
fn canonicalize(mut state: PointerState) -> PointerState {
    if let Some(r) = &state.record {
        let covered: BTreeSet<&str> = state.legacy.iter().map(|e| e.address.as_str()).collect();
        if !r.legacy_addresses.iter().all(|a| covered.contains(a.as_str())) {
            state.record = None;
        }
    }
    trim_to_cap(state)
}

pub fn validate_state_bytes(params: &[u8], state: &[u8]) -> bool {
    let Some(params) = PointerParams::parse(params) else { return false };
    if state.is_empty() {
        return true; // uninitialized
    }
    let Some(s) = parse_state(state) else { return false };
    s.legacy.len() <= MAX_LEGACY_ADDRESSES
        && s.legacy.iter().all(|e| legacy_entry_valid(&params, e))
        && match &s.record {
            None => true,
            Some(r) => {
                record_valid(&params, r)
                    && r.legacy_addresses
                        .iter()
                        .all(|a| s.legacy.iter().any(|e| &e.address == a))
            }
        }
}

/// Merge `delta` (a full [`PointerState`], or empty) into `state`: the
/// highest-sequence valid owner-signed record wins all current fields, and
/// legacy entries union. Invalid, unsigned, tampered, foreign, or
/// lower-sequence records never replace the current record; invalid legacy
/// entries are dropped. The result always validates for these params.
pub fn update_state_bytes(params: &[u8], state: &[u8], delta: &[u8]) -> Vec<u8> {
    let Some(params) = PointerParams::parse(params) else { return Vec::new() };
    let cur = sanitize(&params, state);
    let inc = sanitize(&params, delta);

    // Legacy union first: a record is eligible if the union covers its
    // signed legacy list, even if the entries arrived in the other state.
    let mut by_address: BTreeMap<String, String> = BTreeMap::new();
    for e in cur.legacy.into_iter().chain(inc.legacy) {
        by_address
            .entry(e.address)
            .and_modify(|sig| {
                if e.signature < *sig {
                    *sig = e.signature.clone();
                }
            })
            .or_insert(e.signature);
    }
    let legacy: BTreeSet<LegacyEntry> = by_address
        .into_iter()
        .take(MAX_LEGACY_ADDRESSES)
        .map(|(address, signature)| LegacyEntry { address, sig_version: SIG_VERSION, signature })
        .collect();
    let covered: BTreeSet<&str> = legacy.iter().map(|e| e.address.as_str()).collect();
    let eligible = |r: &PointerRecord| {
        r.legacy_addresses.iter().all(|a| covered.contains(a.as_str()))
    };
    let record = [cur.record, inc.record]
        .into_iter()
        .flatten()
        .filter(eligible)
        .max_by_key(merge_key);
    encode_state(&trim_to_cap(PointerState { record, legacy }))
}

pub fn summarize_state_bytes(params: &[u8], state: &[u8]) -> Vec<u8> {
    let summary = match PointerParams::parse(params) {
        Some(params) => {
            let s = canonicalize(sanitize(&params, state));
            let (sequence, signature, record_hash) = match &s.record {
                Some(r) => merge_key(r),
                None => (0, String::new(), String::new()),
            };
            PointerSummary {
                sequence,
                signature,
                record_hash,
                legacy_addresses: s.legacy.iter().map(|e| e.address.clone()).collect(),
            }
        }
        None => PointerSummary::default(),
    };
    serde_json::to_vec(&summary).expect("serializable")
}

/// Delta for a peer holding `summary`: our full state if our record would
/// win their merge or our legacy set has addresses they lack, empty bytes
/// if they are up to date or ahead with a superset legacy list.
pub fn get_state_delta_bytes(params: &[u8], state: &[u8], summary: &[u8]) -> Vec<u8> {
    let Some(params) = PointerParams::parse(params) else { return Vec::new() };
    let s = canonicalize(sanitize(&params, state));
    if s.is_empty() {
        return Vec::new();
    }
    let peer: PointerSummary = serde_json::from_slice(summary).unwrap_or_default();
    let our_key = match &s.record {
        Some(r) => merge_key(r),
        None => (0, String::new(), String::new()),
    };
    let legacy_needed =
        s.legacy.iter().any(|e| !peer.legacy_addresses.contains(&e.address));
    if our_key > (peer.sequence, peer.signature, peer.record_hash) || legacy_needed {
        encode_state(&s)
    } else {
        Vec::new()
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

    fn update(sequence: u64, legacy: &[&str]) -> PointerUpdate {
        PointerUpdate {
            sequence,
            version: format!("0.{sequence}.0"),
            registry_shards: [
                ("0".to_string(), format!("registry-shard-0-v{sequence}")),
                ("1".to_string(), format!("registry-shard-1-v{sequence}")),
            ]
            .into_iter()
            .collect(),
            curator_address: format!("curator-v{sequence}"),
            social_address: Some(format!("social-v{sequence}")),
            ui_address: format!("ui-v{sequence}"),
            legacy_addresses: legacy.iter().map(|a| a.to_string()).collect(),
            note: format!("update {sequence}"),
        }
    }

    fn fixture() -> (Identity, Vec<u8>, Vec<u8>, Vec<u8>) {
        let id = Identity::generate();
        let params = PointerParams::from_identity(&id).to_bytes();
        let s1 = encode_state(&sign_pointer(&id, update(1, &["legacy-a"])));
        let s2 = encode_state(&sign_pointer(&id, update(2, &["legacy-a", "legacy-b"])));
        (id, params, s1, s2)
    }

    #[test]
    fn empty_state_validates_and_adopts_delta() {
        let (_id, params, s1, _s2) = fixture();
        assert!(validate_state_bytes(&params, b""));
        assert_eq!(update_state_bytes(&params, b"", b""), b"");
        assert_eq!(update_state_bytes(&params, b"", &s1), s1);
        assert!(validate_state_bytes(&params, &s1));
        // Garbage params never validate, even with empty state.
        assert!(!validate_state_bytes(b"{}", b""));
        assert!(!validate_state_bytes(b"not json", &s1));
    }

    #[test]
    fn merge_idempotent_and_commutative() {
        let (id, params, s1, s2) = fixture();
        let s3 = encode_state(&sign_pointer(&id, update(3, &["legacy-c"])));
        assert_eq!(update_state_bytes(&params, &s2, &s2), s2);
        assert_eq!(update_state_bytes(&params, &s1, &s1), s1);
        let ab = update_state_bytes(&params, &s1, &s2);
        let ba = update_state_bytes(&params, &s2, &s1);
        assert_eq!(ab, ba);
        assert_eq!(ab, s2); // higher sequence wins either order
        // Re-merging the result with either input changes nothing.
        assert_eq!(update_state_bytes(&params, &ab, &s1), ab);
        assert_eq!(update_state_bytes(&params, &ab, &s2), ab);
        // Associative: grouping of three states does not matter.
        let left = update_state_bytes(&params, &update_state_bytes(&params, &s1, &s2), &s3);
        let right = update_state_bytes(&params, &s1, &update_state_bytes(&params, &s2, &s3));
        assert_eq!(left, right);
        assert!(validate_state_bytes(&params, &left));
    }

    #[test]
    fn higher_sequence_wins_and_replay_rejected() {
        let (_id, params, s1, s2) = fixture();
        // Replaying the older record over the newer state changes nothing.
        assert_eq!(update_state_bytes(&params, &s2, &s1), s2);
        let merged = parse_state(&update_state_bytes(&params, &s1, &s2)).unwrap();
        let record = merged.record.unwrap();
        assert_eq!(record.sequence, 2);
        assert_eq!(record.version, "0.2.0");
        assert_eq!(record.registry_shards["0"], "registry-shard-0-v2");
        assert_eq!(record.curator_address, "curator-v2");
        assert_eq!(record.social_address.as_deref(), Some("social-v2"));
        assert_eq!(record.ui_address, "ui-v2");
    }

    #[test]
    fn legacy_addresses_union_across_records() {
        let (id, params, _s1, _s2) = fixture();
        // Forked owner updates: seq 2 knows legacy-b, seq 3 (from a stale
        // device) only knows legacy-c. The winner's fields come from seq 3,
        // but no legacy address is lost.
        let s2 = encode_state(&sign_pointer(&id, update(2, &["legacy-a", "legacy-b"])));
        let s3 = encode_state(&sign_pointer(&id, update(3, &["legacy-a", "legacy-c"])));
        for merged in [
            update_state_bytes(&params, &s2, &s3),
            update_state_bytes(&params, &s3, &s2),
        ] {
            assert!(validate_state_bytes(&params, &merged));
            let state = parse_state(&merged).unwrap();
            assert_eq!(state.record.as_ref().unwrap().sequence, 3);
            assert_eq!(state.legacy_addresses(), ["legacy-a", "legacy-b", "legacy-c"]);
            // Union result is a fixed point under re-merge with either side.
            assert_eq!(update_state_bytes(&params, &merged, &s2), merged);
            assert_eq!(update_state_bytes(&params, &merged, &s3), merged);
        }
        // A legacy-only delta (no record) unions without touching the record.
        let legacy_only = encode_state(&PointerState {
            record: None,
            legacy: [sign_legacy_entry(&id, "legacy-z")].into_iter().collect(),
        });
        assert!(validate_state_bytes(&params, &legacy_only));
        let merged = parse_state(&update_state_bytes(&params, &s3, &legacy_only)).unwrap();
        assert_eq!(merged.record.as_ref().unwrap().sequence, 3);
        assert!(merged.legacy_addresses().contains(&"legacy-z".to_string()));
    }

    #[test]
    fn tampered_unsigned_and_foreign_rejected() {
        let (id, params, s1, _s2) = fixture();

        // Tampered field: signature no longer covers the record.
        let mut bad = sign_pointer(&id, update(9, &["legacy-a"]));
        bad.record.as_mut().unwrap().ui_address = "attacker-ui".into();
        let bad = encode_state(&bad);
        assert!(!validate_state_bytes(&params, &bad));
        assert_eq!(update_state_bytes(&params, &s1, &bad), s1);

        // Tampered sequence (replay/forgery by bumping seq) also fails.
        let mut bad = sign_pointer(&id, update(1, &["legacy-a"]));
        bad.record.as_mut().unwrap().sequence = 999;
        assert!(!validate_state_bytes(&params, &encode_state(&bad)));

        // Unsigned record, however high its sequence, is dropped.
        let mut unsigned = sign_pointer(&id, update(9, &["legacy-a"]));
        unsigned.record.as_mut().unwrap().signature = String::new();
        let unsigned = encode_state(&unsigned);
        assert!(!validate_state_bytes(&params, &unsigned));
        assert_eq!(update_state_bytes(&params, &s1, &unsigned), s1);

        // Another key's perfectly signed record is foreign here.
        let other = Identity::generate();
        let foreign = encode_state(&sign_pointer(&other, update(99, &["legacy-a"])));
        assert!(!validate_state_bytes(&params, &foreign));
        assert_eq!(update_state_bytes(&params, &s1, &foreign), s1);

        // Forged legacy entry (signed by the foreign key, or tampered
        // address) neither validates nor unions in.
        let mut forged = parse_state(&s1).unwrap();
        forged.legacy.insert(sign_legacy_entry(&other, "attacker-legacy"));
        assert!(!validate_state_bytes(&params, &encode_state(&forged)));
        let merged = parse_state(&update_state_bytes(&params, &s1, &encode_state(&forged)))
            .unwrap();
        assert!(!merged.legacy_addresses().contains(&"attacker-legacy".to_string()));

        let mut tampered = sign_legacy_entry(&id, "legacy-a");
        tampered.address = "attacker-legacy".into();
        let tampered = encode_state(&PointerState {
            record: None,
            legacy: [tampered].into_iter().collect(),
        });
        assert!(!validate_state_bytes(&params, &tampered));
        assert_eq!(update_state_bytes(&params, &s1, &tampered), s1);

        // A record whose signed legacy list lacks signed entries is not
        // eligible to win, even at a higher sequence.
        let mut stripped = sign_pointer(&id, update(9, &["legacy-a", "legacy-b"]));
        stripped.legacy.clear();
        let stripped = encode_state(&stripped);
        assert!(!validate_state_bytes(&params, &stripped));
        assert_eq!(update_state_bytes(&params, &s1, &stripped), s1);
    }

    #[test]
    fn equal_sequence_fork_resolves_deterministically() {
        let (id, params, _s1, _s2) = fixture();
        let mut a = update(5, &["legacy-a"]);
        a.note = "fork a".into();
        let mut b = update(5, &["legacy-b"]);
        b.note = "fork b".into();
        let sa = encode_state(&sign_pointer(&id, a));
        let sb = encode_state(&sign_pointer(&id, b));
        let ab = update_state_bytes(&params, &sa, &sb);
        assert_eq!(ab, update_state_bytes(&params, &sb, &sa));
        assert!(validate_state_bytes(&params, &ab));
        // Whichever fork wins, both legacy addresses survive.
        assert_eq!(
            parse_state(&ab).unwrap().legacy_addresses(),
            ["legacy-a", "legacy-b"]
        );
    }

    #[test]
    fn delta_roundtrip_and_empty_when_current() {
        let (id, params, s1, s2) = fixture();
        // Peer at seq 1, we hold seq 2: delta brings peer to seq 2.
        let delta = get_state_delta_bytes(&params, &s2, &summarize_state_bytes(&params, &s1));
        assert!(!delta.is_empty());
        assert_eq!(update_state_bytes(&params, &s1, &delta), s2);
        // Peer already current: negligible (empty) delta.
        assert!(get_state_delta_bytes(&params, &s2, &summarize_state_bytes(&params, &s2)).is_empty());
        // Peer ahead of us, legacy superset: empty delta.
        assert!(get_state_delta_bytes(&params, &s1, &summarize_state_bytes(&params, &s2)).is_empty());
        // Peer with nothing: full state.
        let delta = get_state_delta_bytes(&params, &s1, &summarize_state_bytes(&params, b""));
        assert_eq!(update_state_bytes(&params, b"", &delta), s1);
        // Peer ahead on sequence but missing a legacy address we hold:
        // delta carries it, and merging keeps their record.
        let ours = encode_state(&sign_pointer(&id, update(1, &["legacy-a", "legacy-z"])));
        let delta = get_state_delta_bytes(&params, &ours, &summarize_state_bytes(&params, &s2));
        assert!(!delta.is_empty());
        let merged = parse_state(&update_state_bytes(&params, &s2, &delta)).unwrap();
        assert_eq!(merged.record.as_ref().unwrap().sequence, 2);
        assert!(merged.legacy_addresses().contains(&"legacy-z".to_string()));
    }

    #[test]
    fn oversized_record_trims_instead_of_wiping() {
        // G-9: a record with 1024 max-length shard addresses overflows
        // the cap; merge must emit valid under-cap state (legacy kept,
        // oversized signed record dropped), never over-cap bytes.
        let id = Identity::generate();
        let params = PointerParams::from_identity(&id).to_bytes();
        let mut u = update(1, &["legacy-a"]);
        u.registry_shards = (0..MAX_REGISTRY_SHARDS)
            .map(|i| (i.to_string(), format!("{}-{i}", "a".repeat(250))))
            .collect();
        let big = encode_state(&sign_pointer(&id, u));
        assert!(big.len() > MAX_STATE_BYTES);
        assert!(!validate_state_bytes(&params, &big));
        let merged = update_state_bytes(&params, b"", &big);
        assert!(!merged.is_empty() && merged.len() <= MAX_STATE_BYTES);
        assert!(validate_state_bytes(&params, &merged));
        let state = parse_state(&merged).unwrap();
        assert!(state.legacy_addresses().contains(&"legacy-a".to_string()));
        // sig_version slot: omitted at v1 in record + legacy JSON.
        let (_id, _p, s1, _s2) = fixture();
        assert!(!String::from_utf8_lossy(&s1).contains("sig_version"));
    }
}
