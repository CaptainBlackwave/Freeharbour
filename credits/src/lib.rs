//! HARBOUR credits — earned-first signed credits for Freeharbour.
//!
//! Design (see `full-plan-dec-28.md`, Token section):
//! - **No sale / no ICO.** HARBOUR is earned, not sold, at launch: seeders and
//!   pinners earn it for verified storage + bandwidth; it is spent on pinning
//!   fees, gateway Pro, featured listings and bounties. Nothing in this crate
//!   sells, prices, or markets the token.
//! - V1 is signed credits inside a Freenet-style contract: no chain, no fees.
//!   Tokenizing/bridging is a later, counsel-gated step, out of scope here.
//!
//! ## Ledger model
//!
//! [`LedgerState`] is mergeable contract-style state: a set of signed records
//! keyed by record id (`sha256(canonical(record))`). Merge is set union
//! (re-keyed by recomputed id), so it is associative, commutative and
//! idempotent. Balances are *derived*, never stored: [`LedgerState::derive`]
//! replays records in deterministic order (ascending record-id hash) and the
//! first valid record wins; anything invalid at replay (bad signature,
//! replayed nonce/challenge, insufficient balance, supply cap) is rejected
//! deterministically, identically on every peer that has seen the same set.
//!
//! Replay is a fixpoint: passes over the hash-sorted records repeat until no
//! record newly applies. Hash order alone would reject a transfer that sorts
//! before the earn record funding it; the fixpoint lets causally-funded
//! records apply while keeping the outcome a pure function of the record set.
//! Among records competing for the same funds/nonce/challenge, the first one
//! that is valid in hash order wins.
//!
//! ## Record types
//!
//! - [`EarnClaim`] — the only mint. A seeder claims a reward for pinning
//!   `bytes` of a repo for `duration_secs` plus `bytes_served` of bandwidth.
//!   The reward is computed by the published [`earn_reward_micro`] rate
//!   function, never taken on trust from the record. A claim signed only by
//!   the seeder would be self-minting, so a claim must also carry an
//!   attestation signature from a *verifier* (who checked the storage /
//!   bandwidth proof behind `challenge_hash`), and derivation only honours
//!   verifiers in [`LedgerParams::trusted_verifiers`]. Trusted verifiers live
//!   in contract parameters, not in mergeable state, so nobody can merge
//!   themselves into the trusted set. Each `(seeder, challenge_hash)` pair
//!   can mint at most once.
//! - [`Transfer`] — signed move between accounts; replay-protected by a
//!   per-sender nonce.
//! - [`PinningSpend`] — signed pinning order; price from the published
//!   [`pinning_price_micro`] rate function. Spends are **burned** (the sink
//!   that offsets earn-minting; seeders who serve the order earn separately).
//!   Transfers and spends share one per-account debit-nonce space.
//!
//! ## Supply
//!
//! Hard cap [`MAX_SUPPLY_MICRO`]. Earn-minting is capped at
//! [`EARN_SUPPLY_CAP_MICRO`] of *outstanding* supply (minted minus burned),
//! reserving up to [`TEAM_ALLOCATION_CAP_BPS`] for a team allocation with
//! linear vesting ([`team_allocation_micro`], [`vested_micro`]). This crate
//! defines the schedule as pure functions; actually minting a team allocation
//! is a genesis/governance act, deliberately not a record type here.
//!
//! All amounts are integer micro-HARBOUR (1 HARBOUR = 1_000_000 micro) and
//! all rate math is deterministic integer math (i128 intermediates, floor
//! division). No floats, no clocks, no randomness in derivation.

use freeharbour_common::{canonical, sha256_hex, verify, Identity};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

// ---------------------------------------------------------------- constants

/// Micro-HARBOUR per HARBOUR.
pub const MICRO_PER_HARBOUR: i64 = 1_000_000;
/// Hard supply cap: 100,000,000 HARBOUR, in micro.
pub const MAX_SUPPLY_MICRO: i64 = 100_000_000 * MICRO_PER_HARBOUR;
/// Team allocation cap in basis points of max supply (1_000 bps = 10%).
pub const TEAM_ALLOCATION_CAP_BPS: u32 = 1_000;
/// Largest team allocation the cap allows, in micro.
pub const MAX_TEAM_ALLOCATION_MICRO: i64 =
    MAX_SUPPLY_MICRO / 10_000 * TEAM_ALLOCATION_CAP_BPS as i64;
/// Outstanding supply earn-minting may reach; the remainder of the cap is
/// reserved for the (capped) team allocation, so earn + team <= max supply.
pub const EARN_SUPPLY_CAP_MICRO: i64 = MAX_SUPPLY_MICRO - MAX_TEAM_ALLOCATION_MICRO;

/// Decimal gigabyte, as used by the rate functions.
pub const GB_BYTES: u64 = 1_000_000_000;
/// A "month" for rate purposes: 30 days, in seconds.
pub const MONTH_SECS: u64 = 30 * 24 * 3600;
/// Earn rate: HARBOUR per GB-month pinned (storage component).
pub const EARN_STORAGE_HARBOUR_PER_GB_MONTH: i64 = 10;
/// Earn rate: HARBOUR per GB served (bandwidth bonus).
pub const EARN_BANDWIDTH_HARBOUR_PER_GB: i64 = 1;
/// Spend rate: HARBOUR per GB-month of pinning ordered. Above the storage
/// earn rate; the spread (minus bandwidth bonuses) is burned.
pub const PINNING_PRICE_HARBOUR_PER_GB_MONTH: i64 = 15;

/// Per-claim bounds, so a single proof cannot mint an absurd amount and rate
/// math stays far inside i128. Larger pinning is claimed in multiple proofs.
pub const MAX_CLAIM_BYTES: u64 = 100_000 * GB_BYTES; // 100 TB
pub const MAX_CLAIM_DURATION_SECS: u64 = 92 * 24 * 3600; // ~one quarter
pub const MAX_CLAIM_BYTES_SERVED: u64 = 1_000_000 * GB_BYTES; // 1 PB
/// Largest pinning order: 10,000 GB-months (input is milli-GB-months).
pub const MAX_PINNING_GB_MONTHS_MILLI: u64 = 10_000_000;
pub const MAX_MEMO_BYTES: usize = 280;
pub const MAX_REPO_ID_BYTES: usize = 256;

// ------------------------------------------------------------ rate functions

/// Reward for a pinning proof, in micro-HARBOUR:
/// `bytes * duration` storage at [`EARN_STORAGE_HARBOUR_PER_GB_MONTH`] per
/// GB-month, plus `bytes_served` at [`EARN_BANDWIDTH_HARBOUR_PER_GB`] per GB.
/// Deterministic integer math, floor division. Returns 0 for out-of-bounds
/// inputs (such claims are invalid; see [`EarnClaim::validate`]).
pub fn earn_reward_micro(bytes: u64, duration_secs: u64, bytes_served: u64) -> i64 {
    if bytes > MAX_CLAIM_BYTES
        || duration_secs > MAX_CLAIM_DURATION_SECS
        || bytes_served > MAX_CLAIM_BYTES_SERVED
    {
        return 0;
    }
    let storage = bytes as i128
        * duration_secs as i128
        * (EARN_STORAGE_HARBOUR_PER_GB_MONTH * MICRO_PER_HARBOUR) as i128
        / (GB_BYTES as i128 * MONTH_SECS as i128);
    let bandwidth = bytes_served as i128
        * (EARN_BANDWIDTH_HARBOUR_PER_GB * MICRO_PER_HARBOUR) as i128
        / GB_BYTES as i128;
    i64::try_from(storage + bandwidth).unwrap_or(i64::MAX)
}

/// Price of a pinning order, in micro-HARBOUR. Input is milli-GB-months
/// (1_000 = 1 GB-month) so fractional orders price exactly. Returns 0 for
/// out-of-bounds inputs (such orders are invalid).
pub fn pinning_price_micro(gb_months_milli: u64) -> i64 {
    if gb_months_milli > MAX_PINNING_GB_MONTHS_MILLI {
        return 0;
    }
    let price = gb_months_milli as i128
        * (PINNING_PRICE_HARBOUR_PER_GB_MONTH * MICRO_PER_HARBOUR) as i128
        / 1_000;
    i64::try_from(price).unwrap_or(i64::MAX)
}

// ------------------------------------------------- team allocation / vesting

/// Team allocation for a requested share of max supply, clamped to the
/// [`TEAM_ALLOCATION_CAP_BPS`] cap. Pure function of the request.
pub fn team_allocation_micro(requested_bps: u32) -> i64 {
    let bps = requested_bps.min(TEAM_ALLOCATION_CAP_BPS) as i128;
    (MAX_SUPPLY_MICRO as i128 * bps / 10_000) as i64
}

/// Vested amount of `allocation_micro` at `now_unix` under linear vesting:
/// nothing before `start_unix + cliff_secs`; at/after the cliff, the linear
/// share for elapsed time since `start_unix` (so the cliff unlocks the
/// accrued share at once, the usual shape); the full allocation at/after
/// `start_unix + duration_secs`. Monotonic non-decreasing in `now_unix`.
/// A cliff longer than the duration is treated as the duration.
pub fn vested_micro(
    allocation_micro: i64,
    start_unix: u64,
    cliff_secs: u64,
    duration_secs: u64,
    now_unix: u64,
) -> i64 {
    if allocation_micro <= 0 || duration_secs == 0 {
        return if duration_secs == 0 && now_unix >= start_unix {
            allocation_micro.max(0)
        } else {
            0
        };
    }
    let cliff = cliff_secs.min(duration_secs);
    if now_unix < start_unix.saturating_add(cliff) {
        return 0;
    }
    let elapsed = now_unix.saturating_sub(start_unix).min(duration_secs);
    (allocation_micro as i128 * elapsed as i128 / duration_secs as i128) as i64
}

/// A team vesting schedule. Pure data + pure functions; minting against it is
/// a governance act outside this crate.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TeamVesting {
    pub beneficiary: String,
    pub allocation_micro: i64,
    pub start_unix: u64,
    pub cliff_secs: u64,
    pub duration_secs: u64,
}
impl TeamVesting {
    /// Valid iff the allocation is positive and within the team cap.
    pub fn is_valid(&self) -> bool {
        self.allocation_micro > 0 && self.allocation_micro <= MAX_TEAM_ALLOCATION_MICRO
    }
    pub fn vested_at(&self, now_unix: u64) -> i64 {
        vested_micro(
            self.allocation_micro,
            self.start_unix,
            self.cliff_secs,
            self.duration_secs,
            now_unix,
        )
    }
    pub fn unvested_at(&self, now_unix: u64) -> i64 {
        self.allocation_micro - self.vested_at(now_unix)
    }
}

// ------------------------------------------------------------------- helpers

fn decode_hex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    let b = s.as_bytes();
    let val = |c: u8| -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity(s.len() / 2);
    for pair in b.chunks(2) {
        out.push((val(pair[0])? << 4) | val(pair[1])?);
    }
    Some(out)
}

/// owner_id is `sha256(pubkey)[..16]` hex (see freeharbour-common). A record
/// must prove its claimed account id actually belongs to its signing key,
/// otherwise anyone could sign debits "from" someone else's account.
fn owner_id_matches(owner_id: &str, public_key_hex: &str) -> bool {
    match decode_hex(public_key_hex) {
        Some(pk) if pk.len() == 32 => &sha256_hex(&pk)[..16] == owner_id,
        _ => false,
    }
}

fn is_owner_id(s: &str) -> bool {
    s.len() == 16 && s.bytes().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
}

fn is_challenge_hash(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
}

fn valid_repo_id(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_REPO_ID_BYTES && !s.bytes().any(|c| c.is_ascii_whitespace())
}

// -------------------------------------------------------------------- errors

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CreditError {
    BadSignature,
    OwnerKeyMismatch,
    InvalidAmount,
    InvalidRepoId,
    InvalidMemo,
    InvalidChallengeHash,
    ClaimOutOfBounds,
    RewardMismatch,
    PriceMismatch,
    SelfTransfer,
    SelfAttestation,
    UntrustedVerifier,
}

/// Why a record did not apply during derivation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RejectReason {
    BadSignature,
    InvalidRecord,
    UntrustedVerifier,
    ReplayNonce,
    ReplayChallenge,
    InsufficientBalance,
    SupplyCapExceeded,
    Overflow,
}

// ------------------------------------------------------------------- records

/// Signed transfer of `amount_micro` from `from` to `to`.
/// `nonce` is the sender's debit nonce (shared with [`PinningSpend`]);
/// each `(from, nonce)` pair can apply at most once.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Transfer {
    pub v: u32,
    pub from: String,
    pub from_public_key: String,
    pub to: String,
    pub amount_micro: i64,
    pub nonce: u64,
    #[serde(default)]
    pub memo: String,
    #[serde(default)]
    pub signature: String,
}
impl Transfer {
    pub fn new_signed(id: &Identity, to: &str, amount_micro: i64, nonce: u64, memo: &str) -> Self {
        let mut t = Transfer {
            v: 1,
            from: id.owner_id.clone(),
            from_public_key: id.public_key.clone(),
            to: to.to_string(),
            amount_micro,
            nonce,
            memo: memo.to_string(),
            signature: String::new(),
        };
        t.signature = id.sign(&t.unsigned_bytes());
        t
    }
    pub fn unsigned_bytes(&self) -> Vec<u8> {
        let mut t = self.clone();
        t.signature = String::new();
        let mut msg = b"freeharbour-credits/transfer/v1\n".to_vec();
        msg.extend(canonical(&t));
        msg
    }
    /// Id of this record as a [`LedgerRecord`].
    pub fn id(&self) -> String { LedgerRecord::Transfer(self.clone()).id() }
    pub fn validate(&self) -> Result<(), CreditError> {
        if self.v != 1 || self.amount_micro <= 0 {
            return Err(CreditError::InvalidAmount);
        }
        if !is_owner_id(&self.to) {
            return Err(CreditError::OwnerKeyMismatch);
        }
        if self.from == self.to {
            return Err(CreditError::SelfTransfer);
        }
        if self.memo.len() > MAX_MEMO_BYTES {
            return Err(CreditError::InvalidMemo);
        }
        if !owner_id_matches(&self.from, &self.from_public_key) {
            return Err(CreditError::OwnerKeyMismatch);
        }
        if !verify(&self.from_public_key, &self.unsigned_bytes(), &self.signature) {
            return Err(CreditError::BadSignature);
        }
        Ok(())
    }
}

/// Pinning-proof earn claim: the only mint. Signed by the seeder and
/// countersigned (attested) by a verifier who checked the proof behind
/// `challenge_hash`. `reward_micro` must equal [`earn_reward_micro`] for the
/// claimed quantities — it is carried for transparency, never trusted.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EarnClaim {
    pub v: u32,
    pub seeder: String,
    pub seeder_public_key: String,
    pub repo_id: String,
    pub bytes: u64,
    pub duration_secs: u64,
    #[serde(default)]
    pub bytes_served: u64,
    pub challenge_hash: String,
    pub reward_micro: i64,
    #[serde(default)]
    pub signature: String,
    /// Attesting verifier; empty until [`EarnClaim::attest`] is called.
    #[serde(default)]
    pub verifier: String,
    #[serde(default)]
    pub verifier_public_key: String,
    #[serde(default)]
    pub verifier_signature: String,
}
impl EarnClaim {
    pub fn new_signed(
        seeder: &Identity,
        repo_id: &str,
        bytes: u64,
        duration_secs: u64,
        bytes_served: u64,
        challenge_hash: &str,
    ) -> Self {
        let mut c = EarnClaim {
            v: 1,
            seeder: seeder.owner_id.clone(),
            seeder_public_key: seeder.public_key.clone(),
            repo_id: repo_id.to_string(),
            bytes,
            duration_secs,
            bytes_served,
            challenge_hash: challenge_hash.to_string(),
            reward_micro: earn_reward_micro(bytes, duration_secs, bytes_served),
            signature: String::new(),
            verifier: String::new(),
            verifier_public_key: String::new(),
            verifier_signature: String::new(),
        };
        c.signature = seeder.sign(&c.unsigned_bytes());
        c
    }
    /// Verifier countersignature over the seeder-signed claim.
    pub fn attest(&mut self, verifier: &Identity) {
        self.verifier = verifier.owner_id.clone();
        self.verifier_public_key = verifier.public_key.clone();
        self.verifier_signature = verifier.sign(&self.attestation_bytes());
    }
    pub fn unsigned_bytes(&self) -> Vec<u8> {
        let mut c = self.clone();
        c.signature = String::new();
        c.verifier = String::new();
        c.verifier_public_key = String::new();
        c.verifier_signature = String::new();
        let mut msg = b"freeharbour-credits/earn/v1\n".to_vec();
        msg.extend(canonical(&c));
        msg
    }
    pub fn attestation_bytes(&self) -> Vec<u8> {
        let mut c = self.clone();
        c.verifier_signature = String::new();
        let mut msg = b"freeharbour-credits/earn-attest/v1\n".to_vec();
        msg.extend(canonical(&c));
        msg
    }
    /// Id of this record as a [`LedgerRecord`].
    pub fn id(&self) -> String { LedgerRecord::Earn(self.clone()).id() }
    pub fn validate(&self) -> Result<(), CreditError> {
        if self.v != 1 {
            return Err(CreditError::ClaimOutOfBounds);
        }
        if !valid_repo_id(&self.repo_id) {
            return Err(CreditError::InvalidRepoId);
        }
        if !is_challenge_hash(&self.challenge_hash) {
            return Err(CreditError::InvalidChallengeHash);
        }
        if self.bytes == 0
            || self.duration_secs == 0
            || self.bytes > MAX_CLAIM_BYTES
            || self.duration_secs > MAX_CLAIM_DURATION_SECS
            || self.bytes_served > MAX_CLAIM_BYTES_SERVED
        {
            return Err(CreditError::ClaimOutOfBounds);
        }
        if self.reward_micro != earn_reward_micro(self.bytes, self.duration_secs, self.bytes_served)
            || self.reward_micro <= 0
        {
            return Err(CreditError::RewardMismatch);
        }
        if !owner_id_matches(&self.seeder, &self.seeder_public_key) {
            return Err(CreditError::OwnerKeyMismatch);
        }
        if !verify(&self.seeder_public_key, &self.unsigned_bytes(), &self.signature) {
            return Err(CreditError::BadSignature);
        }
        if self.verifier == self.seeder {
            return Err(CreditError::SelfAttestation);
        }
        if !owner_id_matches(&self.verifier, &self.verifier_public_key) {
            return Err(CreditError::OwnerKeyMismatch);
        }
        if !verify(
            &self.verifier_public_key,
            &self.attestation_bytes(),
            &self.verifier_signature,
        ) {
            return Err(CreditError::BadSignature);
        }
        Ok(())
    }
}

/// Signed pinning order. `gb_months_milli` is milli-GB-months ordered;
/// `price_micro` must equal [`pinning_price_micro`] and is burned on apply.
/// Shares the payer's debit-nonce space with [`Transfer`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PinningSpend {
    pub v: u32,
    pub payer: String,
    pub payer_public_key: String,
    pub repo_id: String,
    pub gb_months_milli: u64,
    pub price_micro: i64,
    pub nonce: u64,
    #[serde(default)]
    pub signature: String,
}
impl PinningSpend {
    pub fn new_signed(
        payer: &Identity,
        repo_id: &str,
        gb_months_milli: u64,
        nonce: u64,
    ) -> Self {
        let mut s = PinningSpend {
            v: 1,
            payer: payer.owner_id.clone(),
            payer_public_key: payer.public_key.clone(),
            repo_id: repo_id.to_string(),
            gb_months_milli,
            price_micro: pinning_price_micro(gb_months_milli),
            nonce,
            signature: String::new(),
        };
        s.signature = payer.sign(&s.unsigned_bytes());
        s
    }
    /// Convenience constructor in whole GB-months.
    pub fn new_signed_gb_months(
        payer: &Identity,
        repo_id: &str,
        gb_months: u64,
        nonce: u64,
    ) -> Self {
        Self::new_signed(payer, repo_id, gb_months.saturating_mul(1_000), nonce)
    }
    pub fn unsigned_bytes(&self) -> Vec<u8> {
        let mut s = self.clone();
        s.signature = String::new();
        let mut msg = b"freeharbour-credits/pinning-spend/v1\n".to_vec();
        msg.extend(canonical(&s));
        msg
    }
    /// Id of this record as a [`LedgerRecord`].
    pub fn id(&self) -> String { LedgerRecord::PinningSpend(self.clone()).id() }
    pub fn validate(&self) -> Result<(), CreditError> {
        if self.v != 1 {
            return Err(CreditError::InvalidAmount);
        }
        if !valid_repo_id(&self.repo_id) {
            return Err(CreditError::InvalidRepoId);
        }
        if self.gb_months_milli == 0 || self.gb_months_milli > MAX_PINNING_GB_MONTHS_MILLI {
            return Err(CreditError::InvalidAmount);
        }
        if self.price_micro != pinning_price_micro(self.gb_months_milli) || self.price_micro <= 0 {
            return Err(CreditError::PriceMismatch);
        }
        if !owner_id_matches(&self.payer, &self.payer_public_key) {
            return Err(CreditError::OwnerKeyMismatch);
        }
        if !verify(&self.payer_public_key, &self.unsigned_bytes(), &self.signature) {
            return Err(CreditError::BadSignature);
        }
        Ok(())
    }
}

/// One ledger record. Serialized with a `kind` tag.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum LedgerRecord {
    Transfer(Transfer),
    Earn(EarnClaim),
    PinningSpend(PinningSpend),
}
impl LedgerRecord {
    /// Content-addressed id: sha256 of the canonical signed record.
    pub fn id(&self) -> String {
        sha256_hex(&canonical(self))
    }
    pub fn validate(&self) -> Result<(), CreditError> {
        match self {
            LedgerRecord::Transfer(t) => t.validate(),
            LedgerRecord::Earn(c) => c.validate(),
            LedgerRecord::PinningSpend(s) => s.validate(),
        }
    }
}

// -------------------------------------------------------------------- ledger

/// Contract parameters (fixed at contract creation, NOT mergeable state):
/// the verifier accounts whose earn attestations derivation honours.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerParams {
    pub trusted_verifiers: BTreeSet<String>,
}
impl LedgerParams {
    pub fn with_verifiers<'a>(ids: impl IntoIterator<Item = &'a str>) -> Self {
        LedgerParams {
            trusted_verifiers: ids.into_iter().map(|s| s.to_string()).collect(),
        }
    }
}

/// Result of replaying a [`LedgerState`]: derived balances plus exactly
/// which records applied / were rejected (and why). Pure function of the
/// record set and params.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Derivation {
    /// Non-zero balances only, micro-HARBOUR. Never negative.
    pub balances: BTreeMap<String, i64>,
    pub applied: BTreeSet<String>,
    pub rejected: BTreeMap<String, RejectReason>,
    /// Gross minted by earn claims that applied.
    pub total_minted_micro: i64,
    /// Gross burned by pinning spends that applied.
    pub total_burned_micro: i64,
}
impl Derivation {
    /// Outstanding supply: minted minus burned. Equals the sum of balances.
    pub fn supply_micro(&self) -> i64 {
        self.total_minted_micro - self.total_burned_micro
    }
    pub fn balance_of(&self, owner_id: &str) -> i64 {
        self.balances.get(owner_id).copied().unwrap_or(0)
    }
}

/// Mergeable ledger state: signed records by id. Balances are derived.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerState {
    pub records: BTreeMap<String, LedgerRecord>,
}

impl LedgerState {
    pub fn new() -> Self {
        Self::default()
    }

    /// Validate and insert a record. Idempotent: re-adding the identical
    /// record returns its id. Balance/replay/cap outcomes are *not* decided
    /// here — they depend on the whole merged set and are settled in
    /// [`LedgerState::derive`]. Earn trust is likewise a derivation concern
    /// (params are external), so an untrusted-verifier claim can be stored
    /// but will never mint.
    pub fn add_record(&mut self, record: LedgerRecord) -> Result<String, CreditError> {
        record.validate()?;
        let id = record.id();
        self.records.entry(id.clone()).or_insert(record);
        Ok(id)
    }

    /// Union merge. Records are re-keyed by recomputed id, so a state whose
    /// map keys were tampered with still merges to the same canonical set.
    /// Associative, commutative, idempotent.
    pub fn merge(&mut self, other: LedgerState) {
        for (_, record) in other.records {
            let id = record.id();
            match self.records.get(&id) {
                // Same id, different content would be a hash collision;
                // keep the lexicographically smaller canonical form so the
                // outcome does not depend on merge order.
                Some(cur) if canonical(cur) <= canonical(&record) => {}
                _ => {
                    self.records.insert(id, record);
                }
            }
        }
        // Normalize any pre-existing mis-keyed entries in self the same way.
        let existing: Vec<LedgerRecord> = self.records.values().cloned().collect();
        let mut normalized: BTreeMap<String, LedgerRecord> = BTreeMap::new();
        for record in existing {
            let id = record.id();
            match normalized.get(&id) {
                Some(cur) if canonical(cur) <= canonical(&record) => {}
                _ => {
                    normalized.insert(id, record);
                }
            }
        }
        self.records = normalized;
    }

    pub fn balances(&self, params: &LedgerParams) -> BTreeMap<String, i64> {
        self.derive(params).balances
    }

    pub fn balance_of(&self, params: &LedgerParams, owner_id: &str) -> i64 {
        self.derive(params).balance_of(owner_id)
    }

    /// Replay all records deterministically (see module docs).
    pub fn derive(&self, params: &LedgerParams) -> Derivation {
        self.derive_with_earn_cap(params, EARN_SUPPLY_CAP_MICRO)
    }

    fn derive_with_earn_cap(&self, params: &LedgerParams, earn_cap_micro: i64) -> Derivation {
        // Normalize to recomputed ids, ascending hash order.
        let mut by_id: BTreeMap<String, LedgerRecord> = BTreeMap::new();
        for record in self.records.values() {
            let id = record.id();
            match by_id.get(&id) {
                Some(cur) if canonical(cur) <= canonical(record) => {}
                _ => {
                    by_id.insert(id, record.clone());
                }
            }
        }

        let mut out = Derivation::default();
        let mut used_nonces: BTreeSet<(String, u64)> = BTreeSet::new();
        let mut used_challenges: BTreeSet<(String, String)> = BTreeSet::new();
        let mut pending: Vec<(String, LedgerRecord)> = Vec::new();

        // Structural / signature / trust validation is order-independent:
        // settle it up front, permanently.
        for (id, record) in by_id {
            match record.validate() {
                Ok(()) => {
                    if let LedgerRecord::Earn(c) = &record {
                        if !params.trusted_verifiers.contains(&c.verifier) {
                            out.rejected.insert(id, RejectReason::UntrustedVerifier);
                            continue;
                        }
                    }
                    pending.push((id, record));
                }
                Err(CreditError::BadSignature) => {
                    out.rejected.insert(id, RejectReason::BadSignature);
                }
                Err(_) => {
                    out.rejected.insert(id, RejectReason::InvalidRecord);
                }
            }
        }

        // Fixpoint replay in ascending record-id order.
        loop {
            let mut progress = false;
            let mut still_pending: Vec<(String, LedgerRecord)> = Vec::new();
            for (id, record) in pending {
                match &record {
                    LedgerRecord::Transfer(t) => {
                        let key = (t.from.clone(), t.nonce);
                        if used_nonces.contains(&key) {
                            out.rejected.insert(id, RejectReason::ReplayNonce);
                        } else if out.balance_of(&t.from) < t.amount_micro {
                            still_pending.push((id, record));
                        } else {
                            *out.balances.entry(t.from.clone()).or_insert(0) -= t.amount_micro;
                            let to_bal = out.balances.entry(t.to.clone()).or_insert(0);
                            match to_bal.checked_add(t.amount_micro) {
                                Some(v) => {
                                    *to_bal = v;
                                    used_nonces.insert(key);
                                    out.applied.insert(id);
                                    progress = true;
                                }
                                None => {
                                    out.rejected.insert(id, RejectReason::Overflow);
                                }
                            }
                        }
                    }
                    LedgerRecord::PinningSpend(s) => {
                        let key = (s.payer.clone(), s.nonce);
                        if used_nonces.contains(&key) {
                            out.rejected.insert(id, RejectReason::ReplayNonce);
                        } else if out.balance_of(&s.payer) < s.price_micro {
                            still_pending.push((id, record));
                        } else {
                            match out.total_burned_micro.checked_add(s.price_micro) {
                                Some(v) => {
                                    *out.balances.entry(s.payer.clone()).or_insert(0) -=
                                        s.price_micro;
                                    out.total_burned_micro = v;
                                    used_nonces.insert(key);
                                    out.applied.insert(id);
                                    progress = true;
                                }
                                None => {
                                    out.rejected.insert(id, RejectReason::Overflow);
                                }
                            }
                        }
                    }
                    LedgerRecord::Earn(c) => {
                        let key = (c.seeder.clone(), c.challenge_hash.clone());
                        if used_challenges.contains(&key) {
                            out.rejected.insert(id, RejectReason::ReplayChallenge);
                        } else if out.supply_micro().saturating_add(c.reward_micro)
                            > earn_cap_micro
                        {
                            still_pending.push((id, record));
                        } else {
                            let minted = out.total_minted_micro.checked_add(c.reward_micro);
                            let bal = out
                                .balance_of(&c.seeder)
                                .checked_add(c.reward_micro);
                            match (minted, bal) {
                                (Some(m), Some(b)) => {
                                    out.total_minted_micro = m;
                                    out.balances.insert(c.seeder.clone(), b);
                                    used_challenges.insert(key);
                                    out.applied.insert(id);
                                    progress = true;
                                }
                                _ => {
                                    out.rejected.insert(id, RejectReason::Overflow);
                                }
                            }
                        }
                    }
                }
            }
            pending = still_pending;
            if !progress {
                break;
            }
        }

        // Whatever is left can never apply against the final state.
        for (id, record) in pending {
            let reason = match &record {
                LedgerRecord::Earn(_) => RejectReason::SupplyCapExceeded,
                _ => RejectReason::InsufficientBalance,
            };
            out.rejected.insert(id, reason);
        }

        out.balances.retain(|_, v| *v != 0);
        out
    }
}

// --------------------------------------------------------------------- tests

#[cfg(test)]
mod tests {
    use super::*;

    fn id(secret: u8) -> Identity {
        Identity::from_secret_bytes(&[secret; 32])
    }
    fn challenge(n: u8) -> String {
        sha256_hex(&[n])
    }
    /// Earn claim: 10 GB pinned 30 days, 5 GB served => 100 + 5 = 105 HARBOUR.
    fn earn(seeder: &Identity, verifier: &Identity, n: u8) -> LedgerRecord {
        let mut c = EarnClaim::new_signed(
            seeder,
            "owner/tiny-model",
            10 * GB_BYTES,
            MONTH_SECS,
            5 * GB_BYTES,
            &challenge(n),
        );
        c.attest(verifier);
        LedgerRecord::Earn(c)
    }
    fn params(verifier: &Identity) -> LedgerParams {
        LedgerParams::with_verifiers([verifier.owner_id.as_str()])
    }
    fn harbour(n: i64) -> i64 {
        n * MICRO_PER_HARBOUR
    }

    #[test]
    fn rate_functions_exact() {
        // 1 GB-month storage = 10 HARBOUR; 1 GB served = 1 HARBOUR.
        assert_eq!(earn_reward_micro(GB_BYTES, MONTH_SECS, 0), harbour(10));
        assert_eq!(earn_reward_micro(0, 0, GB_BYTES), harbour(1));
        assert_eq!(earn_reward_micro(10 * GB_BYTES, MONTH_SECS, 5 * GB_BYTES), harbour(105));
        // Half a GB for half a month = quarter rate, exact integer math.
        assert_eq!(earn_reward_micro(GB_BYTES / 2, MONTH_SECS / 2, 0), harbour(10) / 4);
        // Pinning price: 15 HARBOUR per GB-month, milli precision.
        assert_eq!(pinning_price_micro(1_000), harbour(15));
        assert_eq!(pinning_price_micro(500), harbour(15) / 2);
        assert_eq!(pinning_price_micro(1), 15_000); // 0.015 HARBOUR
        // Out of bounds prices/rewards are zero (and such records invalid).
        assert_eq!(earn_reward_micro(MAX_CLAIM_BYTES + 1, MONTH_SECS, 0), 0);
        assert_eq!(pinning_price_micro(MAX_PINNING_GB_MONTHS_MILLI + 1), 0);
        assert_eq!(pinning_price_micro(0), 0);
    }

    #[test]
    fn supply_constants_consistent() {
        assert_eq!(MAX_SUPPLY_MICRO, harbour(100_000_000));
        assert_eq!(MAX_TEAM_ALLOCATION_MICRO, harbour(10_000_000)); // 10%
        assert_eq!(EARN_SUPPLY_CAP_MICRO + MAX_TEAM_ALLOCATION_MICRO, MAX_SUPPLY_MICRO);
    }

    #[test]
    fn team_allocation_capped_and_vesting_linear() {
        assert_eq!(team_allocation_micro(0), 0);
        assert_eq!(team_allocation_micro(500), harbour(5_000_000)); // 5%
        assert_eq!(team_allocation_micro(1_000), MAX_TEAM_ALLOCATION_MICRO);
        // Requests above the cap clamp, never exceed it.
        assert_eq!(team_allocation_micro(5_000), MAX_TEAM_ALLOCATION_MICRO);
        assert_eq!(team_allocation_micro(u32::MAX), MAX_TEAM_ALLOCATION_MICRO);

        let alloc = harbour(1_000_000);
        let (start, cliff, dur) = (1_000u64, 100u64, 1_000u64);
        assert_eq!(vested_micro(alloc, start, cliff, dur, 0), 0); // before start
        assert_eq!(vested_micro(alloc, start, cliff, dur, start + 99), 0); // before cliff
        // At the cliff the accrued linear share unlocks: 100/1000 of alloc.
        assert_eq!(vested_micro(alloc, start, cliff, dur, start + 100), alloc / 10);
        assert_eq!(vested_micro(alloc, start, cliff, dur, start + 500), alloc / 2);
        assert_eq!(vested_micro(alloc, start, cliff, dur, start + dur), alloc);
        assert_eq!(vested_micro(alloc, start, cliff, dur, start + dur + 999_999), alloc);
        // Monotonic across the whole schedule.
        let mut prev = 0;
        for t in (0..=2_500).step_by(37) {
            let v = vested_micro(alloc, start, cliff, dur, t);
            assert!(v >= prev && v <= alloc);
            prev = v;
        }
        // Schedule struct: cap validity + vested/unvested split.
        let sched = TeamVesting {
            beneficiary: id(9).owner_id,
            allocation_micro: alloc,
            start_unix: start,
            cliff_secs: cliff,
            duration_secs: dur,
        };
        assert!(sched.is_valid());
        assert_eq!(sched.vested_at(start + 500) + sched.unvested_at(start + 500), alloc);
        let over = TeamVesting { allocation_micro: MAX_TEAM_ALLOCATION_MICRO + 1, ..sched };
        assert!(!over.is_valid());
    }

    #[test]
    fn earn_transfer_spend_happy_path() {
        let (seeder, verifier, friend) = (id(1), id(2), id(3));
        let p = params(&verifier);
        let mut s = LedgerState::new();
        s.add_record(earn(&seeder, &verifier, 1)).unwrap(); // +105
        let t = Transfer::new_signed(&seeder, &friend.owner_id, harbour(40), 0, "thanks");
        s.add_record(LedgerRecord::Transfer(t)).unwrap();
        // Friend spends 2 GB-months of pinning: 30 HARBOUR burned.
        let spend = PinningSpend::new_signed_gb_months(&friend, "owner/tiny-model", 2, 0);
        assert_eq!(spend.price_micro, harbour(30));
        s.add_record(LedgerRecord::PinningSpend(spend)).unwrap();

        let d = s.derive(&p);
        assert_eq!(d.applied.len(), 3);
        assert!(d.rejected.is_empty(), "{:?}", d.rejected);
        assert_eq!(d.balance_of(&seeder.owner_id), harbour(65));
        assert_eq!(d.balance_of(&friend.owner_id), harbour(10));
        assert_eq!(d.total_minted_micro, harbour(105));
        assert_eq!(d.total_burned_micro, harbour(30));
        assert_eq!(d.supply_micro(), harbour(75));
        // Invariant: balances sum to outstanding supply, none negative.
        assert_eq!(d.balances.values().sum::<i64>(), d.supply_micro());
        assert!(d.balances.values().all(|v| *v > 0));
    }

    #[test]
    fn insufficient_balance_rejected_deterministically() {
        let (seeder, verifier, friend) = (id(1), id(2), id(3));
        let p = params(&verifier);
        let mut s = LedgerState::new();
        s.add_record(earn(&seeder, &verifier, 1)).unwrap(); // 105
        // Transfer and spend both exceed the balance.
        let t = Transfer::new_signed(&seeder, &friend.owner_id, harbour(106), 0, "");
        let tid = s.add_record(LedgerRecord::Transfer(t)).unwrap();
        let spend = PinningSpend::new_signed_gb_months(&seeder, "owner/tiny-model", 8, 1); // 120
        let sid = s.add_record(LedgerRecord::PinningSpend(spend)).unwrap();
        // A transfer from an account that never earned anything.
        let t2 = Transfer::new_signed(&friend, &seeder.owner_id, 1, 0, "");
        let t2id = s.add_record(LedgerRecord::Transfer(t2)).unwrap();

        let d = s.derive(&p);
        assert_eq!(d.balance_of(&seeder.owner_id), harbour(105));
        assert_eq!(d.balance_of(&friend.owner_id), 0);
        for rid in [tid, sid, t2id] {
            assert_eq!(d.rejected.get(&rid), Some(&RejectReason::InsufficientBalance));
        }
    }

    #[test]
    fn double_spend_first_valid_in_hash_order_wins() {
        let (seeder, verifier, a, b) = (id(1), id(2), id(3), id(4));
        let p = params(&verifier);
        // Two 100-HARBOUR transfers against a 105 balance, different nonces:
        // exactly one applies, and it is the smaller record id, whichever
        // order they were merged in.
        let t1 = LedgerRecord::Transfer(Transfer::new_signed(&seeder, &a.owner_id, harbour(100), 0, ""));
        let t2 = LedgerRecord::Transfer(Transfer::new_signed(&seeder, &b.owner_id, harbour(100), 1, ""));
        let (winner, loser) = if t1.id() < t2.id() { (&t1, &t2) } else { (&t2, &t1) };

        for order in [[t1.clone(), t2.clone()], [t2.clone(), t1.clone()]] {
            let mut s = LedgerState::new();
            s.add_record(earn(&seeder, &verifier, 1)).unwrap();
            for r in order {
                s.add_record(r).unwrap();
            }
            let d = s.derive(&p);
            assert!(d.applied.contains(&winner.id()));
            assert_eq!(d.rejected.get(&loser.id()), Some(&RejectReason::InsufficientBalance));
            assert_eq!(d.balance_of(&seeder.owner_id), harbour(5));
            assert_eq!(d.balances.values().sum::<i64>(), harbour(105));
        }
    }

    #[test]
    fn replay_nonce_and_challenge_rejected() {
        let (seeder, verifier, friend) = (id(1), id(2), id(3));
        let p = params(&verifier);
        let mut s = LedgerState::new();
        s.add_record(earn(&seeder, &verifier, 1)).unwrap(); // 105
        // Same debit nonce reused for a different transfer and for a spend.
        let t1 = Transfer::new_signed(&seeder, &friend.owner_id, harbour(10), 7, "first");
        let t2 = Transfer::new_signed(&seeder, &friend.owner_id, harbour(10), 7, "replay");
        let spend = PinningSpend::new_signed_gb_months(&seeder, "owner/tiny-model", 1, 7);
        let ids: Vec<String> = [t1, t2]
            .into_iter()
            .map(|t| s.add_record(LedgerRecord::Transfer(t)).unwrap())
            .collect();
        let spend_id = s.add_record(LedgerRecord::PinningSpend(spend)).unwrap();
        // Same challenge re-claimed with inflated quantities.
        let mut c2 = EarnClaim::new_signed(
            &seeder, "owner/tiny-model", 20 * GB_BYTES, MONTH_SECS, 0, &challenge(1),
        );
        c2.attest(&verifier);
        let c2id = s.add_record(LedgerRecord::Earn(c2)).unwrap();
        // Exact duplicate record: idempotent, same id, no double mint.
        let dup_id = s.add_record(earn(&seeder, &verifier, 1)).unwrap();

        let d = s.derive(&p);
        // Exactly one of the nonce-7 debits applied; the rest replay-rejected.
        let debit_ids = [&ids[0], &ids[1], &spend_id];
        assert_eq!(debit_ids.iter().filter(|i| d.applied.contains(**i)).count(), 1);
        assert_eq!(
            debit_ids.iter().filter(|i| d.rejected.get(**i) == Some(&RejectReason::ReplayNonce)).count(),
            2
        );
        // Exactly one mint from challenge(1) — the original or the inflated
        // claim, whichever is first in hash order; the other is replay.
        assert_eq!(
            [&dup_id, &c2id].iter().filter(|i| d.applied.contains(**i)).count(),
            1
        );
        let loser = if d.applied.contains(&dup_id) { &c2id } else { &dup_id };
        assert_eq!(d.rejected.get(loser), Some(&RejectReason::ReplayChallenge));
        assert!(d.total_minted_micro == harbour(105) || d.total_minted_micro == harbour(200));
    }

    #[test]
    fn tamper_and_forgery_rejected() {
        let (seeder, verifier, friend, attacker) = (id(1), id(2), id(3), id(4));
        let p = params(&verifier);
        let mut s = LedgerState::new();
        s.add_record(earn(&seeder, &verifier, 1)).unwrap();

        // Tampered amount after signing.
        let mut t = Transfer::new_signed(&seeder, &friend.owner_id, harbour(1), 0, "");
        t.amount_micro = harbour(100);
        assert_eq!(t.validate(), Err(CreditError::BadSignature));
        assert!(s.add_record(LedgerRecord::Transfer(t.clone())).is_err());
        // Even force-inserted (e.g. via merge from a hostile peer), derivation
        // rejects it and balances are untouched.
        let mut hostile = LedgerState::new();
        hostile.records.insert(t.id(), LedgerRecord::Transfer(t.clone()));
        // Forged sender: attacker's key, seeder's account id.
        let mut forged = Transfer::new_signed(&attacker, &friend.owner_id, harbour(50), 0, "");
        forged.from = seeder.owner_id.clone();
        hostile.records.insert(forged.id(), LedgerRecord::Transfer(forged));
        // Inflated reward after attestation.
        let mut claim = match earn(&attacker, &verifier, 9) {
            LedgerRecord::Earn(c) => c,
            _ => unreachable!(),
        };
        claim.reward_micro = harbour(1_000_000);
        hostile.records.insert(claim.id(), LedgerRecord::Earn(claim));
        // Self-attested earn (seeder == verifier) and untrusted verifier.
        let mut self_att = EarnClaim::new_signed(
            &attacker, "owner/tiny-model", 10 * GB_BYTES, MONTH_SECS, 0, &challenge(10),
        );
        self_att.attest(&attacker);
        assert_eq!(self_att.validate(), Err(CreditError::SelfAttestation));
        hostile.records.insert(self_att.id(), LedgerRecord::Earn(self_att));
        let untrusted = earn(&attacker, &friend, 11); // friend not in params
        let untrusted_id = untrusted.id();
        hostile.records.insert(untrusted_id.clone(), untrusted);

        s.merge(hostile);
        let d = s.derive(&p);
        assert_eq!(d.balance_of(&seeder.owner_id), harbour(105));
        assert_eq!(d.balance_of(&attacker.owner_id), 0);
        assert_eq!(d.balance_of(&friend.owner_id), 0);
        assert_eq!(d.total_minted_micro, harbour(105));
        assert_eq!(d.rejected.get(&t.id()), Some(&RejectReason::BadSignature));
        assert_eq!(d.rejected.get(&untrusted_id), Some(&RejectReason::UntrustedVerifier));
        assert_eq!(d.applied.len(), 1);
    }

    #[test]
    fn merge_idempotent_commutative_associative() {
        let (seeder, verifier, friend) = (id(1), id(2), id(3));
        let p = params(&verifier);
        let records = vec![
            earn(&seeder, &verifier, 1),
            earn(&friend, &verifier, 2),
            LedgerRecord::Transfer(Transfer::new_signed(&seeder, &friend.owner_id, harbour(30), 0, "")),
            LedgerRecord::PinningSpend(PinningSpend::new_signed_gb_months(&friend, "owner/tiny-model", 1, 0)),
            LedgerRecord::Transfer(Transfer::new_signed(&friend, &seeder.owner_id, harbour(5), 1, "")),
        ];
        let state_of = |rs: &[LedgerRecord]| {
            let mut s = LedgerState::new();
            for r in rs {
                s.add_record(r.clone()).unwrap();
            }
            s
        };
        let a = state_of(&records[0..2]);
        let b = state_of(&records[2..4]);
        let c = state_of(&records[3..5]); // overlaps b

        // Idempotent.
        let mut aa = a.clone();
        aa.merge(a.clone());
        assert_eq!(aa, a);
        // Commutative.
        let (mut ab, mut ba) = (a.clone(), b.clone());
        ab.merge(b.clone());
        ba.merge(a.clone());
        assert_eq!(ab, ba);
        assert_eq!(ab.derive(&p), ba.derive(&p));
        // Associative (with overlap).
        let (mut ab_c, mut a_bc) = (ab.clone(), a.clone());
        ab_c.merge(c.clone());
        let mut bc = b.clone();
        bc.merge(c.clone());
        a_bc.merge(bc);
        assert_eq!(ab_c, a_bc);
        assert_eq!(ab_c.derive(&p), a_bc.derive(&p));
        // Full set: seeder 105-30+5=80, friend 105+30-15-5=115.
        let d = ab_c.derive(&p);
        assert_eq!(d.applied.len(), 5);
        assert_eq!(d.balance_of(&seeder.owner_id), harbour(80));
        assert_eq!(d.balance_of(&friend.owner_id), harbour(115));
    }

    #[test]
    fn serialization_roundtrip() {
        let (seeder, verifier, friend) = (id(1), id(2), id(3));
        let p = params(&verifier);
        let mut s = LedgerState::new();
        s.add_record(earn(&seeder, &verifier, 1)).unwrap();
        s.add_record(LedgerRecord::Transfer(Transfer::new_signed(
            &seeder, &friend.owner_id, harbour(12), 0, "memo ✓",
        )))
        .unwrap();
        s.add_record(LedgerRecord::PinningSpend(PinningSpend::new_signed(
            &friend, "owner/tiny-model", 250, 0,
        )))
        .unwrap();

        let json = serde_json::to_string(&s).unwrap();
        let back: LedgerState = serde_json::from_str(&json).unwrap();
        assert_eq!(s, back);
        assert_eq!(s.derive(&p), back.derive(&p));
        // Params and derivation roundtrip too.
        let pj = serde_json::to_string(&p).unwrap();
        assert_eq!(serde_json::from_str::<LedgerParams>(&pj).unwrap(), p);
        let d = s.derive(&p);
        let dj = serde_json::to_string(&d).unwrap();
        assert_eq!(serde_json::from_str::<Derivation>(&dj).unwrap(), d);
        // Record ids are stable across the roundtrip.
        for (rid, record) in &back.records {
            assert_eq!(&record.id(), rid);
        }
    }

    #[test]
    fn supply_cap_enforced_in_derivation() {
        let (seeder, verifier) = (id(1), id(2));
        let p = params(&verifier);
        let mut s = LedgerState::new();
        // Three 105-HARBOUR claims against a test cap of 250: two mint, the
        // third is cap-rejected (whichever sorts last in hash order).
        let mut claim_ids = Vec::new();
        for n in 1..=3 {
            claim_ids.push(s.add_record(earn(&seeder, &verifier, n)).unwrap());
        }
        let d = s.derive_with_earn_cap(&p, harbour(250));
        assert_eq!(d.total_minted_micro, harbour(210));
        assert!(d.supply_micro() <= harbour(250));
        let rejected: Vec<_> = claim_ids
            .iter()
            .filter(|i| d.rejected.get(*i) == Some(&RejectReason::SupplyCapExceeded))
            .collect();
        assert_eq!(rejected.len(), 1);
        // Burning frees cap headroom: after a 15-HARBOUR spend, supply is
        // 195 and the third claim (105) still does not fit under 250... but
        // under a 300 cap all three fit once the burn lands, in any order.
        let spend = PinningSpend::new_signed_gb_months(&seeder, "owner/tiny-model", 1, 0);
        s.add_record(LedgerRecord::PinningSpend(spend)).unwrap();
        let d2 = s.derive_with_earn_cap(&p, harbour(300));
        assert_eq!(d2.total_minted_micro, harbour(315));
        assert_eq!(d2.supply_micro(), harbour(300));
        // Real cap: a single claim can never approach it (bounded proof).
        assert!(earn_reward_micro(MAX_CLAIM_BYTES, MAX_CLAIM_DURATION_SECS, MAX_CLAIM_BYTES_SERVED)
            < EARN_SUPPLY_CAP_MICRO);
    }

    #[test]
    fn invalid_records_refused_at_insert() {
        let (seeder, verifier, friend) = (id(1), id(2), id(3));
        let mut s = LedgerState::new();
        // Zero / negative / self transfers.
        for t in [
            Transfer::new_signed(&seeder, &friend.owner_id, 0, 0, ""),
            Transfer::new_signed(&seeder, &friend.owner_id, -5, 0, ""),
            Transfer::new_signed(&seeder, &seeder.owner_id.clone(), 5, 0, ""),
        ] {
            assert!(s.add_record(LedgerRecord::Transfer(t)).is_err());
        }
        // Earn with a malformed challenge hash / zero bytes / dust reward.
        let mut c = EarnClaim::new_signed(&seeder, "owner/tiny-model", 10 * GB_BYTES, MONTH_SECS, 0, "xyz");
        c.attest(&verifier);
        assert_eq!(c.validate(), Err(CreditError::InvalidChallengeHash));
        let mut dust = EarnClaim::new_signed(&seeder, "owner/tiny-model", 1, 1, 0, &challenge(3));
        dust.attest(&verifier);
        assert_eq!(dust.reward_micro, 0);
        assert!(dust.validate().is_err());
        // Spend with tampered price.
        let mut spend = PinningSpend::new_signed_gb_months(&seeder, "owner/tiny-model", 1, 0);
        spend.price_micro = 1;
        assert!(s.add_record(LedgerRecord::PinningSpend(spend)).is_err());
        assert!(s.records.is_empty());
    }
}
