//! Freeharbour delegate: user key management + signing (Freenet 1.0,
//! freenet-stdlib 0.12.4).
//!
//! Holds the user's ed25519 identities (the exact scheme in
//! `freeharbour_common::Identity`: secret = 32-byte seed hex,
//! `owner_id = sha256(public_key)[..16]` hex, signatures hex) so web apps
//! and the CLI can ask for signatures without ever seeing secret keys.
//!
//! Layers, mirroring the contracts' structure:
//! 1. Pure core ([`Keyring`], encrypted export/import, JSON request
//!    handler [`handle_request`]) — unit-tested natively, no host needed.
//! 2. Thin `#[delegate]` wrapper (feature `delegate`) persisting the
//!    keyring in the delegate secret store and answering
//!    `ApplicationMessage`s with [`handle_request`].
//!
//! Secret export is passphrase-encrypted: Argon2id KDF +
//! XChaCha20-Poly1305 AEAD, header bound as AAD. There is deliberately
//! no plaintext export; `import_secret_hex` exists only to migrate an
//! existing raw secret in.
//!
//! SECURITY GATE (G-4): the wrapper answers **only** allowlisted origins
//! and requires explicit user confirmation for sensitive operations.
//! The allowlist comes from the delegate parameters (JSON:
//! `{"allowed_origins":["webapp:<contract-instance-id>", ...]}`; a bare
//! instance id is treated as a web-app origin, `delegate:<key>` allows a
//! calling delegate). Empty or unparseable parameters mean an empty
//! allowlist: every request is denied. That is deliberate — the Freeharbour
//! UI contract id is only known once the UI is published, so the operator
//! registers the delegate with that id in its parameters; until then the
//! delegate signs for nobody. `sign` / `export` / `import` /
//! `import_secret` / `remove` additionally go through
//! `OutboundDelegateMsg::RequestUserInput`: the request is stashed as a
//! single pending confirmation in the delegate secret store and only runs
//! if the user picks "approve" for that exact request id. All other ops
//! (including `generate` / `set_active` / `list_keys`) still require an
//! allowlisted origin, so a foreign web app cannot even enumerate keys.
//! [`handle_request`] itself stays an ungated pure core for native tests
//! and local use; anything reachable from the network must go through
//! [`handle_gated_request`] + [`handle_confirmation`], as the wrapper does.
//!
//! Randomness: native = OS RNG; wasm + `delegate` feature = Freenet host
//! RNG (registered as the getrandom backend, so `Identity::generate`
//! works in-delegate); plain wasm without the feature has no RNG and
//! key generation / export fail with [`Error::NoRandomness`] rather than
//! fabricating bytes.

use freeharbour_common::{canonical, verify as common_verify, Identity};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;

#[cfg(feature = "delegate")]
use freenet_stdlib::prelude::*;

/// Re-exported so clients verify with the identical scheme the delegate signs with.
pub fn verify(public_key_hex: &str, msg: &[u8], sig_hex: &str) -> bool {
    common_verify(public_key_hex, msg, sig_hex)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// Label already holds a key; refusing to overwrite a secret.
    LabelExists(String),
    NoSuchLabel(String),
    InvalidLabel,
    InvalidSecret,
    EmptyKeyring,
    EmptyPassphrase,
    /// AEAD open failed: wrong passphrase or tampered/corrupt export.
    BadPassphraseOrCorrupt,
    /// Export bytes are not a recognised, in-bounds export document.
    BadExportFormat(String),
    NoRandomness,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::LabelExists(l) => write!(f, "label already exists: {l}"),
            Error::NoSuchLabel(l) => write!(f, "no such label: {l}"),
            Error::InvalidLabel => write!(f, "label must be 1..=64 printable chars"),
            Error::InvalidSecret => write!(f, "secret must be 32 bytes hex"),
            Error::EmptyKeyring => write!(f, "keyring is empty"),
            Error::EmptyPassphrase => write!(f, "passphrase must not be empty"),
            Error::BadPassphraseOrCorrupt => {
                write!(f, "wrong passphrase or corrupt/tampered export")
            }
            Error::BadExportFormat(m) => write!(f, "bad export format: {m}"),
            Error::NoRandomness => write!(f, "no randomness source on this target"),
        }
    }
}
impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;

fn valid_label(label: &str) -> bool {
    !label.is_empty() && label.chars().count() <= 64 && label.chars().all(|c| !c.is_control())
}

/// Fill `buf` from the platform RNG. See crate docs for per-target sources.
fn fill_random(buf: &mut [u8]) -> Result<()> {
    #[cfg(all(target_arch = "wasm32", not(feature = "delegate")))]
    {
        let _ = buf;
        Err(Error::NoRandomness)
    }
    #[cfg(not(all(target_arch = "wasm32", not(feature = "delegate"))))]
    {
        use rand::RngCore;
        rand::rngs::OsRng.fill_bytes(buf);
        Ok(())
    }
}

/// A set of named identities with one active (default signing) key.
///
/// Serializes WITH secret keys — that form is only for the delegate
/// secret store and the inside of an encrypted export. Never publish it;
/// use [`Keyring::public_keys`] for anything leaving the delegate.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Keyring {
    pub keys: BTreeMap<String, Identity>,
    #[serde(default)]
    pub active: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicKeyInfo {
    pub label: String,
    pub owner_id: String,
    pub public_key: String,
    pub active: bool,
}

impl Keyring {
    pub fn new() -> Self {
        Self::default()
    }

    /// Generate a fresh identity under `label` (becomes active if first).
    pub fn generate(&mut self, label: &str) -> Result<PublicKeyInfo> {
        if !valid_label(label) {
            return Err(Error::InvalidLabel);
        }
        if self.keys.contains_key(label) {
            return Err(Error::LabelExists(label.to_string()));
        }
        let mut secret = [0u8; 32];
        fill_random(&mut secret)?;
        let id = Identity::from_secret_bytes(&secret);
        secret.fill(0);
        Ok(self.insert(label, id))
    }

    /// Migrate an existing raw secret (32-byte seed, hex) in under `label`.
    pub fn import_secret_hex(&mut self, label: &str, secret_hex: &str) -> Result<PublicKeyInfo> {
        if !valid_label(label) {
            return Err(Error::InvalidLabel);
        }
        if self.keys.contains_key(label) {
            return Err(Error::LabelExists(label.to_string()));
        }
        let bytes = hex::decode(secret_hex).map_err(|_| Error::InvalidSecret)?;
        let secret: [u8; 32] = bytes.try_into().map_err(|_| Error::InvalidSecret)?;
        Ok(self.insert(label, Identity::from_secret_bytes(&secret)))
    }

    fn insert(&mut self, label: &str, id: Identity) -> PublicKeyInfo {
        self.keys.insert(label.to_string(), id);
        if self.active.is_none() {
            self.active = Some(label.to_string());
        }
        self.info(label).expect("just inserted")
    }

    pub fn info(&self, label: &str) -> Option<PublicKeyInfo> {
        self.keys.get(label).map(|id| PublicKeyInfo {
            label: label.to_string(),
            owner_id: id.owner_id.clone(),
            public_key: id.public_key.clone(),
            active: self.active.as_deref() == Some(label),
        })
    }

    pub fn public_keys(&self) -> Vec<PublicKeyInfo> {
        self.keys.keys().filter_map(|l| self.info(l)).collect()
    }

    pub fn set_active(&mut self, label: &str) -> Result<()> {
        if !self.keys.contains_key(label) {
            return Err(Error::NoSuchLabel(label.to_string()));
        }
        self.active = Some(label.to_string());
        Ok(())
    }

    pub fn remove(&mut self, label: &str) -> Result<()> {
        if self.keys.remove(label).is_none() {
            return Err(Error::NoSuchLabel(label.to_string()));
        }
        if self.active.as_deref() == Some(label) {
            self.active = self.keys.keys().next().cloned();
        }
        Ok(())
    }

    fn identity(&self, label: Option<&str>) -> Result<&Identity> {
        let label = match label.or(self.active.as_deref()) {
            Some(l) => l,
            None => return Err(Error::EmptyKeyring),
        };
        self.keys
            .get(label)
            .ok_or_else(|| Error::NoSuchLabel(label.to_string()))
    }

    /// Sign with `label` (or the active key). Returns hex signature,
    /// identical to `Identity::sign` in common.
    pub fn sign(&self, label: Option<&str>, msg: &[u8]) -> Result<String> {
        Ok(self.identity(label)?.sign(msg))
    }

    /// Public identity (no secret) for `label` / the active key.
    pub fn public_identity(&self, label: Option<&str>) -> Result<Identity> {
        Ok(self.identity(label)?.public())
    }

    // ---- passphrase-encrypted export / import ----

    pub fn export_encrypted(&self, passphrase: &str) -> Result<String> {
        self.export_encrypted_with_params(passphrase, &KdfParams::default())
    }

    pub fn export_encrypted_with_params(
        &self,
        passphrase: &str,
        params: &KdfParams,
    ) -> Result<String> {
        if self.keys.is_empty() {
            return Err(Error::EmptyKeyring);
        }
        if passphrase.is_empty() {
            return Err(Error::EmptyPassphrase);
        }
        let mut salt = [0u8; 16];
        let mut nonce = [0u8; 24];
        fill_random(&mut salt)?;
        fill_random(&mut nonce)?;
        let header = ExportHeader {
            format: EXPORT_FORMAT.to_string(),
            v: 1,
            kdf: "argon2id".to_string(),
            kdf_params: *params,
            salt: hex::encode(salt),
            cipher: "xchacha20poly1305".to_string(),
            nonce: hex::encode(nonce),
            keys: self
                .public_keys()
                .iter()
                .map(|k| ExportKeyMeta {
                    label: k.label.clone(),
                    owner_id: k.owner_id.clone(),
                    public_key: k.public_key.clone(),
                })
                .collect(),
        };
        let key = derive_key(passphrase, &salt, params)?;
        let ciphertext = aead_seal(&key, &nonce, &canonical(&header), &canonical(self))?;
        let doc = ExportDoc { header, ciphertext: hex::encode(ciphertext) };
        Ok(serde_json::to_string_pretty(&doc).expect("serializable"))
    }

    /// Decrypt an export produced by [`Keyring::export_encrypted`].
    /// Wrong passphrase and any tampering (header or ciphertext) are
    /// rejected by the AEAD tag; decrypted identities are re-derived
    /// from their secrets and checked against the stored public data.
    pub fn import_encrypted(export: &str, passphrase: &str) -> Result<Keyring> {
        if passphrase.is_empty() {
            return Err(Error::EmptyPassphrase);
        }
        let doc: ExportDoc = serde_json::from_str(export)
            .map_err(|e| Error::BadExportFormat(e.to_string()))?;
        let h = &doc.header;
        if h.format != EXPORT_FORMAT || h.v != 1 || h.kdf != "argon2id"
            || h.cipher != "xchacha20poly1305"
        {
            return Err(Error::BadExportFormat("unrecognised format/kdf/cipher".into()));
        }
        // Bound KDF work so a hostile export file cannot DoS the importer.
        let p = &h.kdf_params;
        if !(8..=262_144).contains(&p.m_kib) || !(1..=10).contains(&p.t) || !(1..=8).contains(&p.p)
        {
            return Err(Error::BadExportFormat("kdf params out of bounds".into()));
        }
        let salt = hex::decode(&h.salt)
            .ok()
            .filter(|s| (8..=64).contains(&s.len()))
            .ok_or_else(|| Error::BadExportFormat("bad salt".into()))?;
        let nonce: [u8; 24] = hex::decode(&h.nonce)
            .ok()
            .and_then(|n| n.try_into().ok())
            .ok_or_else(|| Error::BadExportFormat("bad nonce".into()))?;
        let ciphertext = hex::decode(&doc.ciphertext)
            .map_err(|_| Error::BadExportFormat("bad ciphertext hex".into()))?;
        let key = derive_key(passphrase, &salt, p)?;
        let plaintext = aead_open(&key, &nonce, &canonical(h), &ciphertext)
            .ok_or(Error::BadPassphraseOrCorrupt)?;
        let keyring: Keyring = serde_json::from_slice(&plaintext)
            .map_err(|_| Error::BadPassphraseOrCorrupt)?;
        keyring.validate_imported(&h.keys)?;
        Ok(keyring)
    }

    fn validate_imported(&self, meta: &[ExportKeyMeta]) -> Result<()> {
        if self.keys.is_empty() || self.keys.len() != meta.len() {
            return Err(Error::BadPassphraseOrCorrupt);
        }
        for (label, id) in &self.keys {
            let secret = id.secret_key.as_deref().ok_or(Error::BadPassphraseOrCorrupt)?;
            let bytes: [u8; 32] = hex::decode(secret)
                .ok()
                .and_then(|b| b.try_into().ok())
                .ok_or(Error::BadPassphraseOrCorrupt)?;
            let derived = Identity::from_secret_bytes(&bytes);
            if derived.owner_id != id.owner_id || derived.public_key != id.public_key {
                return Err(Error::BadPassphraseOrCorrupt);
            }
            if !meta.iter().any(|m| {
                &m.label == label && m.owner_id == id.owner_id && m.public_key == id.public_key
            }) {
                return Err(Error::BadPassphraseOrCorrupt);
            }
        }
        if let Some(active) = &self.active {
            if !self.keys.contains_key(active) {
                return Err(Error::BadPassphraseOrCorrupt);
            }
        }
        Ok(())
    }
}

pub const EXPORT_FORMAT: &str = "freeharbour-delegate-export";

/// Argon2id parameters. Default = OWASP recommendation (19 MiB, t=2, p=1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdfParams {
    pub m_kib: u32,
    pub t: u32,
    pub p: u32,
}
impl Default for KdfParams {
    fn default() -> Self {
        KdfParams { m_kib: 19_456, t: 2, p: 1 }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ExportKeyMeta {
    label: String,
    owner_id: String,
    public_key: String,
}

/// Plaintext header: identifies which keys an export holds without
/// revealing secrets. Bound into the AEAD as AAD, so it cannot be
/// altered (or swapped between exports) undetected.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct ExportHeader {
    format: String,
    v: u32,
    kdf: String,
    kdf_params: KdfParams,
    salt: String,
    cipher: String,
    nonce: String,
    keys: Vec<ExportKeyMeta>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ExportDoc {
    #[serde(flatten)]
    header: ExportHeader,
    ciphertext: String,
}

fn derive_key(passphrase: &str, salt: &[u8], params: &KdfParams) -> Result<[u8; 32]> {
    let params = argon2::Params::new(params.m_kib, params.t, params.p, Some(32))
        .map_err(|e| Error::BadExportFormat(e.to_string()))?;
    let argon = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
    let mut key = [0u8; 32];
    argon
        .hash_password_into(passphrase.as_bytes(), salt, &mut key)
        .map_err(|e| Error::BadExportFormat(e.to_string()))?;
    Ok(key)
}

fn aead_seal(key: &[u8; 32], nonce: &[u8; 24], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    use chacha20poly1305::aead::{Aead, KeyInit, Payload};
    let cipher = chacha20poly1305::XChaCha20Poly1305::new(
        chacha20poly1305::aead::Key::<chacha20poly1305::XChaCha20Poly1305>::from_slice(key),
    );
    cipher
        .encrypt(
            chacha20poly1305::XNonce::from_slice(nonce),
            Payload { msg: plaintext, aad },
        )
        .map_err(|_| Error::BadPassphraseOrCorrupt)
}

fn aead_open(key: &[u8; 32], nonce: &[u8; 24], aad: &[u8], ciphertext: &[u8]) -> Option<Vec<u8>> {
    use chacha20poly1305::aead::{Aead, KeyInit, Payload};
    let cipher = chacha20poly1305::XChaCha20Poly1305::new(
        chacha20poly1305::aead::Key::<chacha20poly1305::XChaCha20Poly1305>::from_slice(key),
    );
    cipher
        .decrypt(
            chacha20poly1305::XNonce::from_slice(nonce),
            Payload { msg: ciphertext, aad },
        )
        .ok()
}

// ---- JSON request protocol (what apps send the delegate) ----

pub const MAX_SIGN_MESSAGE_BYTES: usize = 1024 * 1024;

#[derive(Clone, Debug, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Request {
    Status,
    Generate { label: String },
    ListKeys,
    SetActive { label: String },
    Remove { label: String },
    ImportSecret { label: String, secret_hex: String },
    Sign { label: Option<String>, message_hex: String },
    Verify { public_key: String, message_hex: String, signature: String },
    Export { passphrase: String },
    /// Replaces the whole keyring with the decrypted export.
    Import { passphrase: String, export: String },
}

/// Handle one JSON request against `state` (the stored keyring, if any),
/// returning a JSON response: `{"ok":true,...}` or
/// `{"ok":false,"error":"..."}`. Pure apart from mutating `state`, so
/// the wrapper only loads/saves secrets around it.
pub fn handle_request(state: &mut Option<Keyring>, req_bytes: &[u8]) -> Vec<u8> {
    let response = match serde_json::from_slice::<Request>(req_bytes) {
        Ok(req) => dispatch(state, req),
        Err(e) => Err(format!("bad request: {e}")),
    };
    let body = match response {
        Ok(mut v) => {
            v["ok"] = serde_json::Value::Bool(true);
            v
        }
        Err(e) => serde_json::json!({ "ok": false, "error": e }),
    };
    serde_json::to_vec(&body).expect("serializable")
}

fn dispatch(state: &mut Option<Keyring>, req: Request) -> std::result::Result<serde_json::Value, String> {
    let err = |e: Error| e.to_string();
    match req {
        Request::Status => Ok(serde_json::json!({
            "has_keyring": state.is_some(),
            "keys": state.as_ref().map(|k| k.public_keys()).unwrap_or_default(),
        })),
        Request::ListKeys => Ok(serde_json::json!({
            "keys": state.as_ref().map(|k| k.public_keys()).unwrap_or_default(),
        })),
        Request::Generate { label } => {
            let info = state.get_or_insert_with(Keyring::new).generate(&label).map_err(err)?;
            Ok(serde_json::json!({ "key": info }))
        }
        Request::ImportSecret { label, secret_hex } => {
            let info = state
                .get_or_insert_with(Keyring::new)
                .import_secret_hex(&label, &secret_hex)
                .map_err(err)?;
            Ok(serde_json::json!({ "key": info }))
        }
        Request::SetActive { label } => {
            state.as_mut().ok_or("no keyring")?.set_active(&label).map_err(err)?;
            Ok(serde_json::json!({ "active": label }))
        }
        Request::Remove { label } => {
            state.as_mut().ok_or("no keyring")?.remove(&label).map_err(err)?;
            Ok(serde_json::json!({ "removed": label }))
        }
        Request::Sign { label, message_hex } => {
            let msg = hex::decode(&message_hex).map_err(|_| "message_hex is not hex")?;
            if msg.len() > MAX_SIGN_MESSAGE_BYTES {
                return Err("message too large".into());
            }
            let keyring = state.as_ref().ok_or("no keyring")?;
            let signature = keyring.sign(label.as_deref(), &msg).map_err(err)?;
            let public = keyring.public_identity(label.as_deref()).map_err(err)?;
            Ok(serde_json::json!({
                "signature": signature,
                "owner_id": public.owner_id,
                "public_key": public.public_key,
            }))
        }
        Request::Verify { public_key, message_hex, signature } => {
            let msg = hex::decode(&message_hex).map_err(|_| "message_hex is not hex")?;
            Ok(serde_json::json!({ "valid": verify(&public_key, &msg, &signature) }))
        }
        Request::Export { passphrase } => {
            let export = state
                .as_ref()
                .ok_or("no keyring")?
                .export_encrypted(&passphrase)
                .map_err(err)?;
            Ok(serde_json::json!({ "export": export }))
        }
        Request::Import { passphrase, export } => {
            let keyring = Keyring::import_encrypted(&export, &passphrase).map_err(err)?;
            let keys = keyring.public_keys();
            *state = Some(keyring);
            Ok(serde_json::json!({ "keys": keys }))
        }
    }
}


// ---- origin allowlist + user-confirmation gate (G-4) ----

/// Ops that need explicit user confirmation on top of an allowlisted
/// origin: anything that produces a signature, reveals an (encrypted) key
/// export, replaces/imports key material, or destroys a key.
pub const SENSITIVE_OPS: [&str; 5] = ["sign", "export", "import", "import_secret", "remove"];

/// Delegate configuration, parsed from the delegate parameters.
/// Parameters are JSON: `{"allowed_origins": ["webapp:<instance-id>",
/// "delegate:<delegate-key>", "<bare-instance-id>"]}`. Anything else
/// (empty params, bad JSON, wrong shape) yields an empty allowlist,
/// which denies every request — deny by default, never fail open.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DelegateConfig {
    #[serde(default)]
    pub allowed_origins: Vec<String>,
}

impl DelegateConfig {
    pub fn from_params(params: &[u8]) -> Self {
        if params.is_empty() {
            return Self::default();
        }
        serde_json::from_slice(params).unwrap_or_default()
    }

    /// Is `origin` (as formatted by the wrapper: `webapp:<id>` or
    /// `delegate:<key>`) on the allowlist? `None` (unattested origin)
    /// is never allowed.
    pub fn allows(&self, origin: Option<&str>) -> bool {
        let Some(origin) = origin else { return false };
        self.allowed_origins.iter().any(|entry| {
            let entry = entry.trim();
            entry == origin
                || origin.strip_prefix("webapp:").is_some_and(|id| entry == id)
        })
    }
}

/// A sensitive request waiting for the user's approve/deny. Stored by the
/// wrapper in the delegate secret store (same trust domain as the
/// keyring); exactly one may be pending — a new sensitive request
/// replaces the old one, which then can never run.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingConfirmation {
    pub request_id: u32,
    pub origin: String,
    pub op: String,
    /// Hex of the original JSON request payload.
    pub payload_hex: String,
}

/// Outcome of [`handle_gated_request`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GateOutcome {
    /// Answer the caller with these JSON response bytes now.
    Response(Vec<u8>),
    /// Do not run anything yet: ask the user (wrapper emits
    /// `RequestUserInput` with approve/deny choices) and stash the
    /// returned [`PendingConfirmation`].
    NeedsConfirmation(PendingConfirmation),
}

fn error_response(msg: &str) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({ "ok": false, "error": msg }))
        .expect("serializable")
}

/// The `op` field of a JSON request payload, if it parses as one.
pub fn request_op(payload: &[u8]) -> Option<String> {
    let v: serde_json::Value = serde_json::from_slice(payload).ok()?;
    v.get("op")?.as_str().map(str::to_string)
}

/// Network-facing entry point. Denies non-allowlisted origins outright
/// (state untouched), defers sensitive ops to user confirmation, and
/// runs everything else through [`handle_request`]. `request_id` is
/// chosen by the wrapper (monotonic counter) and echoed back in the
/// pending confirmation so a stale approval cannot run a newer request.
pub fn handle_gated_request(
    state: &mut Option<Keyring>,
    config: &DelegateConfig,
    origin: Option<&str>,
    payload: &[u8],
    request_id: u32,
) -> GateOutcome {
    if !config.allows(origin) {
        return GateOutcome::Response(error_response(
            "origin not allowlisted for this delegate",
        ));
    }
    let origin = origin.expect("allowed implies Some");
    match request_op(payload) {
        Some(op) if SENSITIVE_OPS.contains(&op.as_str()) => {
            GateOutcome::NeedsConfirmation(PendingConfirmation {
                request_id,
                origin: origin.to_string(),
                op,
                payload_hex: hex::encode(payload),
            })
        }
        _ => GateOutcome::Response(handle_request(state, payload)),
    }
}

/// Complete a pending confirmation. Runs the stashed request only if the
/// user approved, the request id matches the pending one, and the origin
/// is *still* allowlisted (parameters may have changed since). Every
/// other path is a denial and leaves state untouched.
pub fn handle_confirmation(
    state: &mut Option<Keyring>,
    config: &DelegateConfig,
    pending: &PendingConfirmation,
    request_id: u32,
    approved: bool,
) -> Vec<u8> {
    if request_id != pending.request_id {
        return error_response("confirmation does not match the pending request");
    }
    if !approved {
        return error_response("user declined the request");
    }
    if !config.allows(Some(&pending.origin)) {
        return error_response("origin no longer allowlisted for this delegate");
    }
    let Ok(payload) = hex::decode(&pending.payload_hex) else {
        return error_response("pending request is corrupt");
    };
    // Re-check the op is still the sensitive op that was confirmed, so a
    // tampered stash cannot smuggle a different operation past the user.
    if request_op(&payload).as_deref() != Some(pending.op.as_str()) {
        return error_response("pending request does not match the confirmed operation");
    }
    handle_request(state, &payload)
}

/// Human-readable confirmation prompt for a pending request. Contains no
/// secret material: op + origin only (never payloads/passphrases).
pub fn confirmation_message(pending: &PendingConfirmation) -> String {
    format!(
        "Freeharbour delegate: allow '{}' requested by {}? \
         Approving lets that app use your Freeharbour signing key for this one request.",
        pending.op, pending.origin
    )
}

// ---- Freenet delegate wrapper ----

/// Secret-store key under which the serialized keyring lives.
pub const KEYRING_SECRET_KEY: &[u8] = b"freeharbour/keyring/v1";

pub struct Delegate;

/// Secret-store key for the single pending user confirmation.
pub const PENDING_SECRET_KEY: &[u8] = b"freeharbour/pending-confirmation/v1";
/// Secret-store key for the monotonic confirmation request-id counter.
pub const COUNTER_SECRET_KEY: &[u8] = b"freeharbour/confirmation-counter/v1";

#[cfg(feature = "delegate")]
fn origin_string(origin: &Option<MessageOrigin>) -> Option<String> {
    match origin {
        Some(MessageOrigin::WebApp(id)) => Some(format!("webapp:{}", id.encode())),
        Some(MessageOrigin::Delegate(key)) => Some(format!("delegate:{}", key.encode())),
        _ => None, // unattested or future origin kinds: never allowlisted
    }
}

#[cfg(feature = "delegate")]
fn load_state(ctx: &DelegateCtx) -> Option<Keyring> {
    ctx.get_secret(KEYRING_SECRET_KEY)
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
}

#[cfg(feature = "delegate")]
fn save_state(ctx: &mut DelegateCtx, state: &Option<Keyring>) {
    match state {
        Some(keyring) if !keyring.keys.is_empty() => {
            ctx.set_secret(
                KEYRING_SECRET_KEY,
                &serde_json::to_vec(keyring).expect("serializable"),
            );
        }
        _ => { ctx.remove_secret(KEYRING_SECRET_KEY); }
    }
}

#[cfg(feature = "delegate")]
#[delegate]
impl DelegateInterface for Delegate {
    fn process(
        ctx: &mut DelegateCtx,
        params: Parameters<'static>,
        origin: Option<MessageOrigin>,
        message: InboundDelegateMsg,
    ) -> std::result::Result<Vec<OutboundDelegateMsg>, DelegateError> {
        let config = DelegateConfig::from_params(params.as_ref());
        match message {
            InboundDelegateMsg::ApplicationMessage(app) => {
                let origin = origin_string(&origin);
                // Monotonic request id so a stale approval can never be
                // replayed against a newer pending request.
                let counter = ctx
                    .get_secret(COUNTER_SECRET_KEY)
                    .and_then(|b| b.try_into().ok())
                    .map(u32::from_le_bytes)
                    .unwrap_or(0)
                    .wrapping_add(1);
                ctx.set_secret(COUNTER_SECRET_KEY, &counter.to_le_bytes());
                let mut state = load_state(ctx);
                match handle_gated_request(
                    &mut state,
                    &config,
                    origin.as_deref(),
                    &app.payload,
                    counter,
                ) {
                    GateOutcome::Response(response) => {
                        save_state(ctx, &state);
                        Ok(vec![OutboundDelegateMsg::ApplicationMessage(
                            ApplicationMessage::new(response),
                        )])
                    }
                    GateOutcome::NeedsConfirmation(pending) => {
                        let prompt = confirmation_message(&pending);
                        ctx.set_secret(
                            PENDING_SECRET_KEY,
                            &serde_json::to_vec(&pending).expect("serializable"),
                        );
                        let message = NotificationMessage::try_from(
                            &serde_json::json!({ "msg": prompt }),
                        )
                        .map_err(|_| DelegateError::Other("bad notification".into()))?;
                        Ok(vec![OutboundDelegateMsg::RequestUserInput(
                            UserInputRequest {
                                request_id: pending.request_id,
                                message,
                                responses: vec![
                                    ClientResponse::new(b"approve".to_vec()),
                                    ClientResponse::new(b"deny".to_vec()),
                                ],
                            },
                        )])
                    }
                }
            }
            InboundDelegateMsg::UserResponse(resp) => {
                let pending: Option<PendingConfirmation> = ctx
                    .get_secret(PENDING_SECRET_KEY)
                    .and_then(|bytes| serde_json::from_slice(&bytes).ok());
                // One shot: whatever the answer, the pending request is gone.
                ctx.remove_secret(PENDING_SECRET_KEY);
                let mut state = load_state(ctx);
                let response = match pending {
                    Some(pending) => handle_confirmation(
                        &mut state,
                        &config,
                        &pending,
                        resp.request_id,
                        resp.response.bytes() == b"approve",
                    ),
                    None => error_response("no pending request to confirm"),
                };
                save_state(ctx, &state);
                Ok(vec![OutboundDelegateMsg::ApplicationMessage(
                    ApplicationMessage::new(response),
                )])
            }
            _ => Ok(vec![]),
        }
    }
}

/// getrandom backend for wasm: the Freenet host RNG when running as a
/// delegate; a hard error otherwise (never fabricated randomness).
#[cfg(target_arch = "wasm32")]
mod wasm_randomness {
    fn fill(buf: &mut [u8]) -> std::result::Result<(), getrandom::Error> {
        #[cfg(feature = "delegate")]
        {
            buf.copy_from_slice(&freenet_stdlib::rand::rand_bytes(buf.len() as u32));
            Ok(())
        }
        #[cfg(not(feature = "delegate"))]
        {
            let _ = buf;
            Err(getrandom::Error::UNSUPPORTED)
        }
    }
    getrandom::register_custom_getrandom!(fill);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fast_params() -> KdfParams {
        KdfParams { m_kib: 4_096, t: 1, p: 1 }
    }

    #[test]
    fn sign_verify_and_tamper() {
        let mut kr = Keyring::new();
        let info = kr.generate("main").unwrap();
        assert!(info.active);
        // owner_id scheme matches common exactly.
        let public = kr.public_identity(None).unwrap();
        assert_eq!(info.owner_id, public.owner_id);
        assert_eq!(public.secret_key, None);

        let sig = kr.sign(None, b"hello freeharbour").unwrap();
        assert!(verify(&info.public_key, b"hello freeharbour", &sig));
        assert!(!verify(&info.public_key, b"hello freeharbour!", &sig));
        let other = kr.generate("other").unwrap();
        assert!(!verify(&other.public_key, b"hello freeharbour", &sig));
        // Signing by label and by active agree for the active key.
        assert_eq!(kr.sign(Some("main"), b"x").unwrap(), kr.sign(None, b"x").unwrap());
    }

    #[test]
    fn key_management() {
        let mut kr = Keyring::new();
        assert_eq!(kr.sign(None, b"x"), Err(Error::EmptyKeyring));
        kr.generate("a").unwrap();
        kr.generate("b").unwrap();
        assert_eq!(kr.generate("a"), Err(Error::LabelExists("a".into())));
        assert_eq!(kr.public_keys().len(), 2);
        kr.set_active("b").unwrap();
        assert!(kr.info("b").unwrap().active);
        assert_eq!(kr.set_active("nope"), Err(Error::NoSuchLabel("nope".into())));
        kr.remove("b").unwrap();
        assert!(kr.info("a").unwrap().active); // active falls back
        assert_eq!(kr.remove("b"), Err(Error::NoSuchLabel("b".into())));
        assert_eq!(kr.generate(""), Err(Error::InvalidLabel));
    }

    #[test]
    fn import_secret_hex_roundtrip() {
        let id = Identity::generate();
        let mut kr = Keyring::new();
        let info = kr
            .import_secret_hex("migrated", id.secret_key.as_deref().unwrap())
            .unwrap();
        assert_eq!(info.owner_id, id.owner_id);
        assert_eq!(kr.sign(None, b"m").unwrap(), id.sign(b"m"));
        assert_eq!(kr.import_secret_hex("bad", "abcd"), Err(Error::InvalidSecret));
        assert_eq!(kr.import_secret_hex("bad", "zz"), Err(Error::InvalidSecret));
    }

    #[test]
    fn export_import_roundtrip_default_params() {
        let mut kr = Keyring::new();
        kr.generate("main").unwrap();
        kr.generate("alt").unwrap();
        kr.set_active("alt").unwrap();
        let export = kr.export_encrypted("correct horse battery staple").unwrap();

        // Header identifies keys; secrets never appear in the document.
        assert!(export.contains(EXPORT_FORMAT));
        for id in kr.keys.values() {
            assert!(!export.contains(id.secret_key.as_deref().unwrap()));
            assert!(export.contains(&id.owner_id));
        }
        let restored =
            Keyring::import_encrypted(&export, "correct horse battery staple").unwrap();
        assert_eq!(restored, kr);
        assert_eq!(restored.sign(None, b"m").unwrap(), kr.sign(None, b"m").unwrap());

        // Fresh salt/nonce per export.
        let export2 = kr.export_encrypted("correct horse battery staple").unwrap();
        assert_ne!(export, export2);
    }

    #[test]
    fn wrong_passphrase_and_tamper_rejected() {
        let mut kr = Keyring::new();
        kr.generate("main").unwrap();
        let export = kr
            .export_encrypted_with_params("right passphrase", &fast_params())
            .unwrap();
        assert_eq!(
            Keyring::import_encrypted(&export, "wrong passphrase"),
            Err(Error::BadPassphraseOrCorrupt)
        );
        assert_eq!(
            Keyring::import_encrypted(&export, ""),
            Err(Error::EmptyPassphrase)
        );
        // Tamper with ciphertext.
        let mut doc: serde_json::Value = serde_json::from_str(&export).unwrap();
        let ct = doc["ciphertext"].as_str().unwrap().to_string();
        let flipped = format!("{}{}", if ct.starts_with('0') { "1" } else { "0" }, &ct[1..]);
        doc["ciphertext"] = serde_json::Value::String(flipped);
        assert_eq!(
            Keyring::import_encrypted(&doc.to_string(), "right passphrase"),
            Err(Error::BadPassphraseOrCorrupt)
        );
        // Tamper with header metadata (AAD): relabel the key.
        let mut doc: serde_json::Value = serde_json::from_str(&export).unwrap();
        doc["keys"][0]["label"] = serde_json::Value::String("evil".into());
        assert_eq!(
            Keyring::import_encrypted(&doc.to_string(), "right passphrase"),
            Err(Error::BadPassphraseOrCorrupt)
        );
        // Not an export at all / hostile KDF params.
        assert!(matches!(
            Keyring::import_encrypted("{}", "x"),
            Err(Error::BadExportFormat(_))
        ));
        let mut doc: serde_json::Value = serde_json::from_str(&export).unwrap();
        doc["kdf_params"]["m_kib"] = serde_json::json!(u32::MAX);
        assert!(matches!(
            Keyring::import_encrypted(&doc.to_string(), "right passphrase"),
            Err(Error::BadExportFormat(_))
        ));
        // Empty keyring cannot export.
        assert_eq!(
            Keyring::new().export_encrypted("pw"),
            Err(Error::EmptyKeyring)
        );
    }

    #[test]
    fn handle_request_end_to_end() {
        let mut state: Option<Keyring> = None;
        let call = |state: &mut Option<Keyring>, req: serde_json::Value| -> serde_json::Value {
            serde_json::from_slice(&handle_request(state, req.to_string().as_bytes())).unwrap()
        };
        let r = call(&mut state, serde_json::json!({"op": "status"}));
        assert_eq!(r["ok"], true);
        assert_eq!(r["has_keyring"], false);

        let r = call(&mut state, serde_json::json!({"op": "generate", "label": "main"}));
        assert_eq!(r["ok"], true);
        let public_key = r["key"]["public_key"].as_str().unwrap().to_string();

        let msg_hex = hex::encode(b"sign me");
        let r = call(
            &mut state,
            serde_json::json!({"op": "sign", "label": null, "message_hex": msg_hex}),
        );
        assert_eq!(r["ok"], true);
        let signature = r["signature"].as_str().unwrap().to_string();
        assert!(verify(&public_key, b"sign me", &signature));

        let r = call(
            &mut state,
            serde_json::json!({"op": "verify", "public_key": public_key,
                               "message_hex": hex::encode(b"sign me"), "signature": signature}),
        );
        assert_eq!(r["valid"], true);

        // Export, wipe, import into a fresh delegate, sign identically.
        let r = call(
            &mut state,
            serde_json::json!({"op": "export", "passphrase": "pw12345"}),
        );
        assert_eq!(r["ok"], true);
        let export = r["export"].as_str().unwrap().to_string();
        let mut fresh: Option<Keyring> = None;
        let r = call(
            &mut fresh,
            serde_json::json!({"op": "import", "passphrase": "wrong", "export": export}),
        );
        assert_eq!(r["ok"], false);
        assert!(fresh.is_none());
        let r = call(
            &mut fresh,
            serde_json::json!({"op": "import", "passphrase": "pw12345", "export": export}),
        );
        assert_eq!(r["ok"], true);
        let r = call(
            &mut fresh,
            serde_json::json!({"op": "sign", "label": "main",
                               "message_hex": hex::encode(b"sign me")}),
        );
        assert_eq!(r["signature"].as_str().unwrap(), signature);

        // Malformed / unknown requests fail cleanly, state untouched.
        let r: serde_json::Value =
            serde_json::from_slice(&handle_request(&mut fresh, b"not json")).unwrap();
        assert_eq!(r["ok"], false);
        let r = call(&mut fresh, serde_json::json!({"op": "generate", "label": "main"}));
        assert_eq!(r["ok"], false); // duplicate label refused
    }

    // ---- G-4 gate tests ----

    fn gated(
        state: &mut Option<Keyring>,
        config: &DelegateConfig,
        origin: Option<&str>,
        req: serde_json::Value,
        id: u32,
    ) -> GateOutcome {
        handle_gated_request(state, config, origin, req.to_string().as_bytes(), id)
    }
    fn response_json(outcome: GateOutcome) -> serde_json::Value {
        match outcome {
            GateOutcome::Response(bytes) => serde_json::from_slice(&bytes).unwrap(),
            GateOutcome::NeedsConfirmation(p) => {
                panic!("expected response, got confirmation for {}", p.op)
            }
        }
    }

    #[test]
    fn foreign_and_missing_origins_are_denied_everything() {
        let config = DelegateConfig::from_params(
            br#"{"allowed_origins":["webapp:FreeharbourUiId","delegate:SomeDelegateKey"]}"#,
        );
        let mut state: Option<Keyring> = None;
        for origin in [None, Some("webapp:EvilAppId"), Some("delegate:EvilKey"), Some("")] {
            for req in [
                serde_json::json!({"op": "status"}),
                serde_json::json!({"op": "generate", "label": "main"}),
                serde_json::json!({"op": "sign", "label": null, "message_hex": "abcd"}),
                serde_json::json!({"op": "export", "passphrase": "pw"}),
                serde_json::json!({"op": "remove", "label": "main"}),
            ] {
                let r = response_json(gated(&mut state, &config, origin, req, 1));
                assert_eq!(r["ok"], false, "origin {origin:?} must be denied");
                assert!(r["error"].as_str().unwrap().contains("allowlisted"));
            }
        }
        assert!(state.is_none(), "denied requests must not create state");
        // Empty / garbage params = empty allowlist = deny even the UI id.
        for params in [&b""[..], b"not json", br#"{"allowed_origins":"oops"}"#, b"{}"] {
            let cfg = DelegateConfig::from_params(params);
            assert!(!cfg.allows(Some("webapp:FreeharbourUiId")));
        }
        // Bare instance id entry matches the webapp origin; delegate entry exact.
        let cfg = DelegateConfig::from_params(br#"{"allowed_origins":["FreeharbourUiId"]}"#);
        assert!(cfg.allows(Some("webapp:FreeharbourUiId")));
        assert!(!cfg.allows(Some("delegate:FreeharbourUiId")));
        assert!(config.allows(Some("delegate:SomeDelegateKey")));
    }

    #[test]
    fn sensitive_ops_need_confirmation_and_only_run_when_approved() {
        let config = DelegateConfig::from_params(br#"{"allowed_origins":["webapp:UiId"]}"#);
        let ui = Some("webapp:UiId");
        let mut state: Option<Keyring> = None;
        // Non-sensitive ops run immediately for the allowlisted UI.
        let r = response_json(gated(
            &mut state, &config, ui,
            serde_json::json!({"op": "generate", "label": "main"}), 1,
        ));
        assert_eq!(r["ok"], true);
        let public_key = r["key"]["public_key"].as_str().unwrap().to_string();

        for (id, req) in [
            (2, serde_json::json!({"op": "sign", "label": null,
                                   "message_hex": hex::encode(b"hi")})),
            (3, serde_json::json!({"op": "export", "passphrase": "pw12345"})),
            (4, serde_json::json!({"op": "remove", "label": "main"})),
            (5, serde_json::json!({"op": "import_secret", "label": "x",
                                   "secret_hex": "00".repeat(32)})),
            (6, serde_json::json!({"op": "import", "passphrase": "pw", "export": "{}"})),
        ] {
            let outcome = gated(&mut state, &config, ui, req, id);
            assert!(
                matches!(outcome, GateOutcome::NeedsConfirmation(_)),
                "sensitive op must defer to confirmation"
            );
        }
        // Nothing ran: key still there, no export produced.
        assert_eq!(state.as_ref().unwrap().public_keys().len(), 1);

        // Approve the sign: runs, signature verifies.
        let pending = match gated(
            &mut state, &config, ui,
            serde_json::json!({"op": "sign", "label": null,
                               "message_hex": hex::encode(b"hi")}), 7,
        ) {
            GateOutcome::NeedsConfirmation(p) => p,
            _ => panic!("expected confirmation"),
        };
        assert!(confirmation_message(&pending).contains("sign"));
        assert!(!confirmation_message(&pending).contains("pw"));
        // Wrong request id and denial both refuse, state untouched.
        let r: serde_json::Value = serde_json::from_slice(
            &handle_confirmation(&mut state, &config, &pending, 99, true)).unwrap();
        assert_eq!(r["ok"], false);
        let r: serde_json::Value = serde_json::from_slice(
            &handle_confirmation(&mut state, &config, &pending, 7, false)).unwrap();
        assert_eq!(r["ok"], false);
        // Correct approval runs exactly that request.
        let r: serde_json::Value = serde_json::from_slice(
            &handle_confirmation(&mut state, &config, &pending, 7, true)).unwrap();
        assert_eq!(r["ok"], true);
        assert!(verify(&public_key, b"hi", r["signature"].as_str().unwrap()));
        // Approval after the origin leaves the allowlist is refused.
        let empty = DelegateConfig::default();
        let r: serde_json::Value = serde_json::from_slice(
            &handle_confirmation(&mut state, &empty, &pending, 7, true)).unwrap();
        assert_eq!(r["ok"], false);
        // Tampered stash (op swapped) is refused.
        let mut tampered = pending.clone();
        tampered.op = "export".into();
        let r: serde_json::Value = serde_json::from_slice(
            &handle_confirmation(&mut state, &config, &tampered, 7, true)).unwrap();
        assert_eq!(r["ok"], false);
    }
}
