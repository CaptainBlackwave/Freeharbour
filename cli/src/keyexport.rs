//! Encrypted identity export/import (G-12).
//!
//! Same format and crypto as the delegate's export
//! (`delegate/src/lib.rs`): Argon2id KDF (OWASP params 19 MiB, t=2, p=1)
//! + XChaCha20-Poly1305 AEAD, plaintext header bound as AAD, format tag
//! `freeharbour-delegate-export` v1 — so a CLI export can be imported by
//! the delegate and vice versa. Implemented here rather than depending
//! on the delegate crate, so the CLI does not couple to delegate
//! internals. There is deliberately no plaintext export.

use freeharbour_common::{canonical, Identity};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub type Res<T> = Result<T, String>;

pub const EXPORT_FORMAT: &str = "freeharbour-delegate-export";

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

/// Plaintext inside the AEAD: delegate `Keyring` shape.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct Keyring {
    keys: BTreeMap<String, Identity>,
    #[serde(default)]
    active: Option<String>,
}

fn fill_random(buf: &mut [u8]) -> Res<()> {
    use rand::RngCore;
    rand::rngs::OsRng.fill_bytes(buf);
    Ok(())
}

fn derive_key(passphrase: &str, salt: &[u8], params: &KdfParams) -> Res<[u8; 32]> {
    let params = argon2::Params::new(params.m_kib, params.t, params.p, Some(32))
        .map_err(|e| format!("bad kdf params: {e}"))?;
    let argon = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
    let mut key = [0u8; 32];
    argon
        .hash_password_into(passphrase.as_bytes(), salt, &mut key)
        .map_err(|e| format!("kdf failed: {e}"))?;
    Ok(key)
}

fn aead_seal(key: &[u8; 32], nonce: &[u8; 24], aad: &[u8], plaintext: &[u8]) -> Res<Vec<u8>> {
    use chacha20poly1305::aead::{Aead, KeyInit, Payload};
    let cipher = chacha20poly1305::XChaCha20Poly1305::new(
        chacha20poly1305::aead::Key::<chacha20poly1305::XChaCha20Poly1305>::from_slice(key),
    );
    cipher
        .encrypt(chacha20poly1305::XNonce::from_slice(nonce), Payload { msg: plaintext, aad })
        .map_err(|_| "encryption failed".to_string())
}

fn aead_open(key: &[u8; 32], nonce: &[u8; 24], aad: &[u8], ciphertext: &[u8]) -> Option<Vec<u8>> {
    use chacha20poly1305::aead::{Aead, KeyInit, Payload};
    let cipher = chacha20poly1305::XChaCha20Poly1305::new(
        chacha20poly1305::aead::Key::<chacha20poly1305::XChaCha20Poly1305>::from_slice(key),
    );
    cipher
        .decrypt(chacha20poly1305::XNonce::from_slice(nonce), Payload { msg: ciphertext, aad })
        .ok()
}

pub fn export_identity(id: &Identity, label: &str, passphrase: &str) -> Res<String> {
    export_identity_with_params(id, label, passphrase, &KdfParams::default())
}

pub fn export_identity_with_params(
    id: &Identity,
    label: &str,
    passphrase: &str,
    params: &KdfParams,
) -> Res<String> {
    if passphrase.is_empty() {
        return Err("passphrase must not be empty".into());
    }
    if id.secret_key.is_none() {
        return Err("identity has no secret key to export".into());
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
        keys: vec![ExportKeyMeta {
            label: label.to_string(),
            owner_id: id.owner_id.clone(),
            public_key: id.public_key.clone(),
        }],
    };
    let mut keyring = Keyring::default();
    keyring.keys.insert(label.to_string(), id.clone());
    keyring.active = Some(label.to_string());
    let key = derive_key(passphrase, &salt, params)?;
    let ciphertext = aead_seal(&key, &nonce, &canonical(&header), &canonical(&keyring))?;
    let doc = ExportDoc { header, ciphertext: hex::encode(ciphertext) };
    Ok(serde_json::to_string_pretty(&doc).expect("serializable"))
}

/// Decrypt an export (CLI or delegate produced). Returns (label, identity)
/// for the active key. Wrong passphrase / tampering is rejected by the
/// AEAD tag; the decrypted secret is re-derived and checked against the
/// plaintext header before it is trusted.
pub fn import_identity(export: &str, passphrase: &str) -> Res<(String, Identity)> {
    if passphrase.is_empty() {
        return Err("passphrase must not be empty".into());
    }
    let doc: ExportDoc =
        serde_json::from_str(export).map_err(|e| format!("bad export format: {e}"))?;
    let h = &doc.header;
    if h.format != EXPORT_FORMAT || h.v != 1 || h.kdf != "argon2id" || h.cipher != "xchacha20poly1305" {
        return Err("bad export format: unrecognised format/kdf/cipher".into());
    }
    let p = &h.kdf_params;
    if !(8..=262_144).contains(&p.m_kib) || !(1..=10).contains(&p.t) || !(1..=8).contains(&p.p) {
        return Err("bad export format: kdf params out of bounds".into());
    }
    let salt = hex::decode(&h.salt)
        .ok()
        .filter(|s| (8..=64).contains(&s.len()))
        .ok_or("bad export format: bad salt")?;
    let nonce: [u8; 24] = hex::decode(&h.nonce)
        .ok()
        .and_then(|n| n.try_into().ok())
        .ok_or("bad export format: bad nonce")?;
    let ciphertext =
        hex::decode(&doc.ciphertext).map_err(|_| "bad export format: bad ciphertext hex")?;
    let key = derive_key(passphrase, &salt, p)?;
    let plaintext = aead_open(&key, &nonce, &canonical(h), &ciphertext)
        .ok_or("wrong passphrase or corrupt/tampered export")?;
    let keyring: Keyring =
        serde_json::from_slice(&plaintext).map_err(|_| "wrong passphrase or corrupt export")?;
    if keyring.keys.is_empty() || keyring.keys.len() != h.keys.len() {
        return Err("wrong passphrase or corrupt export".into());
    }
    for (label, id) in &keyring.keys {
        let secret = id.secret_key.as_deref().ok_or("corrupt export: missing secret")?;
        let bytes: [u8; 32] = hex::decode(secret)
            .ok()
            .and_then(|b| b.try_into().ok())
            .ok_or("corrupt export: bad secret")?;
        let derived = Identity::from_secret_bytes(&bytes);
        if derived.owner_id != id.owner_id || derived.public_key != id.public_key {
            return Err("corrupt export: secret does not match public key".into());
        }
        if !h.keys.iter().any(|m| {
            &m.label == label && m.owner_id == id.owner_id && m.public_key == id.public_key
        }) {
            return Err("corrupt export: header does not match contents".into());
        }
    }
    let label = keyring
        .active
        .clone()
        .filter(|l| keyring.keys.contains_key(l))
        .or_else(|| keyring.keys.keys().next().cloned())
        .ok_or("corrupt export: no keys")?;
    let id = keyring.keys.get(&label).unwrap().clone();
    Ok((label, id))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fast() -> KdfParams {
        KdfParams { m_kib: 64, t: 1, p: 1 }
    }

    #[test]
    fn export_import_roundtrip_and_wrong_passphrase() {
        let id = Identity::generate();
        let export =
            export_identity_with_params(&id, "default", "correct horse", &fast()).unwrap();
        assert!(export.contains(EXPORT_FORMAT));
        assert!(!export.contains(id.secret_key.as_deref().unwrap()));
        assert!(export.contains(&id.owner_id));
        let (label, back) = import_identity(&export, "correct horse").unwrap();
        assert_eq!(label, "default");
        assert_eq!(back.owner_id, id.owner_id);
        assert_eq!(back.secret_key, id.secret_key);
        assert!(import_identity(&export, "wrong").is_err());
        assert!(import_identity(&export, "").is_err());
        // fresh salt/nonce per export
        let export2 =
            export_identity_with_params(&id, "default", "correct horse", &fast()).unwrap();
        assert_ne!(export, export2);
        // tampered header is rejected (AAD)
        let tampered = export.replace(&id.owner_id, "0000000000000000");
        assert!(import_identity(&tampered, "correct horse").is_err());
    }
}
