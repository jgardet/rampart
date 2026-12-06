//! Realm signing keys and other secrets: generation, rotation and encryption at rest.
//!
//! Signing keys are P-256 (ES256). With a master key configured, private keys, provider secrets and
//! TOTP secrets are stored sealed with ChaCha20-Poly1305 and type/realm/user binding as associated data.
//! Without one they are stored as plaintext (and the server warns about it).
use crate::store::Store;
use base64::{engine::general_purpose::STANDARD, engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Key, Nonce,
};
use p256::pkcs8::{EncodePrivateKey, LineEnding};
use rand::RngCore;

const PREFIX: &str = "enc:v1:";

#[derive(Clone)]
pub struct MasterKey([u8; 32]);

impl std::fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MasterKey(<redacted>)")
    }
}

impl MasterKey {
    pub fn from_base64(s: &str) -> Result<Self, String> {
        let t = s.trim();
        let bytes = STANDARD
            .decode(t)
            .or_else(|_| URL_SAFE_NO_PAD.decode(t.trim_end_matches('=')))
            .map_err(|_| "the master key must be base64".to_string())?;
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|_| "the master key must decode to exactly 32 bytes (generate one with `rampart generate-master-key`)".to_string())?;
        Ok(Self(arr))
    }

    /// A fresh random key, base64 encoded.
    pub fn generate() -> String {
        let mut b = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut b);
        STANDARD.encode(b)
    }
}

pub fn is_sealed(stored: &str) -> bool {
    stored.starts_with(PREFIX)
}

pub fn seal(key: &MasterKey, aad: &str, plaintext: &str) -> String {
    let cipher = ChaCha20Poly1305::new(&Key::from(key.0));
    let mut nonce = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    let ct = cipher
        .encrypt(&Nonce::from(nonce), Payload { msg: plaintext.as_bytes(), aad: aad.as_bytes() })
        .expect("encryption cannot fail for in-memory buffers");
    format!("{PREFIX}{}:{}", STANDARD.encode(nonce), STANDARD.encode(ct))
}

/// Plaintext values pass through unchanged; sealed values need the right key and the same `aad`.
pub fn open(key: Option<&MasterKey>, aad: &str, stored: &str) -> Result<String, String> {
    if !is_sealed(stored) {
        return Ok(stored.to_string());
    }
    let key = key.ok_or("secrets are encrypted but no master key is configured (set RAMPART_MASTER_KEY)")?;
    let bad = || "cannot decrypt a sealed secret: wrong master key, or the data was altered".to_string();
    let rest = &stored[PREFIX.len()..];
    let (n, c) = rest.split_once(':').ok_or_else(bad)?;
    let (nonce, ct) = (STANDARD.decode(n).map_err(|_| bad())?, STANDARD.decode(c).map_err(|_| bad())?);
    let nonce: [u8; 12] = nonce.try_into().map_err(|_| bad())?;
    let cipher = ChaCha20Poly1305::new(&Key::from(key.0));
    let pt = cipher.decrypt(&Nonce::from(nonce), Payload { msg: &ct, aad: aad.as_bytes() }).map_err(|_| bad())?;
    String::from_utf8(pt).map_err(|_| bad())
}

pub fn new_key_pem() -> Result<String, String> {
    use p256::elliptic_curve::Generate;
    let sk = p256::SecretKey::generate();
    sk.to_pkcs8_pem(LineEnding::LF).map(|z| z.to_string()).map_err(|e| e.to_string())
}

fn stored_form(master: Option<&MasterKey>, realm: &str, pem: &str) -> String {
    match master {
        Some(m) => seal(m, realm, pem),
        None => pem.to_string(),
    }
}

/// A key with its private part decrypted.
#[derive(Debug, Clone)]
pub struct PlainKey {
    pub id: i64,
    pub pem: String,
    pub created_at: i64,
    pub retired_at: Option<i64>,
}

/// All keys of the realm, newest first, creating the first one on demand.
pub fn load(store: &dyn Store, master: Option<&MasterKey>, realm: &str, now: i64) -> Result<Vec<PlainKey>, String> {
    let mut recs = store.list_keys(realm).map_err(|e| e.to_string())?;
    if !recs.iter().any(|k| k.retired_at.is_none()) {
        let pem = new_key_pem()?;
        store.ensure_active_key(realm, &stored_form(master, realm, &pem), now).map_err(|e| e.to_string())?;
        recs = store.list_keys(realm).map_err(|e| e.to_string())?;
    }
    recs.into_iter()
        .map(|k| Ok(PlainKey { id: k.id, pem: open(master, realm, &k.pem)?, created_at: k.created_at, retired_at: k.retired_at }))
        .collect()
}

/// Retires the active key and starts a new one. The old key stays published until tokens signed with it expire.
pub fn rotate(store: &dyn Store, master: Option<&MasterKey>, realm: &str, now: i64) -> Result<(), String> {
    let pem = new_key_pem()?;
    store.rotate_key(realm, &stored_form(master, realm, &pem), now).map_err(|e| e.to_string())
}

/// Rotates every realm whose active key is at least `max_age_secs` old. Returns the realms rotated.
pub fn rotate_due(store: &dyn Store, master: Option<&MasterKey>, max_age_secs: i64, now: i64) -> Result<Vec<String>, String> {
    let mut done = Vec::new();
    for r in store.list_realms().map_err(|e| e.to_string())? {
        let keys = store.list_keys(&r.name).map_err(|e| e.to_string())?;
        if let Some(active) = keys.iter().find(|k| k.retired_at.is_none()) {
            if now - active.created_at >= max_age_secs {
                rotate(store, master, &r.name, now)?;
                done.push(r.name);
            }
        }
    }
    Ok(done)
}

/// Associated data binding a provider secret to its realm and alias.
pub fn idp_aad(realm: &str, alias: &str) -> String {
    format!("idp:{realm}:{alias}")
}

/// Associated data binding a TOTP secret to its exact user, so ciphertexts cannot be copied between accounts.
pub fn totp_aad(realm: &str, user_id: &str) -> String {
    format!("totp:{realm}:{user_id}")
}

/// Seals every plaintext signing key, identity-provider secret and TOTP secret. Returns how many were converted.
pub fn encrypt_all(store: &dyn Store, master: &MasterKey) -> Result<usize, String> {
    let mut n = 0;
    for r in store.list_realms().map_err(|e| e.to_string())? {
        for k in store.list_keys(&r.name).map_err(|e| e.to_string())? {
            if !is_sealed(&k.pem) {
                store.set_key_pem(k.id, &seal(master, &r.name, &k.pem)).map_err(|e| e.to_string())?;
                n += 1;
            }
        }
        for p in store.list_idps(&r.name).map_err(|e| e.to_string())? {
            if !is_sealed(&p.client_secret) {
                store.set_idp_secret(&r.name, &p.alias, &seal(master, &idp_aad(&r.name, &p.alias), &p.client_secret)).map_err(|e| e.to_string())?;
                n += 1;
            }
        }
        for t in store.list_totp(&r.name).map_err(|e| e.to_string())? {
            if !is_sealed(&t.secret) {
                store.set_totp_secret(&r.name, &t.user_id, &seal(master, &totp_aad(&r.name, &t.user_id), &t.secret)).map_err(|e| e.to_string())?;
                n += 1;
            }
        }
    }
    Ok(n)
}

/// Fails if any stored secret cannot be read with the given master key (or if secrets are sealed and there is none).
pub fn check_all(store: &dyn Store, master: Option<&MasterKey>) -> Result<(), String> {
    for r in store.list_realms().map_err(|e| e.to_string())? {
        for k in store.list_keys(&r.name).map_err(|e| e.to_string())? {
            open(master, &r.name, &k.pem).map_err(|e| format!("realm '{}': {e}", r.name))?;
        }
        for p in store.list_idps(&r.name).map_err(|e| e.to_string())? {
            open(master, &idp_aad(&r.name, &p.alias), &p.client_secret)
                .map_err(|e| format!("realm '{}', identity provider '{}': {e}", r.name, p.alias))?;
        }
        for t in store.list_totp(&r.name).map_err(|e| e.to_string())? {
            open(master, &totp_aad(&r.name, &t.user_id), &t.secret)
                .map_err(|e| format!("realm '{}', user '{}': TOTP secret: {e}", r.name, t.user_id))?;
        }
    }
    Ok(())
}

pub fn count_plaintext(store: &dyn Store) -> Result<usize, String> {
    let mut n = 0;
    for r in store.list_realms().map_err(|e| e.to_string())? {
        n += store.list_keys(&r.name).map_err(|e| e.to_string())?.iter().filter(|k| !is_sealed(&k.pem)).count();
        n += store.list_idps(&r.name).map_err(|e| e.to_string())?.iter().filter(|p| !is_sealed(&p.client_secret)).count();
        n += store.list_totp(&r.name).map_err(|e| e.to_string())?.iter().filter(|t| !is_sealed(&t.secret)).count();
    }
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> MasterKey {
        MasterKey::from_base64(&MasterKey::generate()).unwrap()
    }

    #[test]
    fn seal_roundtrip_and_failure_modes() {
        let (k, other) = (key(), key());
        let s = seal(&k, "demo", "-----BEGIN PRIVATE KEY-----");
        assert!(is_sealed(&s) && !s.contains("BEGIN"));
        assert_eq!(open(Some(&k), "demo", &s).unwrap(), "-----BEGIN PRIVATE KEY-----");
        assert!(open(Some(&other), "demo", &s).is_err(), "wrong key");
        assert!(open(Some(&k), "acme", &s).is_err(), "bound to its realm");
        assert!(open(None, "demo", &s).unwrap_err().contains("RAMPART_MASTER_KEY"));
        let mut t = s.clone();
        t.pop();
        t.push(if s.ends_with('A') { 'B' } else { 'A' });
        assert!(open(Some(&k), "demo", &t).is_err(), "tampering is detected");
        assert_eq!(open(None, "demo", "plain").unwrap(), "plain", "plaintext passes through");
        assert_ne!(seal(&k, "demo", "x"), seal(&k, "demo", "x"), "fresh nonce every time");
    }

    #[test]
    fn master_key_parsing() {
        assert!(MasterKey::from_base64("not base64 !!").is_err());
        assert!(MasterKey::from_base64("c2hvcnQ=").unwrap_err().contains("32 bytes"));
        assert!(format!("{:?}", key()).contains("redacted"));
    }
}
