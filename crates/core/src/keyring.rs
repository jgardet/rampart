//! Realm signing keys: generation, rotation and encryption at rest.
//!
//! Keys currently use P-256 (ES256); their algorithm is stored explicitly so other algorithms can
//! coexist during migration. With a master key configured, every private key is stored sealed with
//! ChaCha20-Poly1305, bound to its realm name as associated data so a ciphertext cannot be moved to
//! another realm. Without one, keys are stored as plaintext PEM (and the server warns about it).
use crate::model::SIGNING_ALG_ES256;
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
    let key = key.ok_or("signing keys are encrypted but no master key is configured (set RAMPART_MASTER_KEY)")?;
    let bad = || "cannot decrypt a signing key: wrong master key, or the data was altered".to_string();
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

/// Generates key material for a supported signing algorithm. New algorithms must be added here
/// deliberately rather than accepted as free-form names.
pub fn new_key_pem_for(alg: &str) -> Result<String, String> {
    match alg {
        SIGNING_ALG_ES256 => new_key_pem(),
        _ => Err(format!("unsupported signing algorithm '{alg}'")),
    }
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
    pub alg: String,
    pub pem: String,
    pub created_at: i64,
    pub retired_at: Option<i64>,
}

/// All keys of the realm, newest first, creating the first one on demand.
pub fn load(store: &dyn Store, master: Option<&MasterKey>, realm: &str, now: i64) -> Result<Vec<PlainKey>, String> {
    let mut recs = store.list_keys(realm).map_err(|e| e.to_string())?;
    if !recs.iter().any(|k| k.retired_at.is_none() && k.alg == SIGNING_ALG_ES256) {
        let pem = new_key_pem_for(SIGNING_ALG_ES256)?;
        store.ensure_active_key(realm, SIGNING_ALG_ES256, &stored_form(master, realm, &pem), now).map_err(|e| e.to_string())?;
        recs = store.list_keys(realm).map_err(|e| e.to_string())?;
    }
    recs.into_iter()
        .map(|k| Ok(PlainKey { id: k.id, alg: k.alg, pem: open(master, realm, &k.pem)?, created_at: k.created_at, retired_at: k.retired_at }))
        .collect()
}

/// Retires the active ES256 key and starts a new one. The old key stays published until tokens signed with it expire.
pub fn rotate(store: &dyn Store, master: Option<&MasterKey>, realm: &str, now: i64) -> Result<(), String> {
    rotate_alg(store, master, realm, SIGNING_ALG_ES256, now)
}

/// Retires the active key of one algorithm and starts a new key of the same algorithm.
pub fn rotate_alg(store: &dyn Store, master: Option<&MasterKey>, realm: &str, alg: &str, now: i64) -> Result<(), String> {
    let pem = new_key_pem_for(alg)?;
    store.rotate_key(realm, alg, &stored_form(master, realm, &pem), now).map_err(|e| e.to_string())
}

/// Emergency compromise response. If the key is active, a replacement of the same algorithm is
/// rotated in first; the compromised key is then deleted so it immediately leaves JWKS. Tokens
/// already signed by it stop verifying before their natural expiry: that is deliberate.
pub fn revoke_key(store: &dyn Store, master: Option<&MasterKey>, realm: &str, key_id: i64, now: i64) -> Result<(), String> {
    let keys = store.list_keys(realm).map_err(|e| e.to_string())?;
    let key = keys.iter().find(|k| k.id == key_id).ok_or_else(|| format!("realm '{realm}' has no signing key #{key_id}"))?;
    if key.retired_at.is_none() {
        rotate_alg(store, master, realm, &key.alg, now)?;
    }
    if store.delete_key(realm, key_id).map_err(|e| e.to_string())? {
        Ok(())
    } else {
        Err(format!("signing key #{key_id} disappeared while being revoked"))
    }
}

/// Rotates every realm whose active key is at least `max_age_secs` old. Returns the realms rotated.
pub fn rotate_due(store: &dyn Store, master: Option<&MasterKey>, max_age_secs: i64, now: i64) -> Result<Vec<String>, String> {
    let mut done = Vec::new();
    for r in store.list_realms().map_err(|e| e.to_string())? {
        let keys = store.list_keys(&r.name).map_err(|e| e.to_string())?;
        let mut rotated = false;
        for active in keys.iter().filter(|k| k.retired_at.is_none()) {
            if now - active.created_at >= max_age_secs {
                rotate_alg(store, master, &r.name, &active.alg, now)?;
                rotated = true;
            }
        }
        if rotated {
            done.push(r.name);
        }
    }
    Ok(done)
}

/// Associated data binding a provider secret to its realm and alias.
pub fn idp_aad(realm: &str, alias: &str) -> String {
    format!("idp:{realm}:{alias}")
}

/// Seals every plaintext signing key and identity-provider secret. Returns how many were converted.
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
    }
    Ok(n)
}

/// Fails if any stored key cannot be read with the given master key (or if keys are sealed and there is none).
pub fn check_all(store: &dyn Store, master: Option<&MasterKey>) -> Result<(), String> {
    for r in store.list_realms().map_err(|e| e.to_string())? {
        for k in store.list_keys(&r.name).map_err(|e| e.to_string())? {
            open(master, &r.name, &k.pem).map_err(|e| format!("realm '{}': {e}", r.name))?;
        }
        for p in store.list_idps(&r.name).map_err(|e| e.to_string())? {
            open(master, &idp_aad(&r.name, &p.alias), &p.client_secret)
                .map_err(|e| format!("realm '{}', identity provider '{}': {e}", r.name, p.alias))?;
        }
    }
    Ok(())
}

pub fn count_plaintext(store: &dyn Store) -> Result<usize, String> {
    let mut n = 0;
    for r in store.list_realms().map_err(|e| e.to_string())? {
        n += store.list_keys(&r.name).map_err(|e| e.to_string())?.iter().filter(|k| !is_sealed(&k.pem)).count();
        n += store.list_idps(&r.name).map_err(|e| e.to_string())?.iter().filter(|p| !is_sealed(&p.client_secret)).count();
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
