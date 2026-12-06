use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use jsonwebtoken::{
    decode, decode_header, encode, Algorithm, DecodingKey, EncodingKey, Header, Validation,
};
use p256::{elliptic_curve::sec1::ToSec1Point, pkcs8::DecodePrivateKey, SecretKey};
use rampart_core::{
    crypto, keyring,
    model::{Realm, DEFAULT_SIGNING_ALG, SIGNING_ALG_ES256},
};
use serde::{de::DeserializeOwned, Serialize};
use serde_json::{json, Value};

/// One realm signing key. The algorithm is carried with the key so future algorithms can coexist;
/// the `kid` is derived from the public key.
#[derive(Clone)]
pub struct RealmKey {
    pub kid: String,
    alg: String,
    x: String,
    y: String,
    pem: String,
}

impl RealmKey {
    fn from_pem(alg: String, pem: String) -> Result<Self, String> {
        match alg.as_str() {
            SIGNING_ALG_ES256 => {}
            other => {
                return Err(format!(
                    "stored signing key uses unsupported algorithm '{other}'"
                ))
            }
        }
        let sk = SecretKey::from_pkcs8_pem(&pem).map_err(|e| e.to_string())?;
        let pt = sk.public_key().to_sec1_point(false);
        let x = B64.encode(pt.x().ok_or("missing x")?);
        let y = B64.encode(pt.y().ok_or("missing y")?);
        // Keep the historical ES256 kid derivation so upgrading does not invalidate tokens signed
        // before the algorithm-aware rollout. Future algorithms include the algorithm in the input.
        let kid_input = if alg == SIGNING_ALG_ES256 { format!("{x}.{y}") } else { format!("{alg}.{x}.{y}") };
        let kid = crypto::sha256_b64(&kid_input)[..16].to_string();
        Ok(Self {
            kid,
            alg,
            x,
            y,
            pem,
        })
    }

    fn jose_alg(&self) -> Result<Algorithm, String> {
        match self.alg.as_str() {
            SIGNING_ALG_ES256 => Ok(Algorithm::ES256),
            other => Err(format!("unsupported signing algorithm '{other}'")),
        }
    }

    fn jwk(&self) -> Value {
        json!({"kty":"EC","crv":"P-256","use":"sig","alg":self.alg,"kid":self.kid,"x":self.x,"y":self.y})
    }

    fn sign<T: Serialize>(&self, claims: &T) -> Result<String, String> {
        let mut h = Header::new(self.jose_alg()?);
        h.kid = Some(self.kid.clone());
        let key = EncodingKey::from_ec_pem(self.pem.as_bytes()).map_err(|e| e.to_string())?;
        encode(&h, claims, &key).map_err(|e| e.to_string())
    }

    fn verify<T: DeserializeOwned>(&self, token: &str, issuer: &str) -> Result<T, String> {
        let mut v = Validation::new(self.jose_alg()?);
        v.set_issuer(&[issuer]);
        v.validate_aud = false;
        let key = DecodingKey::from_ec_components(&self.x, &self.y).map_err(|e| e.to_string())?;
        decode::<T>(token, &key, &v)
            .map(|d| d.claims)
            .map_err(|e| e.to_string())
    }
}

/// What a realm currently signs with (`active`: one key per algorithm) and what it still publishes
/// (`published`: active keys plus retired keys whose tokens may not have expired yet).
pub struct KeySet {
    active: Vec<RealmKey>,
    published: Vec<RealmKey>,
}

pub fn load(st: &crate::AppState, rl: &Realm) -> Result<KeySet, String> {
    let now = crypto::now();
    let keys = keyring::load(st.store.as_ref(), st.master_key.as_ref(), &rl.name, now)?;
    // tokens live at most access_token_ttl; the margin covers clock skew
    let grace = rl.access_token_ttl_secs + 300;
    let (mut active, mut published) = (Vec::new(), Vec::new());
    for k in keys {
        let live = match k.retired_at {
            None => true,
            Some(t) => now < t + grace,
        };
        if !live {
            continue;
        }
        let is_active = k.retired_at.is_none();
        let rk = RealmKey::from_pem(k.alg, k.pem)?;
        if is_active {
            active.push(rk.clone());
        }
        published.push(rk);
    }
    if active.is_empty() {
        return Err("realm has no active signing key".into());
    }
    Ok(KeySet { active, published })
}

impl KeySet {
    pub fn jwks(&self) -> Value {
        json!({ "keys": self.published.iter().map(RealmKey::jwk).collect::<Vec<_>>() })
    }

    /// Signs with the default algorithm (ES256 today). Access tokens use this realm default.
    pub fn sign<T: Serialize>(&self, claims: &T) -> Result<String, String> {
        self.sign_alg(DEFAULT_SIGNING_ALG, claims)
    }

    /// Signs with the active key of a specific algorithm. Callers must use a validated allowlisted
    /// algorithm; this method still fails closed if no such active key exists.
    pub fn sign_alg<T: Serialize>(&self, alg: &str, claims: &T) -> Result<String, String> {
        let key = self
            .active
            .iter()
            .find(|k| k.alg == alg)
            .ok_or_else(|| format!("realm has no active signing key for algorithm '{alg}'"))?;
        key.sign(claims)
    }

    /// Picks the key named by the token's `kid`; retired keys verify until their grace period ends.
    pub fn verify<T: DeserializeOwned>(&self, token: &str, issuer: &str) -> Result<T, String> {
        let kid = decode_header(token)
            .ok()
            .and_then(|h| h.kid)
            .ok_or("token has no kid")?;
        let key = self
            .published
            .iter()
            .find(|k| k.kid == kid)
            .ok_or("token was signed by an unknown or expired key")?;
        key.verify(token, issuer)
    }
}
