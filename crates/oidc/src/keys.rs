use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use jsonwebtoken::{decode, decode_header, encode, Algorithm, DecodingKey, EncodingKey, Header, Validation};
use p256::{elliptic_curve::sec1::ToSec1Point, pkcs8::DecodePrivateKey, SecretKey};
use rampart_core::{crypto, keyring, model::Realm};
use serde::{de::DeserializeOwned, Serialize};
use serde_json::{json, Value};

/// One ES256 (P-256) signing key. The `kid` is derived from the public key.
#[derive(Clone)]
pub struct RealmKey {
    pub kid: String,
    x: String,
    y: String,
    pem: String,
}

impl RealmKey {
    fn from_pem(pem: String) -> Result<Self, String> {
        let sk = SecretKey::from_pkcs8_pem(&pem).map_err(|e| e.to_string())?;
        let pt = sk.public_key().to_sec1_point(false);
        let x = B64.encode(pt.x().ok_or("missing x")?);
        let y = B64.encode(pt.y().ok_or("missing y")?);
        let kid = crypto::sha256_b64(&format!("{x}.{y}"))[..16].to_string();
        Ok(Self { kid, x, y, pem })
    }

    fn jwk(&self) -> Value {
        json!({"kty":"EC","crv":"P-256","use":"sig","alg":"ES256","kid":self.kid,"x":self.x,"y":self.y})
    }

    fn sign<T: Serialize>(&self, claims: &T) -> Result<String, String> {
        let mut h = Header::new(Algorithm::ES256);
        h.kid = Some(self.kid.clone());
        let key = EncodingKey::from_ec_pem(self.pem.as_bytes()).map_err(|e| e.to_string())?;
        encode(&h, claims, &key).map_err(|e| e.to_string())
    }

    fn verify<T: DeserializeOwned>(&self, token: &str, issuer: &str) -> Result<T, String> {
        let mut v = Validation::new(Algorithm::ES256);
        v.set_issuer(&[issuer]);
        v.validate_aud = false;
        let key = DecodingKey::from_ec_components(&self.x, &self.y).map_err(|e| e.to_string())?;
        decode::<T>(token, &key, &v).map(|d| d.claims).map_err(|e| e.to_string())
    }
}

/// What a realm currently signs with (`active`) and what it still publishes (`published`: the active key
/// plus retired keys whose tokens may not have expired yet).
pub struct KeySet {
    active: RealmKey,
    published: Vec<RealmKey>,
}

pub fn load(st: &crate::AppState, rl: &Realm) -> Result<KeySet, String> {
    let now = crypto::now();
    let keys = keyring::load(st.store.as_ref(), st.master_key.as_ref(), &rl.name, now)?;
    // tokens live at most access_token_ttl; the margin covers clock skew
    let grace = rl.access_token_ttl_secs + 300;
    let (mut active, mut published) = (None, Vec::new());
    for k in keys {
        let live = match k.retired_at {
            None => true,
            Some(t) => now < t + grace,
        };
        if !live {
            continue;
        }
        let is_active = k.retired_at.is_none();
        let rk = RealmKey::from_pem(k.pem)?;
        if is_active && active.is_none() {
            active = Some(rk.clone());
        }
        published.push(rk);
    }
    Ok(KeySet { active: active.ok_or("realm has no active signing key")?, published })
}

impl KeySet {
    pub fn jwks(&self) -> Value {
        json!({ "keys": self.published.iter().map(RealmKey::jwk).collect::<Vec<_>>() })
    }

    pub fn sign<T: Serialize>(&self, claims: &T) -> Result<String, String> {
        self.active.sign(claims)
    }

    /// Picks the key named by the token's `kid`; retired keys verify until their grace period ends.
    pub fn verify<T: DeserializeOwned>(&self, token: &str, issuer: &str) -> Result<T, String> {
        let kid = decode_header(token).ok().and_then(|h| h.kid).ok_or("token has no kid")?;
        let key = self.published.iter().find(|k| k.kid == kid).ok_or("token was signed by an unknown or expired key")?;
        key.verify(token, issuer)
    }
}
