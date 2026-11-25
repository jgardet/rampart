use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use jsonwebtoken::{decode, encode, Algorithm, DecodingKey, EncodingKey, Header, Validation};
use p256::{
    elliptic_curve::sec1::ToEncodedPoint,
    pkcs8::{DecodePrivateKey, EncodePrivateKey, LineEnding},
    SecretKey,
};
use rampart_core::Store;
use serde::{de::DeserializeOwned, Serialize};
use serde_json::{json, Value};

/// Per-realm ES256 signing key (P-256). ES256 keeps tokens small and key generation instant;
/// it is advertised in discovery so spec-compliant clients pick it up.
pub struct RealmKey {
    pub kid: String,
    x: String,
    y: String,
    pem: String,
}

pub fn load_or_create(store: &dyn Store, realm: &str) -> Result<RealmKey, String> {
    let pem = match store.signing_key(realm).map_err(|e| e.to_string())? {
        Some(p) => p,
        None => {
            let sk = SecretKey::random(&mut rand::rngs::OsRng);
            let cand = sk.to_pkcs8_pem(LineEnding::LF).map_err(|e| e.to_string())?;
            store.ensure_signing_key(realm, cand.as_str()).map_err(|e| e.to_string())?
        }
    };
    RealmKey::from_pem(pem)
}

impl RealmKey {
    fn from_pem(pem: String) -> Result<Self, String> {
        let sk = SecretKey::from_pkcs8_pem(&pem).map_err(|e| e.to_string())?;
        let pt = sk.public_key().to_encoded_point(false);
        let x = B64.encode(pt.x().ok_or("missing x")?);
        let y = B64.encode(pt.y().ok_or("missing y")?);
        let kid = rampart_core::crypto::sha256_b64(&format!("{x}.{y}"))[..16].to_string();
        Ok(Self { kid, x, y, pem })
    }

    pub fn jwk(&self) -> Value {
        json!({"kty":"EC","crv":"P-256","use":"sig","alg":"ES256","kid":self.kid,"x":self.x,"y":self.y})
    }

    pub fn sign<T: Serialize>(&self, claims: &T) -> Result<String, String> {
        let mut h = Header::new(Algorithm::ES256);
        h.kid = Some(self.kid.clone());
        let key = EncodingKey::from_ec_pem(self.pem.as_bytes()).map_err(|e| e.to_string())?;
        encode(&h, claims, &key).map_err(|e| e.to_string())
    }

    pub fn verify<T: DeserializeOwned>(&self, token: &str, issuer: &str) -> Result<T, String> {
        let mut v = Validation::new(Algorithm::ES256);
        v.set_issuer(&[issuer]);
        v.validate_aud = false;
        let key = DecodingKey::from_ec_components(&self.x, &self.y).map_err(|e| e.to_string())?;
        decode::<T>(token, &key, &v).map(|d| d.claims).map_err(|e| e.to_string())
    }
}
