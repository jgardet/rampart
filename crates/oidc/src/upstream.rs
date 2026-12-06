//! Outbound OpenID Connect client used for social login (Google, Microsoft, any OIDC issuer).
//!
//! HTTP goes through the [`UpstreamHttp`] trait so tests can stand in for the provider.
use jsonwebtoken::{decode, decode_header, Algorithm, DecodingKey, Validation};
use rampart_core::{crypto, model::IdentityProvider};
use serde::Deserialize;
use serde_json::Value;
use std::{collections::HashMap, future::Future, pin::Pin, sync::Mutex};

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

pub struct HttpResponse {
    pub status: u16,
    pub body: Vec<u8>,
}

pub trait UpstreamHttp: Send + Sync {
    fn get<'a>(&'a self, url: &'a str) -> BoxFuture<'a, Result<HttpResponse, String>>;
    fn post_form<'a>(&'a self, url: &'a str, form: &'a [(String, String)]) -> BoxFuture<'a, Result<HttpResponse, String>>;
}

const MAX_BODY: usize = 1_000_000;
const DISCOVERY_TTL: i64 = 3600;
const JWKS_TTL: i64 = 3600;
const JWKS_MIN_REFETCH: i64 = 300;
const CONSUMERS_TENANT: &str = "9188040d-6c67-4c5b-b112-36a304b66dad";

/// Only https (or plain http to localhost, for development) is ever contacted or redirected to.
pub fn check_url(url: &str) -> Result<(), String> {
    let u = url::Url::parse(url).map_err(|e| format!("bad URL: {e}"))?;
    match (u.scheme(), u.host_str()) {
        ("https", Some(_)) => Ok(()),
        ("http", Some("localhost")) | ("http", Some("127.0.0.1")) | ("http", Some("[::1]")) => Ok(()),
        _ => Err(format!("refusing non-https URL {url}")),
    }
}

pub struct ReqwestHttp {
    client: reqwest::Client,
}

impl Default for ReqwestHttp {
    fn default() -> Self {
        Self::new()
    }
}

impl ReqwestHttp {
    pub fn new() -> Self {
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::limited(3))
            .user_agent("rampart")
            .build()
            .unwrap_or_default();
        Self { client }
    }

    async fn finish(r: reqwest::Response) -> Result<HttpResponse, String> {
        let status = r.status().as_u16();
        let body = r.bytes().await.map_err(|e| e.to_string())?;
        if body.len() > MAX_BODY {
            return Err("upstream response too large".into());
        }
        Ok(HttpResponse { status, body: body.to_vec() })
    }
}

impl UpstreamHttp for ReqwestHttp {
    fn get<'a>(&'a self, url: &'a str) -> BoxFuture<'a, Result<HttpResponse, String>> {
        Box::pin(async move {
            check_url(url)?;
            Self::finish(self.client.get(url).header("accept", "application/json").send().await.map_err(|e| e.to_string())?).await
        })
    }

    fn post_form<'a>(&'a self, url: &'a str, form: &'a [(String, String)]) -> BoxFuture<'a, Result<HttpResponse, String>> {
        Box::pin(async move {
            check_url(url)?;
            Self::finish(self.client.post(url).header("accept", "application/json").form(form).send().await.map_err(|e| e.to_string())?).await
        })
    }
}

#[derive(Clone, Debug, Deserialize)]
pub struct Discovery {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: String,
}

#[derive(Default)]
pub struct UpstreamCache {
    disc: Mutex<HashMap<String, (i64, Discovery)>>,
    jwks: Mutex<HashMap<String, (i64, Vec<Value>)>>,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

fn discovery_url(idp: &IdentityProvider) -> Result<String, String> {
    match idp.kind.as_str() {
        "google" => Ok("https://accounts.google.com/.well-known/openid-configuration".into()),
        "microsoft" => Ok(format!(
            "https://login.microsoftonline.com/{}/v2.0/.well-known/openid-configuration",
            idp.tenant.as_deref().unwrap_or("common")
        )),
        "oidc" => {
            let iss = idp.issuer.as_deref().ok_or("oidc provider has no issuer")?;
            Ok(format!("{}/.well-known/openid-configuration", iss.trim_end_matches('/')))
        }
        k => Err(format!("unsupported provider kind {k}")),
    }
}

fn issuer_matches(idp: &IdentityProvider, disc_issuer: &str) -> bool {
    match idp.kind.as_str() {
        "google" => disc_issuer == "https://accounts.google.com",
        // multi-tenant discovery documents carry a {tenantid} placeholder
        "microsoft" => disc_issuer.starts_with("https://login.microsoftonline.com/"),
        _ => idp.issuer.as_deref().map_or(false, |i| i.trim_end_matches('/') == disc_issuer.trim_end_matches('/')),
    }
}

pub async fn discover(http: &dyn UpstreamHttp, cache: &UpstreamCache, idp: &IdentityProvider) -> Result<Discovery, String> {
    let url = discovery_url(idp)?;
    let now = crypto::now();
    if let Some((t, d)) = lock(&cache.disc).get(&url) {
        if now - *t < DISCOVERY_TTL {
            return Ok(d.clone());
        }
    }
    let r = http.get(&url).await?;
    if r.status != 200 {
        return Err(format!("discovery returned HTTP {}", r.status));
    }
    let d: Discovery = serde_json::from_slice(&r.body).map_err(|e| format!("bad discovery document: {e}"))?;
    if !issuer_matches(idp, &d.issuer) {
        return Err(format!("discovery issuer '{}' does not match the configured provider", d.issuer));
    }
    lock(&cache.disc).insert(url, (now, d.clone()));
    Ok(d)
}

async fn fetch_jwks(http: &dyn UpstreamHttp, cache: &UpstreamCache, uri: &str, force: bool) -> Result<Vec<Value>, String> {
    let now = crypto::now();
    if !force {
        if let Some((t, k)) = lock(&cache.jwks).get(uri) {
            if now - *t < JWKS_TTL {
                return Ok(k.clone());
            }
        }
    }
    let r = http.get(uri).await?;
    if r.status != 200 {
        return Err(format!("jwks returned HTTP {}", r.status));
    }
    let v: Value = serde_json::from_slice(&r.body).map_err(|e| format!("bad jwks: {e}"))?;
    let keys = v.get("keys").and_then(Value::as_array).cloned().ok_or("jwks has no keys")?;
    lock(&cache.jwks).insert(uri.to_string(), (now, keys.clone()));
    Ok(keys)
}

fn jwks_age(cache: &UpstreamCache, uri: &str) -> Option<i64> {
    lock(&cache.jwks).get(uri).map(|(t, _)| crypto::now() - *t)
}

fn pick_key<'a>(keys: &'a [Value], kid: Option<&str>, alg: Algorithm) -> Option<&'a Value> {
    let (want_kty, want_alg) = if alg == Algorithm::RS256 { ("RSA", "RS256") } else { ("EC", "ES256") };
    let ok = |k: &&Value| {
        k.get("kty").and_then(Value::as_str) == Some(want_kty)
            && k.get("use").and_then(Value::as_str).is_none_or(|u| u == "sig")
            && k.get("alg").and_then(Value::as_str).is_none_or(|a| a == want_alg)
    };
    match kid {
        Some(kid) => keys.iter().filter(ok).find(|k| k.get("kid").and_then(Value::as_str) == Some(kid)),
        None => {
            let mut it = keys.iter().filter(ok);
            let first = it.next();
            if it.next().is_none() {
                first
            } else {
                None
            }
        }
    }
}

fn decoding_key(k: &Value, alg: Algorithm) -> Result<DecodingKey, String> {
    let s = |f: &str| k.get(f).and_then(Value::as_str).ok_or_else(|| format!("jwk lacks {f}"));
    match alg {
        Algorithm::RS256 => DecodingKey::from_rsa_components(s("n")?, s("e")?).map_err(|e| e.to_string()),
        _ => {
            if k.get("crv").and_then(Value::as_str) != Some("P-256") {
                return Err("only P-256 EC keys are supported".into());
            }
            DecodingKey::from_ec_components(s("x")?, s("y")?).map_err(|e| e.to_string())
        }
    }
}

/// The verified facts about a person at an identity provider.
#[derive(Clone, Debug)]
pub struct ExternalIdentity {
    /// Stable account id at the provider (Microsoft: `tid.oid`). Never an e-mail address.
    pub subject: String,
    pub email: Option<String>,
    /// True only when the provider vouches for the address (`email_verified`). Never true for Microsoft.
    pub email_trusted: bool,
    pub hd: Option<String>,
}

pub async fn verify_id_token(
    http: &dyn UpstreamHttp,
    cache: &UpstreamCache,
    idp: &IdentityProvider,
    disc: &Discovery,
    token: &str,
    expected_nonce: &str,
) -> Result<ExternalIdentity, String> {
    let header = decode_header(token).map_err(|e| format!("unreadable id_token: {e}"))?;
    let alg = match header.alg {
        a @ (Algorithm::RS256 | Algorithm::ES256) => a,
        a => return Err(format!("unsupported id_token algorithm {a:?}")),
    };
    let mut keys = fetch_jwks(http, cache, &disc.jwks_uri, false).await?;
    if pick_key(&keys, header.kid.as_deref(), alg).is_none() && jwks_age(cache, &disc.jwks_uri).map_or(true, |a| a >= JWKS_MIN_REFETCH) {
        keys = fetch_jwks(http, cache, &disc.jwks_uri, true).await?; // key rotation at the provider
    }
    let jwk = pick_key(&keys, header.kid.as_deref(), alg).ok_or("id_token signing key not found at the provider")?;
    let key = decoding_key(jwk, alg)?;
    let mut v = Validation::new(alg);
    v.set_audience(&[idp.client_id.as_str()]);
    v.set_required_spec_claims(&["exp", "aud", "iss", "sub"]);
    v.leeway = 60;
    v.validate_nbf = true;
    let claims = decode::<Value>(token, &key, &v).map_err(|e| format!("id_token rejected: {e}"))?.claims;
    let s = |k: &str| claims.get(k).and_then(Value::as_str).filter(|x| !x.is_empty());

    let iss = s("iss").ok_or("missing iss")?;
    let subject = if idp.kind == "microsoft" {
        let (tid, oid) = (s("tid").ok_or("missing tid")?, s("oid").ok_or("missing oid")?);
        if iss != format!("https://login.microsoftonline.com/{tid}/v2.0") {
            return Err("issuer does not match the token's tenant".into());
        }
        match idp.tenant.as_deref().unwrap_or("common") {
            "common" => {}
            "organizations" if tid != CONSUMERS_TENANT => {}
            "consumers" if tid == CONSUMERS_TENANT => {}
            t if t == tid => {}
            t => return Err(format!("tenant {tid} is not allowed by this provider (configured: {t})")),
        }
        format!("{tid}.{oid}")
    } else {
        if iss.trim_end_matches('/') != disc.issuer.trim_end_matches('/') {
            return Err("issuer mismatch".into());
        }
        s("sub").ok_or("missing sub")?.to_string()
    };
    if !s("nonce").map_or(false, |n| crypto::ct_eq(n, expected_nonce)) {
        return Err("nonce mismatch".into());
    }
    let verified = match claims.get("email_verified") {
        Some(Value::Bool(b)) => *b,
        Some(Value::String(t)) => t == "true",
        _ => false,
    };
    let email = s("email").or_else(|| if idp.kind == "microsoft" { s("preferred_username") } else { None }).map(|e| e.trim().to_lowercase());
    Ok(ExternalIdentity {
        subject,
        email_trusted: verified && idp.kind != "microsoft" && email.is_some(),
        email,
        hd: s("hd").map(|h| h.to_lowercase()),
    })
}

#[cfg(test)]
mod tests {
    use super::{check_url, pick_key};
    use jsonwebtoken::Algorithm;
    use serde_json::json;

    #[test]
    fn jwks_selection_ignores_unknown_keys_and_enforces_declared_alg() {
        let keys = vec![
            json!({"kty":"AKP","alg":"ML-DSA-65","kid":"pq","use":"sig"}),
            json!({"kty":"EC","crv":"P-256","alg":"RS256","kid":"wrong-alg","use":"sig"}),
            json!({"kty":"EC","crv":"P-256","alg":"ES256","kid":"right","use":"sig"}),
            json!({"kty":"EC","crv":"P-256","kid":"implicit","use":"sig"}),
        ];
        assert!(pick_key(&keys, Some("pq"), Algorithm::ES256).is_none(), "unknown key types are ignored");
        assert!(pick_key(&keys, Some("wrong-alg"), Algorithm::ES256).is_none(), "conflicting JWK alg is not accepted");
        assert_eq!(pick_key(&keys, Some("right"), Algorithm::ES256).unwrap()["kid"], "right");
        assert_eq!(pick_key(&keys, Some("implicit"), Algorithm::ES256).unwrap()["kid"], "implicit", "alg remains optional in JWK for compatibility");
    }

    #[test]
    fn only_https_or_localhost_is_contacted() {
        assert!(check_url("https://accounts.google.com/x").is_ok());
        assert!(check_url("http://localhost:9000/x").is_ok());
        assert!(check_url("http://127.0.0.1/x").is_ok());
        assert!(check_url("http://accounts.example.com/x").is_err());
        assert!(check_url("file:///etc/passwd").is_err());
        assert!(check_url("ftp://example.com").is_err());
        assert!(check_url("not a url").is_err());
    }
}
