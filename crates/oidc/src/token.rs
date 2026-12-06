use crate::{authorize::verify_pw, json_nostore, keys, ClientIp, Shared};
use axum::{
    extract::{Path, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Extension, Form,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use rampart_core::limiter::{MAX_CLIENT_FAILS, MAX_IP_FAILS};
use rampart_core::store::RefreshTake;
use rampart_core::{crypto, model::*};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

#[derive(Deserialize, Default)]
pub struct TokenForm {
    grant_type: Option<String>,
    code: Option<String>,
    redirect_uri: Option<String>,
    code_verifier: Option<String>,
    refresh_token: Option<String>,
    scope: Option<String>,
    client_id: Option<String>,
    client_secret: Option<String>,
    token: Option<String>,
}

pub struct OAuthErr {
    status: StatusCode,
    error: &'static str,
    desc: String,
    retry_after: Option<i64>,
}
type R<T> = Result<T, OAuthErr>;

impl OAuthErr {
    fn bad(error: &'static str, desc: &str) -> Self {
        Self { status: StatusCode::BAD_REQUEST, error, desc: desc.into(), retry_after: None }
    }
    fn client(desc: &str) -> Self {
        Self { status: StatusCode::UNAUTHORIZED, error: "invalid_client", desc: desc.into(), retry_after: None }
    }
    fn bearer(desc: &str) -> Self {
        Self { status: StatusCode::UNAUTHORIZED, error: "invalid_token", desc: desc.into(), retry_after: None }
    }
    fn throttled(secs: i64) -> Self {
        Self {
            status: StatusCode::TOO_MANY_REQUESTS,
            error: "too_many_requests",
            desc: "too many failed client authentications; retry later".into(),
            retry_after: Some(secs),
        }
    }
}
impl IntoResponse for OAuthErr {
    fn into_response(self) -> Response {
        let www = match self.error {
            "invalid_client" => Some("Basic realm=\"rampart\""),
            "invalid_token" => Some("Bearer error=\"invalid_token\""),
            _ => None,
        };
        let mut r = json_nostore(self.status, json!({"error": self.error, "error_description": self.desc}));
        if let Some(w) = www {
            r.headers_mut().insert(header::WWW_AUTHENTICATE, w.parse().unwrap());
        }
        if let Some(secs) = self.retry_after {
            if let Ok(hv) = secs.to_string().parse() {
                r.headers_mut().insert(header::RETRY_AFTER, hv);
            }
        }
        r
    }
}
fn ierr<E: std::fmt::Display>(e: E) -> OAuthErr {
    tracing::error!("internal error: {e}");
    OAuthErr { status: StatusCode::INTERNAL_SERVER_ERROR, error: "server_error", desc: "internal error".into(), retry_after: None }
}

#[derive(Serialize, Deserialize)]
struct AccessClaims {
    iss: String,
    sub: String,
    aud: String,
    azp: String,
    exp: i64,
    iat: i64,
    jti: String,
    typ: String,
    scope: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    preferred_username: Option<String>,
}

#[derive(Serialize)]
struct IdClaims {
    iss: String,
    sub: String,
    aud: String,
    exp: i64,
    iat: i64,
    auth_time: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    nonce: Option<String>,
    preferred_username: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    email: Option<String>,
}

fn formdec(s: &str) -> String {
    url::form_urlencoded::parse(format!("v={s}").as_bytes()).next().map(|(_, v)| v.into_owned()).unwrap_or_default()
}

async fn authenticate_client(st: &Shared, realm: &str, h: &HeaderMap, f: &TokenForm, ip: &str) -> R<Client> {
    let basic = h.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("Basic "));
    let (id, secret) = match basic {
        Some(b64) => {
            let raw = STANDARD.decode(b64.trim()).map_err(|_| OAuthErr::client("malformed basic auth"))?;
            let raw = String::from_utf8(raw).map_err(|_| OAuthErr::client("malformed basic auth"))?;
            let (i, s) = raw.split_once(':').ok_or_else(|| OAuthErr::client("malformed basic auth"))?;
            (formdec(i), Some(formdec(s)))
        }
        None => (
            f.client_id.clone().ok_or_else(|| OAuthErr::client("client authentication required"))?,
            f.client_secret.clone(),
        ),
    };
    // failed secret checks are throttled per (client, source IP) and per source IP, before any hashing
    let now = crypto::now();
    let (ckey, ikey) = (format!("c:{realm}:{id}:{ip}"), format!("ip:{ip}"));
    if let Some(secs) = st.limiter.blocked(&ckey, MAX_CLIENT_FAILS, now).max(st.limiter.blocked(&ikey, MAX_IP_FAILS, now)) {
        return Err(OAuthErr::throttled(secs));
    }
    let fail = |why: &str| {
        st.limiter.fail(&ckey, now);
        st.limiter.fail(&ikey, now);
        rampart_core::audit::log(st.store.as_ref(), Some(realm), &id, "client.auth_failure", &format!("{why}; ip={ip}"));
        OAuthErr::client("invalid client credentials")
    };
    let Some(client) = st.store.get_client(realm, &id).map_err(ierr)? else {
        // burn comparable CPU so unknown and known clients look alike
        let _ = verify_pw(secret.unwrap_or_default(), None).await;
        return Err(fail("unknown client"));
    };
    if client.public {
        return Ok(client);
    }
    let Some(secret) = secret else { return Err(fail("no secret")) };
    if !verify_pw(secret, client.secret_hash.clone()).await {
        return Err(fail("bad secret"));
    }
    st.limiter.clear(&ckey);
    Ok(client)
}

fn realm_of(st: &Shared, realm: &str) -> R<Realm> {
    st.store.get_realm(realm).map_err(ierr)?.ok_or_else(|| OAuthErr::bad("invalid_request", "unknown realm"))
}

fn has_scope(scope: &str, s: &str) -> bool {
    scope.split_whitespace().any(|x| x == s)
}

fn issue(
    st: &Shared,
    rl: &Realm,
    client: &Client,
    user: Option<&User>,
    scope: &str,
    nonce: Option<String>,
    auth_time: i64,
    with_refresh: bool,
    family: Option<String>,
    sid: Option<String>,
) -> R<Value> {
    let key = keys::load(st, rl).map_err(ierr)?;
    let iss = st.issuer(&rl.name);
    let now = crypto::now();
    let sub = user.map(|u| u.id.clone()).unwrap_or_else(|| client.client_id.clone());
    let at = AccessClaims {
        iss: iss.clone(),
        sub: sub.clone(),
        aud: client.client_id.clone(),
        azp: client.client_id.clone(),
        exp: now + rl.access_token_ttl_secs,
        iat: now,
        jti: crypto::random_token(12),
        typ: "access".into(),
        scope: scope.into(),
        preferred_username: user.map(|u| u.username.clone()),
    };
    let mut resp = json!({
        "access_token": key.sign(&at).map_err(ierr)?,
        "token_type": "Bearer",
        "expires_in": rl.access_token_ttl_secs,
        "scope": scope,
    });
    if let Some(u) = user {
        if has_scope(scope, "openid") {
            let id = IdClaims {
                iss,
                sub,
                aud: client.client_id.clone(),
                exp: now + rl.access_token_ttl_secs,
                iat: now,
                auth_time,
                nonce,
                preferred_username: u.username.clone(),
                email: if has_scope(scope, "email") { u.email.clone() } else { None },
            };
            resp["id_token"] = json!(key.sign_alg(&client.id_token_signed_response_alg, &id).map_err(ierr)?);
        }
        if with_refresh {
            let rt = crypto::random_token(32);
            st.store
                .save_refresh(&RefreshToken {
                    token_hash: crypto::sha256_b64(&rt),
                    realm: rl.name.clone(),
                    client_id: client.client_id.clone(),
                    user_id: u.id.clone(),
                    scope: scope.into(),
                    expires_at: now + rl.refresh_token_ttl_secs,
                    auth_time,
                    family: family.unwrap_or_else(|| crypto::random_token(16)),
                    sid: if has_scope(scope, "offline_access") { None } else { sid },
                })
                .map_err(ierr)?;
            resp["refresh_token"] = json!(rt);
            resp["refresh_expires_in"] = json!(rl.refresh_token_ttl_secs);
        }
    }
    Ok(resp)
}

pub async fn token(State(st): State<Shared>, Path(realm): Path<String>, headers: HeaderMap, Extension(ip): Extension<ClientIp>, Form(f): Form<TokenForm>) -> Response {
    match token_inner(&st, &realm, &headers, f, &ip.0).await {
        Ok(v) => json_nostore(StatusCode::OK, v),
        Err(e) => e.into_response(),
    }
}

async fn token_inner(st: &Shared, realm: &str, h: &HeaderMap, f: TokenForm, ip: &str) -> R<Value> {
    let rl = realm_of(st, realm)?;
    let client = authenticate_client(st, realm, h, &f, ip).await?;
    match f.grant_type.as_deref() {
        Some("authorization_code") => {
            let code = f.code.as_deref().ok_or_else(|| OAuthErr::bad("invalid_request", "code is required"))?;
            let ac = st
                .store
                .take_auth_code(&crypto::sha256_b64(code))
                .map_err(ierr)?
                .ok_or_else(|| OAuthErr::bad("invalid_grant", "invalid, expired or already used code"))?;
            let grant = |m: &str| OAuthErr::bad("invalid_grant", m);
            if ac.realm != rl.name || ac.client_id != client.client_id || ac.expires_at < crypto::now() {
                return Err(grant("invalid, expired or already used code"));
            }
            if f.redirect_uri.as_deref() != Some(ac.redirect_uri.as_str()) {
                return Err(grant("redirect_uri does not match the authorization request"));
            }
            let verifier = f.code_verifier.as_deref().ok_or_else(|| OAuthErr::bad("invalid_request", "code_verifier is required"))?;
            if !crypto::pkce_s256_matches(verifier, &ac.code_challenge) {
                return Err(grant("PKCE verification failed"));
            }
            let user = st
                .store
                .get_user_by_id(realm, &ac.user_id)
                .map_err(ierr)?
                .filter(|u| u.enabled)
                .ok_or_else(|| grant("user no longer available"))?;
            issue(st, &rl, &client, Some(&user), &ac.scope, ac.nonce.clone(), ac.auth_time, true, None, ac.sid.clone())
        }
        Some("refresh_token") => {
            let tok = f.refresh_token.as_deref().ok_or_else(|| OAuthErr::bad("invalid_request", "refresh_token is required"))?;
            let rt = match st.store.take_refresh(&crypto::sha256_b64(tok)).map_err(ierr)? {
                RefreshTake::Fresh(rt) => rt,
                RefreshTake::Reused(family) => {
                    // a rotated-out token coming back means it leaked: kill every token of this login
                    st.store.delete_family(&family).map_err(ierr)?;
                    tracing::warn!("refresh token reuse detected in realm {realm}; token family revoked");
                    rampart_core::audit::log(st.store.as_ref(), Some(realm), &client.client_id, "token.reuse_detected", "refresh token family revoked");
                    return Err(OAuthErr::bad(
                        "invalid_grant",
                        "refresh token reuse detected; the session was revoked, please sign in again",
                    ));
                }
                RefreshTake::Unknown => return Err(OAuthErr::bad("invalid_grant", "invalid or expired refresh token")),
            };
            if rt.realm != rl.name || rt.client_id != client.client_id || rt.expires_at < crypto::now() {
                return Err(OAuthErr::bad("invalid_grant", "invalid or expired refresh token"));
            }
            let user = st
                .store
                .get_user_by_id(realm, &rt.user_id)
                .map_err(ierr)?
                .filter(|u| u.enabled)
                .ok_or_else(|| OAuthErr::bad("invalid_grant", "user no longer available"))?;
            let scope = match f.scope.as_deref() {
                None => rt.scope.clone(),
                Some(req) => {
                    if !req.split_whitespace().all(|s| has_scope(&rt.scope, s)) {
                        return Err(OAuthErr::bad("invalid_scope", "requested scope exceeds the original grant"));
                    }
                    req.to_string()
                }
            };
            issue(st, &rl, &client, Some(&user), &scope, None, rt.auth_time, true, Some(rt.family.clone()), rt.sid.clone())
        }
        Some("client_credentials") => {
            if client.public {
                return Err(OAuthErr::bad("unauthorized_client", "public clients cannot use client_credentials"));
            }
            issue(st, &rl, &client, None, "", None, 0, false, None, None)
        }
        _ => Err(OAuthErr::bad("unsupported_grant_type", "supported: authorization_code, refresh_token, client_credentials")),
    }
}

fn bearer(h: &HeaderMap) -> Option<&str> {
    h.get(header::AUTHORIZATION)?.to_str().ok()?.strip_prefix("Bearer ")
}

fn verified(st: &Shared, rl: &Realm, tok: &str) -> R<AccessClaims> {
    let key = keys::load(st, rl).map_err(ierr)?;
    let c: AccessClaims = key.verify(tok, &st.issuer(&rl.name)).map_err(|_| OAuthErr::bearer("invalid or expired token"))?;
    if c.typ != "access" {
        return Err(OAuthErr::bearer("not an access token"));
    }
    Ok(c)
}

pub async fn userinfo(State(st): State<Shared>, Path(realm): Path<String>, headers: HeaderMap) -> Response {
    let run = || -> R<Value> {
        let rl = realm_of(&st, &realm)?;
        let tok = bearer(&headers).ok_or_else(|| OAuthErr::bearer("missing bearer token"))?;
        let c = verified(&st, &rl, tok)?;
        let u = st
            .store
            .get_user_by_id(&realm, &c.sub)
            .map_err(ierr)?
            .filter(|u| u.enabled)
            .ok_or_else(|| OAuthErr::bearer("no such user"))?;
        let mut v = json!({"sub": u.id, "preferred_username": u.username});
        if has_scope(&c.scope, "email") {
            if let Some(e) = u.email {
                v["email"] = json!(e);
            }
        }
        Ok(v)
    };
    match run() {
        Ok(v) => json_nostore(StatusCode::OK, v),
        Err(e) => e.into_response(),
    }
}

pub async fn introspect(State(st): State<Shared>, Path(realm): Path<String>, headers: HeaderMap, Extension(ip): Extension<ClientIp>, Form(f): Form<TokenForm>) -> Response {
    let run = async {
        let rl = realm_of(&st, &realm)?;
        let client = authenticate_client(&st, &realm, &headers, &f, &ip.0).await?;
        if client.public {
            return Err(OAuthErr::client("introspection requires a confidential client"));
        }
        let Some(tok) = f.token.as_deref() else { return Ok(json!({"active": false})) };
        let Ok(c) = verified(&st, &rl, tok) else { return Ok(json!({"active": false})) };
        if c.sub != c.azp {
            let alive = st.store.get_user_by_id(&realm, &c.sub).map_err(ierr)?.map_or(false, |u| u.enabled);
            if !alive {
                return Ok(json!({"active": false}));
            }
        }
        Ok(json!({
            "active": true, "iss": c.iss, "sub": c.sub, "aud": c.aud, "client_id": c.azp,
            "exp": c.exp, "iat": c.iat, "scope": c.scope, "token_type": "Bearer",
            "username": c.preferred_username
        }))
    };
    match run.await {
        Ok(v) => json_nostore(StatusCode::OK, v),
        Err(e) => e.into_response(),
    }
}

pub async fn revoke(State(st): State<Shared>, Path(realm): Path<String>, headers: HeaderMap, Extension(ip): Extension<ClientIp>, Form(f): Form<TokenForm>) -> Response {
    let run = async {
        realm_of(&st, &realm)?;
        let client = authenticate_client(&st, &realm, &headers, &f, &ip.0).await?;
        if let Some(t) = f.token.as_deref() {
            st.store.delete_refresh(&crypto::sha256_b64(t), &realm, &client.client_id).map_err(ierr)?;
        }
        Ok::<_, OAuthErr>(())
    };
    match run.await {
        Ok(()) => (StatusCode::OK, [(header::CACHE_CONTROL, "no-store")]).into_response(),
        Err(e) => e.into_response(),
    }
}
