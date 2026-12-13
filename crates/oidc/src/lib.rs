//! OpenID Connect provider endpoints, wire-compatible with Keycloak's URL layout:
//! `/realms/{realm}/protocol/openid-connect/{auth,token,certs,userinfo,revoke,token/introspect}`.
mod authorize;
mod broker;
mod csrf;
mod keys;
mod limiter;
mod mfa;
mod passkey;
mod token;
pub mod upstream;

use axum::{
    extract::{ConnectInfo, Path, Request, State},
    http::{header, HeaderName, HeaderValue, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
    Router,
};
use rampart_core::Store;
use serde_json::{json, Value};
use std::{net::SocketAddr, sync::Arc};

pub struct AppState {
    pub store: Arc<dyn Store>,
    /// Externally visible base URL, e.g. `https://id.example.com` (no trailing slash needed).
    pub issuer_base: String,
    /// Take the client IP from the right-most `X-Forwarded-For` entry. Enable only behind a proxy you control.
    pub trust_proxy: bool,
    /// Seals signing keys at rest when set.
    pub master_key: Option<rampart_core::keyring::MasterKey>,
    pub(crate) limiter: limiter::Limiter,
    pub(crate) ceremonies: passkey::Ceremonies,
    pub(crate) mfa: mfa::Mfa,
    /// Outbound HTTP used for social login; replaceable in tests.
    pub http: Arc<dyn upstream::UpstreamHttp>,
    pub(crate) upstream: upstream::UpstreamCache,
    pub(crate) broker: broker::Broker,
    /// Signs pre-login CSRF tokens. Random per process; pre-login state is already per-instance.
    pub(crate) csrf_secret: String,
}

/// Client IP as seen by the throttle; stamped on every request by `stamp_ip`.
#[derive(Clone)]
pub(crate) struct ClientIp(pub String);

async fn stamp_ip(State(st): State<Shared>, mut req: Request, next: Next) -> Response {
    let peer = req.extensions().get::<ConnectInfo<SocketAddr>>().map(|c| c.0.ip().to_string());
    let ip = if st.trust_proxy {
        req.headers().get("x-forwarded-for").and_then(|v| v.to_str().ok()).and_then(|v| v.rsplit(',').next()).map(|v| v.trim().to_string()).or(peer)
    } else {
        peer
    };
    req.extensions_mut().insert(ClientIp(ip.unwrap_or_else(|| "unknown".into())));
    next.run(req).await
}

async fn harden_response(req: Request, next: Next) -> Response {
    let mut resp = next.run(req).await;
    let h = resp.headers_mut();
    for (name, value) in [
        ("x-content-type-options", "nosniff"),
        ("cross-origin-opener-policy", "same-origin"),
        ("cross-origin-embedder-policy", "require-corp"),
        ("cross-origin-resource-policy", "same-origin"),
        ("permissions-policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=(), serial=(), bluetooth=(), publickey-credentials-get=(self), publickey-credentials-create=(self)"),
    ] {
        let name = HeaderName::from_static(name);
        if !h.contains_key(&name) {
            h.insert(name, HeaderValue::from_static(value));
        }
    }
    resp
}

impl AppState {
    pub fn new(store: Arc<dyn Store>, issuer_base: impl Into<String>, trust_proxy: bool) -> Self {
        Self {
            store,
            issuer_base: issuer_base.into(),
            trust_proxy,
            master_key: None,
            limiter: limiter::Limiter::default(),
            ceremonies: passkey::Ceremonies::default(),
            mfa: mfa::Mfa::default(),
            http: Arc::new(upstream::ReqwestHttp::new()),
            upstream: upstream::UpstreamCache::default(),
            broker: broker::Broker::default(),
            csrf_secret: rampart_core::crypto::random_token(32),
        }
    }
    pub fn with_http(mut self, http: Arc<dyn upstream::UpstreamHttp>) -> Self {
        self.http = http;
        self
    }
    pub fn with_master_key(mut self, key: Option<rampart_core::keyring::MasterKey>) -> Self {
        self.master_key = key;
        self
    }
    pub(crate) fn secure_cookies(&self) -> bool {
        self.issuer_base.starts_with("https://")
    }
    pub fn issuer(&self, realm: &str) -> String {
        format!("{}/realms/{}", self.issuer_base.trim_end_matches('/'), realm)
    }
}

pub type Shared = Arc<AppState>;

pub fn router(state: Shared) -> Router {
    let p = "/realms/:realm/protocol/openid-connect";
    Router::new()
        .route("/realms/:realm/.well-known/openid-configuration", get(discovery))
        .route(&format!("{p}/certs"), get(certs))
        .route(&format!("{p}/auth"), get(authorize::show).post(authorize::submit))
        .route(&format!("{p}/token"), post(token::token).options(token::token_options))
        .route(&format!("{p}/userinfo"), get(token::userinfo).post(token::userinfo))
        .route(&format!("{p}/token/introspect"), post(token::introspect))
        .route(&format!("{p}/revoke"), post(token::revoke))
        .route(&format!("{p}/logout"), get(authorize::logout).post(authorize::logout))
        .route("/realms/:realm/account", get(passkey::account_show).post(passkey::account_login))
        .route("/realms/:realm/account/passkeys/register/start", post(passkey::reg_start))
        .route("/realms/:realm/account/passkeys/register/finish", post(passkey::reg_finish))
        .route("/realms/:realm/account/passkeys/delete", post(passkey::pk_delete))
        .route("/realms/:realm/account/totp/start", post(mfa::account_start))
        .route("/realms/:realm/account/totp/disable", post(mfa::account_disable))
        .route("/realms/:realm/account/totp/recovery", post(mfa::account_recovery))
        .route("/realms/:realm/mfa/verify", post(mfa::verify))
        .route("/realms/:realm/mfa/enroll", post(mfa::enroll))
        .route("/realms/:realm/mfa/continue", post(mfa::finish))
        .route(&format!("{p}/passkey/start"), post(passkey::login_start))
        .route(&format!("{p}/passkey/finish"), post(passkey::login_finish))
        .route("/realms/:realm/static/passkey.js", get(passkey::script))
        .route("/realms/:realm/broker/:alias/login", get(broker::login))
        .route("/realms/:realm/broker/:alias/callback", get(broker::callback))
        .route("/realms/:realm/broker/:alias/link", post(broker::link))
        .layer(middleware::from_fn_with_state(state.clone(), stamp_ip))
        .layer(middleware::from_fn(harden_response))
        .with_state(state)
}

pub(crate) fn internal<E: std::fmt::Display>(e: E) -> Response {
    tracing::error!("internal error: {e}");
    (StatusCode::INTERNAL_SERVER_ERROR, "internal error").into_response()
}

pub(crate) fn json_nostore(status: StatusCode, v: Value) -> Response {
    (status, [(header::CACHE_CONTROL, "no-store"), (header::PRAGMA, "no-cache")], axum::Json(v)).into_response()
}

async fn discovery(State(st): State<Shared>, Path(realm): Path<String>) -> Response {
    match st.store.get_realm(&realm) {
        Ok(Some(_)) => {}
        Ok(None) => return json_nostore(StatusCode::NOT_FOUND, json!({"error":"realm_not_found"})),
        Err(e) => return internal(e),
    }
    let iss = st.issuer(&realm);
    let p = format!("{iss}/protocol/openid-connect");
    axum::Json(json!({
        "issuer": iss,
        "authorization_endpoint": format!("{p}/auth"),
        "token_endpoint": format!("{p}/token"),
        "userinfo_endpoint": format!("{p}/userinfo"),
        "jwks_uri": format!("{p}/certs"),
        "introspection_endpoint": format!("{p}/token/introspect"),
        "revocation_endpoint": format!("{p}/revoke"),
        "end_session_endpoint": format!("{p}/logout"),
        "response_types_supported": ["code"],
        "response_modes_supported": ["query"],
        "grant_types_supported": ["authorization_code", "refresh_token", "client_credentials", "urn:ietf:params:oauth:grant-type:token-exchange"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["ES256"],
        "scopes_supported": ["openid", "profile", "email", "offline_access"],
        "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post", "none"],
        "code_challenge_methods_supported": ["S256"],
        "claims_supported": ["sub", "iss", "aud", "exp", "iat", "auth_time", "nonce", "preferred_username", "email", "groups", "realm_access", "act"],
        "authorization_response_iss_parameter_supported": true
    }))
    .into_response()
}

async fn certs(State(st): State<Shared>, Path(realm): Path<String>) -> Response {
    let rl = match st.store.get_realm(&realm) {
        Ok(Some(r)) => r,
        Ok(None) => return json_nostore(StatusCode::NOT_FOUND, json!({"error":"realm_not_found"})),
        Err(e) => return internal(e),
    };
    match keys::load(&st, &rl) {
        Ok(k) => axum::Json(k.jwks()).into_response(),
        Err(e) => internal(e),
    }
}
