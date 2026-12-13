//! Admin surface: a bearer-token REST API and a server-rendered console.
//! Both speak the same declarative `RealmSpec`, so `PUT /admin/realms/{realm}?dry_run=true`, the console's
//! "Preview changes" and `rampart apply --dry-run` produce the same plan.
mod ui;

use axum::{
    extract::{ConnectInfo, Path, Query, Request, State},
    http::{header, HeaderMap, HeaderName, HeaderValue, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{delete, get, post, put},
    Json, Router,
};
use rampart_core::{
    audit, crypto,
    keyring::{self, MasterKey},
    limiter::Limiter,
    spec::{self, Action, RealmSpec, SpecError},
    Store,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{collections::HashMap, net::SocketAddr, sync::Arc, sync::Mutex};

pub struct AdminState {
    pub store: Arc<dyn Store>,
    pub token: String,
    secure_cookies: bool,
    trust_proxy: bool,
    sessions: Mutex<HashMap<String, ui::UiSession>>,
    limiter: Limiter,
    master_key: Option<MasterKey>,
    issuer_base: String,
    csrf_secret: String,
}

impl AdminState {
    /// `secure_cookies`: set the `Secure` flag (true when served over https).
    /// `trust_proxy`: read the client IP from the right-most `X-Forwarded-For` entry.
    pub fn new(store: Arc<dyn Store>, token: String, secure_cookies: bool, trust_proxy: bool) -> Self {
        Self {
            store,
            token,
            secure_cookies,
            trust_proxy,
            sessions: Mutex::new(HashMap::new()),
            limiter: Limiter::default(),
            master_key: None,
            issuer_base: String::new(),
            csrf_secret: crypto::random_token(32),
        }
    }

    /// Public base URL, shown to admins as the redirect URI to register at identity providers.
    pub fn with_issuer_base(mut self, base: String) -> Self {
        self.issuer_base = base;
        self
    }

    /// Needed to rotate keys when signing keys are sealed at rest.
    pub fn with_master_key(mut self, key: Option<MasterKey>) -> Self {
        self.master_key = key;
        self
    }
}

type Shared = Arc<AdminState>;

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

pub fn router(st: Shared) -> Router {
    Router::new()
        .route("/admin/realms/:realm", put(put_realm).get(get_realm))
        .route("/admin/realms/:realm/clients", get(list_clients))
        .route("/admin/realms/:realm/users", get(list_users))
        .route("/admin/realms/:realm/users/:id", delete(delete_user_api))
        .route("/admin/realms/:realm/users/:id/totp", delete(reset_totp_api))
        .route("/admin/realms/:realm/audit", get(list_audit))
        .route("/admin/realms/:realm/keys", get(list_keys_api))
        .route("/admin/realms/:realm/keys/rotate", post(rotate_key_api))
        .merge(ui::routes())
        .layer(middleware::from_fn_with_state(st.clone(), stamp_ip))
        .layer(middleware::from_fn(harden_response))
        .with_state(st)
}

fn authorized(st: &AdminState, h: &HeaderMap) -> bool {
    let given = h.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("Bearer "));
    !st.token.is_empty() && given.map_or(false, |g| crypto::ct_eq(g, &st.token))
}

fn deny() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        [(header::WWW_AUTHENTICATE, "Bearer")],
        Json(json!({"error": "unauthorized", "hint": "send 'Authorization: Bearer <admin token>'"})),
    )
        .into_response()
}

fn fail(status: StatusCode, msg: impl ToString) -> Response {
    (status, Json(json!({"error": msg.to_string()}))).into_response()
}

#[derive(Deserialize, Default)]
struct PutQuery {
    #[serde(default)]
    dry_run: bool,
}

async fn put_realm(State(st): State<Shared>, Path(realm): Path<String>, Query(q): Query<PutQuery>, h: HeaderMap, body: String) -> Response {
    if !authorized(&st, &h) {
        return deny();
    }
    let spec = match RealmSpec::from_yaml(&body) {
        Ok(s) => s,
        Err(e) => return fail(StatusCode::BAD_REQUEST, e),
    };
    if spec.realm != realm {
        return fail(StatusCode::BAD_REQUEST, format!("body realm '{}' does not match URL realm '{realm}'", spec.realm));
    }
    let store = st.store.clone();
    let master = st.master_key.clone();
    let dry = q.dry_run;
    // hashing is CPU heavy: keep it off the async workers
    match tokio::task::spawn_blocking(move || spec::apply_with(store.as_ref(), &spec, dry, master.as_ref())).await {
        Ok(Ok(changes)) => {
            if !dry {
                let n = |a: Action| changes.iter().filter(|c| c.action == a).count();
                audit::log(
                    st.store.as_ref(),
                    Some(&realm),
                    "admin-api",
                    "realm.apply",
                    &format!("create={} update={}", n(Action::Create), n(Action::Update)),
                );
            }
            Json(json!({"dry_run": dry, "changes": changes})).into_response()
        }
        Ok(Err(e @ SpecError::Invalid(_))) => fail(StatusCode::UNPROCESSABLE_ENTITY, e),
        Ok(Err(e)) => {
            tracing::error!("{e}");
            fail(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
        }
        Err(_) => fail(StatusCode::INTERNAL_SERVER_ERROR, "internal error"),
    }
}

fn read<T>(st: &AdminState, h: &HeaderMap, f: impl FnOnce(&dyn Store) -> Result<T, rampart_core::StoreError>) -> Result<T, Response> {
    if !authorized(st, h) {
        return Err(deny());
    }
    f(st.store.as_ref()).map_err(|e| {
        tracing::error!("{e}");
        fail(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
    })
}

async fn get_realm(State(st): State<Shared>, Path(realm): Path<String>, h: HeaderMap) -> Response {
    match read(&st, &h, |s| s.get_realm(&realm)) {
        Err(r) => r,
        Ok(None) => fail(StatusCode::NOT_FOUND, "realm not found"),
        Ok(Some(r)) => Json(json!({
            "realm": r.name, "display_name": r.display_name,
            "access_token_ttl_secs": r.access_token_ttl_secs, "refresh_token_ttl_secs": r.refresh_token_ttl_secs,
            "require_totp": r.require_totp
        }))
        .into_response(),
    }
}

async fn list_clients(State(st): State<Shared>, Path(realm): Path<String>, h: HeaderMap) -> Response {
    match read(&st, &h, |s| s.list_clients(&realm)) {
        Err(r) => r,
        Ok(v) => Json(
            v.into_iter()
                .map(|c| {
                    json!({"client_id": c.client_id, "public": c.public, "redirect_uris": c.redirect_uris, "web_origins": c.web_origins, "roles": st.store.client_roles(&realm, &c.client_id).unwrap_or_default()})
                })
                .collect::<Vec<Value>>(),
        )
        .into_response(),
    }
}

async fn list_users(State(st): State<Shared>, Path(realm): Path<String>, h: HeaderMap) -> Response {
    match read(&st, &h, |s| s.list_users(&realm)) {
        Err(r) => r,
        Ok(v) => Json(
            v.into_iter()
                .map(|u| {
                    let totp = st.store.get_totp(&realm, &u.id).ok().flatten();
                    json!({
                        "id": u.id, "username": u.username, "email": u.email, "enabled": u.enabled,
                        "has_password": u.password_hash.is_some(),
                        "totp_enabled": totp.is_some(),
                        "totp_recovery_count": totp.map(|t| t.recovery_count).unwrap_or(0),
                        "roles": st.store.user_roles(&realm, &u.id).unwrap_or_default(),
                        "groups": st.store.user_groups(&realm, &u.id).unwrap_or_default()
                    })
                })
                .collect::<Vec<Value>>(),
        )
        .into_response(),
    }
}

async fn delete_user_api(State(st): State<Shared>, Path((realm, id)): Path<(String, String)>, h: HeaderMap) -> Response {
    let found = match read(&st, &h, |s| {
        let name = s.get_user_by_id(&realm, &id)?.map(|u| u.username);
        Ok(match name {
            Some(n) => s.delete_user(&realm, &id)?.then_some(n),
            None => None,
        })
    }) {
        Ok(f) => f,
        Err(r) => return r,
    };
    match found {
        Some(name) => {
            audit::log(st.store.as_ref(), Some(&realm), "admin-api", "user.delete", &name);
            StatusCode::NO_CONTENT.into_response()
        }
        None => fail(StatusCode::NOT_FOUND, "user not found"),
    }
}

async fn reset_totp_api(State(st): State<Shared>, Path((realm, id)): Path<(String, String)>, h: HeaderMap) -> Response {
    if !authorized(&st, &h) {
        return deny();
    }
    let username = match st.store.get_user_by_id(&realm, &id) {
        Ok(Some(u)) => u.username,
        Ok(None) => return fail(StatusCode::NOT_FOUND, "user not found"),
        Err(e) => {
            tracing::error!("{e}");
            return fail(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
        }
    };
    let deleted = match st.store.delete_totp(&realm, &id) {
        Ok(d) => d,
        Err(e) => {
            tracing::error!("{e}");
            return fail(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
        }
    };
    if !deleted {
        return fail(StatusCode::NOT_FOUND, "totp not enrolled");
    }
    if let Err(e) = st.store.revoke_user_grants(&realm, &id) {
        tracing::error!("{e}");
        return fail(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
    }
    audit::log(st.store.as_ref(), Some(&realm), "admin-api", "user.totp_reset", &username);
    StatusCode::NO_CONTENT.into_response()
}

async fn list_keys_api(State(st): State<Shared>, Path(realm): Path<String>, h: HeaderMap) -> Response {
    match read(&st, &h, |s| s.list_keys(&realm)) {
        Err(r) => r,
        Ok(v) => Json(
            v.into_iter()
                .map(|k| json!({"id": k.id, "created_at": k.created_at, "retired_at": k.retired_at, "encrypted": keyring::is_sealed(&k.pem)}))
                .collect::<Vec<Value>>(),
        )
        .into_response(),
    }
}

async fn rotate_key_api(State(st): State<Shared>, Path(realm): Path<String>, h: HeaderMap) -> Response {
    if !authorized(&st, &h) {
        return deny();
    }
    match st.store.get_realm(&realm) {
        Ok(Some(_)) => {}
        Ok(None) => return fail(StatusCode::NOT_FOUND, "realm not found"),
        Err(e) => {
            tracing::error!("{e}");
            return fail(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
        }
    }
    match keyring::rotate(st.store.as_ref(), st.master_key.as_ref(), &realm, crypto::now()) {
        Ok(()) => {
            audit::log(st.store.as_ref(), Some(&realm), "admin-api", "key.rotate", "manual");
            Json(json!({"rotated": true})).into_response()
        }
        Err(e) => {
            tracing::error!("key rotation: {e}");
            fail(StatusCode::INTERNAL_SERVER_ERROR, "key rotation failed")
        }
    }
}

async fn list_audit(State(st): State<Shared>, Path(realm): Path<String>, h: HeaderMap) -> Response {
    match read(&st, &h, |s| s.list_audit(Some(&realm), 200)) {
        Err(r) => r,
        Ok(v) => Json(v.into_iter().map(|e| json!({"ts": e.ts, "actor": e.actor, "action": e.action, "detail": e.detail})).collect::<Vec<Value>>())
            .into_response(),
    }
}
