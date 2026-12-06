//! Passkeys (WebAuthn) on top of `webauthn-rs`.
//!
//! Flow is username-first: the user types a username, we return a challenge for the credentials
//! registered to that account. `webauthn-rs` documents that its standard passkey registration does
//! not require resident keys, so usernameless/discoverable login cannot be guaranteed; username-first
//! works with every authenticator. A passkey is verified with user verification required, so it is a
//! complete login on its own (possession + biometric/PIN).
use crate::authorize::{self, AuthParams, LoginFail};
use crate::{csrf, internal, json_nostore, ClientIp, Shared};
use axum::{
    extract::{Path, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Extension, Form, Json,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use rampart_core::{crypto, model::*};
use rampart_web as web;
use serde::Deserialize;
use serde_json::json;
use std::{collections::HashMap, sync::Mutex};
use webauthn_rs::prelude::{
    Passkey, PasskeyAuthentication, PasskeyRegistration, PublicKeyCredential, RegisterPublicKeyCredential, Url, Uuid, Webauthn, WebauthnBuilder,
};

const CEREMONY_TTL_SECS: i64 = 300;
const MAX_PASSKEYS: usize = 10;

pub(crate) enum Pending {
    Register(PasskeyRegistration),
    Login(PasskeyAuthentication),
}

struct Ceremony {
    realm: String,
    user_id: String,
    pending: Pending,
    expires_at: i64,
}

/// In-memory, single-use WebAuthn ceremony state (challenges). Per instance, like the login throttle.
#[derive(Default)]
pub struct Ceremonies {
    inner: Mutex<HashMap<String, Ceremony>>,
}

impl Ceremonies {
    fn put(&self, realm: &str, user_id: &str, pending: Pending) -> String {
        let now = crypto::now();
        let mut m = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        if m.len() > 10_000 {
            m.retain(|_, c| c.expires_at > now);
        }
        let cid = crypto::random_token(24);
        m.insert(cid.clone(), Ceremony { realm: realm.into(), user_id: user_id.into(), pending, expires_at: now + CEREMONY_TTL_SECS });
        cid
    }

    fn take(&self, cid: &str, realm: &str) -> Option<(String, Pending)> {
        let c = self.inner.lock().unwrap_or_else(|p| p.into_inner()).remove(cid)?;
        (c.realm == realm && c.expires_at >= crypto::now()).then_some((c.user_id, c.pending))
    }
}

fn jerr(status: StatusCode, msg: &str) -> Response {
    json_nostore(status, json!({ "error": msg }))
}

fn find_realm(st: &Shared, name: &str) -> Result<Realm, Response> {
    match st.store.get_realm(name) {
        Ok(Some(r)) => Ok(r),
        Ok(None) => Err(jerr(StatusCode::NOT_FOUND, "realm not found")),
        Err(e) => Err(internal(e)),
    }
}

fn webauthn_for(st: &Shared, rl: &Realm) -> Result<Webauthn, String> {
    let base = Url::parse(&st.issuer_base).map_err(|e| e.to_string())?;
    let origin = Url::parse(&base.origin().ascii_serialization()).map_err(|e| e.to_string())?;
    let host = origin.host_str().ok_or("the issuer URL has no host")?.to_string();
    if host.parse::<std::net::IpAddr>().is_ok() || host.starts_with('[') {
        return Err("passkeys need a domain name in the issuer URL (localhost or id.example.com), not an IP address".into());
    }
    WebauthnBuilder::new(&host, &origin).map_err(|e| e.to_string())?.rp_name(&rl.display_name).build().map_err(|e| e.to_string())
}

fn webauthn_or_503(st: &Shared, rl: &Realm) -> Result<Webauthn, Response> {
    webauthn_for(st, rl).map_err(|e| {
        tracing::error!("webauthn configuration: {e}");
        jerr(StatusCode::SERVICE_UNAVAILABLE, &e)
    })
}

/// Cookie-authenticated JSON endpoints refuse requests whose Origin is not ours (defence in depth
/// next to SameSite=Lax).
fn origin_ok(st: &Shared, h: &HeaderMap) -> bool {
    match h.get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
        None => true,
        Some(o) => Url::parse(&st.issuer_base).map(|u| u.origin().ascii_serialization() == o).unwrap_or(false),
    }
}

fn user_uuid(user_id: &str) -> Uuid {
    use sha2::{Digest, Sha256};
    let h = Sha256::digest(user_id.as_bytes());
    Uuid::from_slice(&h[..16]).expect("16 bytes")
}

pub(crate) fn require_user(st: &Shared, realm: &str, h: &HeaderMap) -> Result<User, Response> {
    if !origin_ok(st, h) {
        return Err(jerr(StatusCode::FORBIDDEN, "cross-origin request refused"));
    }
    match authorize::current_session(st, realm, h)? {
        Some((u, _)) => Ok(u),
        None => Err(jerr(StatusCode::UNAUTHORIZED, "sign in first")),
    }
}

fn load(st: &Shared, realm: &str, user_id: &str) -> Result<Vec<(PasskeyRecord, Passkey)>, Response> {
    let recs = st.store.list_passkeys(realm, user_id).map_err(internal)?;
    Ok(recs
        .into_iter()
        .filter_map(|r| match serde_json::from_str::<Passkey>(&r.data) {
            Ok(p) => Some((r, p)),
            Err(e) => {
                tracing::warn!("unreadable passkey {}: {e}", r.id);
                None
            }
        })
        .collect())
}

// ------------------------------------------------------------------ account page

pub async fn account_show(State(st): State<Shared>, Path(realm): Path<String>, headers: HeaderMap) -> Response {
    let rl = match st.store.get_realm(&realm) {
        Ok(Some(r)) => r,
        Ok(None) => return authorize::html(StatusCode::NOT_FOUND, web::error_page("Not found", "This realm does not exist.")),
        Err(e) => return internal(e),
    };
    match authorize::current_session(&st, &realm, &headers) {
        Err(r) => r,
        Ok(None) => account_login_response(&st, &rl, &headers, None, "", StatusCode::OK),
        Ok(Some((user, _))) => {
            let rows: Vec<web::PasskeyRow> = match st.store.list_passkeys(&realm, &user.id) {
                Ok(v) => v.into_iter().map(|k| web::PasskeyRow { id: k.id, name: k.name, created: web::ymd(k.created_at) }).collect(),
                Err(e) => return internal(e),
            };
            let totp = match st.store.get_totp(&realm, &user.id) {
                Ok(t) => web::TotpSummary { enabled: t.is_some(), recovery_count: t.map(|t| t.recovery_count).unwrap_or(0) },
                Err(e) => return internal(e),
            };
            let csrf = match crate::mfa::management_csrf(&st, &headers, &realm, &user) {
                Ok(c) => c,
                Err(r) => return r,
            };
            authorize::html(StatusCode::OK, web::account_page(&rl.display_name, &realm, &user.username, &rows, &totp, &csrf))
        }
    }
}

#[derive(Deserialize)]
pub struct AccountLogin {
    username: String,
    password: String,
    csrf: Option<String>,
}

fn account_login_response(st: &Shared, rl: &Realm, headers: &HeaderMap, error: Option<&str>, username: &str, status: StatusCode) -> Response {
    let issued = csrf::issue(st, headers, &rl.name, csrf::ACCOUNT_LOGIN, "");
    let mut r = authorize::html(status, web::account_login_page(&rl.display_name, &rl.name, error, username, &issued.token));
    csrf::attach_cookie(&mut r, &issued);
    r
}

pub async fn account_login(
    State(st): State<Shared>,
    Path(realm): Path<String>,
    headers: HeaderMap,
    Extension(ip): Extension<ClientIp>,
    Form(f): Form<AccountLogin>,
) -> Response {
    let rl = match st.store.get_realm(&realm) {
        Ok(Some(r)) => r,
        Ok(None) => return authorize::html(StatusCode::NOT_FOUND, web::error_page("Not found", "This realm does not exist.")),
        Err(e) => return internal(e),
    };
    if !csrf::verify(&st, &headers, &realm, csrf::ACCOUNT_LOGIN, "", f.csrf.as_deref()) {
        return authorize::csrf_refused();
    }
    let page = |status: StatusCode, msg: &str| account_login_response(&st, &rl, &headers, Some(msg), &f.username, status);
    match authorize::password_login(&st, &realm, &ip.0, &f.username, &f.password).await {
        Ok(user) => {
            match crate::mfa::after_password(&st, &rl, &user, crate::mfa::Next::AccountLogin) {
                Ok(Some(r)) => return r,
                Ok(None) => {
                    rampart_core::audit::log(st.store.as_ref(), Some(&realm), &user.username, "login.success", &format!("password; ip={}", ip.0));
                }
                Err(r) => return r,
            }
            let (_, cookie) = match authorize::start_session(&st, &realm, &user.id, &headers) {
                Ok(x) => x,
                Err(r) => return r,
            };
            let mut r = (StatusCode::SEE_OTHER, [(header::LOCATION, format!("/realms/{realm}/account"))]).into_response();
            if let Ok(hv) = cookie.parse() {
                r.headers_mut().append(header::SET_COOKIE, hv);
            }
            r
        }
        Err(LoginFail::Internal(r)) => r,
        Err(LoginFail::Invalid) => page(StatusCode::UNAUTHORIZED, "Invalid username or password."),
        Err(LoginFail::Throttled(secs)) => page(StatusCode::TOO_MANY_REQUESTS, &authorize::throttle_message(secs)),
    }
}

// ------------------------------------------------------------------ registration

pub async fn reg_start(State(st): State<Shared>, Path(realm): Path<String>, headers: HeaderMap) -> Response {
    let rl = match find_realm(&st, &realm) {
        Ok(r) => r,
        Err(r) => return r,
    };
    let user = match require_user(&st, &realm, &headers) {
        Ok(u) => u,
        Err(r) => return r,
    };
    let existing = match load(&st, &realm, &user.id) {
        Ok(v) => v,
        Err(r) => return r,
    };
    if existing.len() >= MAX_PASSKEYS {
        return jerr(StatusCode::BAD_REQUEST, "passkey limit reached; remove one first");
    }
    let wa = match webauthn_or_503(&st, &rl) {
        Ok(w) => w,
        Err(r) => return r,
    };
    let exclude: Vec<_> = existing.iter().map(|(_, p)| p.cred_id().clone()).collect();
    match wa.start_passkey_registration(user_uuid(&user.id), &user.username, &user.username, Some(exclude)) {
        Ok((ccr, reg)) => {
            let cid = st.ceremonies.put(&realm, &user.id, Pending::Register(reg));
            json_nostore(StatusCode::OK, json!({ "cid": cid, "options": ccr }))
        }
        Err(e) => internal(e),
    }
}

#[derive(Deserialize)]
pub struct RegFinish {
    cid: String,
    #[serde(default)]
    name: String,
    credential: RegisterPublicKeyCredential,
}

pub async fn reg_finish(State(st): State<Shared>, Path(realm): Path<String>, headers: HeaderMap, Json(b): Json<RegFinish>) -> Response {
    let rl = match find_realm(&st, &realm) {
        Ok(r) => r,
        Err(r) => return r,
    };
    let user = match require_user(&st, &realm, &headers) {
        Ok(u) => u,
        Err(r) => return r,
    };
    let Some((uid, Pending::Register(reg))) = st.ceremonies.take(&b.cid, &realm) else {
        return jerr(StatusCode::BAD_REQUEST, "registration expired, please try again");
    };
    if uid != user.id {
        return jerr(StatusCode::BAD_REQUEST, "registration expired, please try again");
    }
    let wa = match webauthn_or_503(&st, &rl) {
        Ok(w) => w,
        Err(r) => return r,
    };
    let pk = match wa.finish_passkey_registration(&b.credential, &reg) {
        Ok(p) => p,
        Err(e) => {
            tracing::warn!("passkey registration rejected for {}: {e}", user.username);
            return jerr(StatusCode::BAD_REQUEST, "The passkey could not be verified.");
        }
    };
    let raw: &[u8] = pk.cred_id().as_ref();
    let name: String = b.name.trim().chars().filter(|c| !c.is_control()).take(64).collect();
    let rec = PasskeyRecord {
        id: B64.encode(raw),
        realm: realm.clone(),
        user_id: user.id.clone(),
        name: if name.is_empty() { "Passkey".into() } else { name },
        data: match serde_json::to_string(&pk) {
            Ok(d) => d,
            Err(e) => return internal(e),
        },
        created_at: crypto::now(),
        last_used: None,
    };
    match st.store.add_passkey(&rec) {
        Ok(()) => {
            rampart_core::audit::log(st.store.as_ref(), Some(&realm), &user.username, "passkey.add", &rec.name);
            json_nostore(StatusCode::OK, json!({ "ok": true }))
        }
        Err(e) => internal(e),
    }
}

#[derive(Deserialize)]
pub struct DeleteBody {
    id: String,
}

pub async fn pk_delete(State(st): State<Shared>, Path(realm): Path<String>, headers: HeaderMap, Json(b): Json<DeleteBody>) -> Response {
    if let Err(r) = find_realm(&st, &realm) {
        return r;
    }
    let user = match require_user(&st, &realm, &headers) {
        Ok(u) => u,
        Err(r) => return r,
    };
    match st.store.delete_passkey(&realm, &user.id, &b.id) {
        Ok(true) => {
            rampart_core::audit::log(st.store.as_ref(), Some(&realm), &user.username, "passkey.remove", "");
            json_nostore(StatusCode::OK, json!({ "ok": true }))
        }
        Ok(false) => jerr(StatusCode::NOT_FOUND, "no such passkey"),
        Err(e) => internal(e),
    }
}

// ------------------------------------------------------------------ login

#[derive(Deserialize)]
pub struct LoginStart {
    username: String,
}

pub async fn login_start(
    State(st): State<Shared>,
    Path(realm): Path<String>,
    headers: HeaderMap,
    Extension(ip): Extension<ClientIp>,
    Json(b): Json<LoginStart>,
) -> Response {
    let rl = match find_realm(&st, &realm) {
        Ok(r) => r,
        Err(r) => return r,
    };
    if !origin_ok(&st, &headers) {
        return jerr(StatusCode::FORBIDDEN, "cross-origin request refused");
    }
    let now = crypto::now();
    let ikey = format!("ip:{}", ip.0);
    if let Some(secs) = st.limiter.blocked(&ikey, crate::limiter::MAX_IP_FAILS, now) {
        return jerr(StatusCode::TOO_MANY_REQUESTS, &authorize::throttle_message(secs));
    }
    // identical answer for unknown, disabled and passkey-less accounts
    let unavailable = || {
        st.limiter.fail(&ikey, now);
        jerr(StatusCode::BAD_REQUEST, "Passkey sign-in isn't available for this account. Use your password instead.")
    };
    let user = match st.store.get_user_by_username(&realm, &b.username) {
        Ok(Some(u)) if u.enabled => u,
        Ok(_) => return unavailable(),
        Err(e) => return internal(e),
    };
    let keys = match load(&st, &realm, &user.id) {
        Ok(v) => v,
        Err(r) => return r,
    };
    if keys.is_empty() {
        return unavailable();
    }
    let wa = match webauthn_or_503(&st, &rl) {
        Ok(w) => w,
        Err(r) => return r,
    };
    let pks: Vec<Passkey> = keys.into_iter().map(|(_, p)| p).collect();
    match wa.start_passkey_authentication(&pks) {
        Ok((rcr, auth)) => {
            let cid = st.ceremonies.put(&realm, &user.id, Pending::Login(auth));
            json_nostore(StatusCode::OK, json!({ "cid": cid, "options": rcr }))
        }
        Err(e) => internal(e),
    }
}

#[derive(Deserialize)]
pub struct LoginFinish {
    cid: String,
    credential: PublicKeyCredential,
    params: AuthParams,
}

/// Turns the 303 produced by `authorize::finish` into JSON the page script can follow, keeping the cookie.
fn json_redirect(r: Response) -> Response {
    if r.status() != StatusCode::SEE_OTHER {
        return r;
    }
    let Some(loc) = r.headers().get(header::LOCATION).and_then(|v| v.to_str().ok()).map(String::from) else {
        return r;
    };
    let mut out = json_nostore(StatusCode::OK, json!({ "redirect": loc }));
    for c in r.headers().get_all(header::SET_COOKIE) {
        out.headers_mut().append(header::SET_COOKIE, c.clone());
    }
    out
}

pub async fn login_finish(
    State(st): State<Shared>,
    Path(realm): Path<String>,
    headers: HeaderMap,
    Extension(ip): Extension<ClientIp>,
    Json(b): Json<LoginFinish>,
) -> Response {
    let rl = match find_realm(&st, &realm) {
        Ok(r) => r,
        Err(r) => return r,
    };
    if !origin_ok(&st, &headers) {
        return jerr(StatusCode::FORBIDDEN, "cross-origin request refused");
    }
    let now = crypto::now();
    let ikey = format!("ip:{}", ip.0);
    if let Some(secs) = st.limiter.blocked(&ikey, crate::limiter::MAX_IP_FAILS, now) {
        return jerr(StatusCode::TOO_MANY_REQUESTS, &authorize::throttle_message(secs));
    }
    let Some((uid, Pending::Login(auth))) = st.ceremonies.take(&b.cid, &realm) else {
        return jerr(StatusCode::BAD_REQUEST, "sign-in expired, please try again");
    };
    let v = match authorize::validate(&st, &realm, &b.params) {
        Ok((_, v)) => v,
        Err(_) => return jerr(StatusCode::BAD_REQUEST, "invalid sign-in request"),
    };
    let user = match st.store.get_user_by_id(&realm, &uid) {
        Ok(Some(u)) if u.enabled => u,
        Ok(_) => return jerr(StatusCode::UNAUTHORIZED, "Passkey verification failed."),
        Err(e) => return internal(e),
    };
    let keys = match load(&st, &realm, &user.id) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let wa = match webauthn_or_503(&st, &rl) {
        Ok(w) => w,
        Err(r) => return r,
    };
    let result = match wa.finish_passkey_authentication(&b.credential, &auth) {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!("passkey login rejected for {}: {e}", user.username);
            st.limiter.fail(&ikey, now);
            rampart_core::audit::log(st.store.as_ref(), Some(&realm), &user.username, "passkey.login_failure", &format!("ip={}", ip.0));
            return jerr(StatusCode::UNAUTHORIZED, "Passkey verification failed.");
        }
    };
    // persist signature counter / backup state of the credential that was used
    for (rec, mut pk) in keys {
        if pk.update_credential(&result).is_some() {
            match serde_json::to_string(&pk) {
                Ok(data) => {
                    if let Err(e) = st.store.update_passkey(&realm, &rec.id, &data, now) {
                        tracing::warn!("could not update passkey {}: {e}", rec.id);
                    }
                }
                Err(e) => tracing::warn!("could not serialize passkey {}: {e}", rec.id),
            }
        }
    }
    st.limiter.clear(&format!("u:{realm}:{}", user.username.to_lowercase()));
    rampart_core::audit::log(st.store.as_ref(), Some(&realm), &user.username, "passkey.login", &format!("ip={}", ip.0));
    let (sess, cookie) = match authorize::start_session(&st, &realm, &user.id, &headers) {
        Ok(x) => x,
        Err(r) => return r,
    };
    json_redirect(authorize::finish(&st, &realm, &v, &user.id, sess.auth_time, Some(cookie), &sess.token_hash))
}

pub async fn script() -> Response {
    (
        [
            (header::CONTENT_TYPE, "text/javascript; charset=utf-8"),
            (header::CACHE_CONTROL, "public, max-age=3600"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        web::PASSKEY_JS,
    )
        .into_response()
}
