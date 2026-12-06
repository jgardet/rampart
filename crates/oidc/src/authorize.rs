use crate::limiter::{MAX_IP_FAILS, MAX_USER_FAILS};
use crate::{csrf, internal, ClientIp, Shared};
use axum::{
    extract::{Path, Query, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Extension, Form,
};
use rampart_core::{crypto, model::*};
use rampart_web::{error_page, login_page, LoginView};
use serde::Deserialize;

#[derive(Deserialize, Default, Clone)]
pub(crate) struct AuthParams {
    response_type: Option<String>,
    client_id: Option<String>,
    redirect_uri: Option<String>,
    scope: Option<String>,
    state: Option<String>,
    nonce: Option<String>,
    code_challenge: Option<String>,
    code_challenge_method: Option<String>,
    prompt: Option<String>,
}

#[derive(Deserialize)]
pub struct LoginForm {
    #[serde(flatten)]
    p: AuthParams,
    username: String,
    password: String,
    csrf: Option<String>,
}

pub(crate) struct Valid {
    client: Client,
    redirect_uri: String,
    scope: String,
    state: Option<String>,
    nonce: Option<String>,
    challenge: String,
}

const SUPPORTED_SCOPES: [&str; 4] = ["openid", "profile", "email", "offline_access"];

pub(crate) fn html(status: StatusCode, body: String) -> Response {
    let mut r = (
        status,
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
            (header::X_FRAME_OPTIONS, "DENY"),
            (header::REFERRER_POLICY, "no-referrer"),
        ],
        body,
    )
        .into_response();
    // No form-action directive on purpose: browsers apply it to the post-login redirect too.
    // The inline stylesheet is allowed by hash rather than unsafe-inline; passkey.js is same-origin.
    let csp = format!(
        "default-src 'none'; script-src 'self'; connect-src 'self'; style-src '{}'; frame-ancestors 'none'; base-uri 'none'",
        rampart_web::STYLE_CSP_HASH
    );
    r.headers_mut().insert(header::CONTENT_SECURITY_POLICY, csp.parse().expect("valid CSP"));
    r
}

fn see_other(loc: &str) -> Response {
    (StatusCode::SEE_OTHER, [(header::LOCATION, loc.to_string()), (header::CACHE_CONTROL, "no-store".to_string())]).into_response()
}

fn redirect_with(base: &str, iss: &str, state: Option<&str>, pairs: &[(&str, &str)]) -> Response {
    let mut u = match url::Url::parse(base) {
        Ok(u) => u,
        Err(_) => return html(StatusCode::BAD_REQUEST, error_page("Invalid request", "Bad redirect URI.")),
    };
    {
        let mut q = u.query_pairs_mut();
        for (k, v) in pairs {
            q.append_pair(k, v);
        }
        if let Some(s) = state {
            q.append_pair("state", s);
        }
        q.append_pair("iss", iss);
    }
    see_other(u.as_str())
}

fn bad_request(msg: &str) -> Response {
    html(StatusCode::BAD_REQUEST, error_page("We couldn't start your sign-in", msg))
}

/// Validates an authorization request. Errors that cannot be safely redirected (unknown realm,
/// client or redirect URI) render a page; all others are redirected back to the client per RFC 6749.
pub(crate) fn validate(st: &Shared, realm: &str, p: &AuthParams) -> Result<(Realm, Valid), Response> {
    let rl = match st.store.get_realm(realm) {
        Ok(Some(r)) => r,
        Ok(None) => return Err(html(StatusCode::NOT_FOUND, error_page("Not found", "This realm does not exist."))),
        Err(e) => return Err(internal(e)),
    };
    let Some(cid) = p.client_id.as_deref() else {
        return Err(bad_request("The application did not say who it is (client_id is missing)."));
    };
    let client = match st.store.get_client(realm, cid) {
        Ok(Some(c)) => c,
        Ok(None) => return Err(bad_request("Unknown application (client_id).")),
        Err(e) => return Err(internal(e)),
    };
    let Some(ru) = p.redirect_uri.as_deref() else {
        return Err(bad_request("redirect_uri is missing."));
    };
    if !client.redirect_uris.iter().any(|u| u == ru) {
        return Err(bad_request("This redirect_uri is not registered for the application. An admin must add it to the client's redirect_uris."));
    }
    let iss = st.issuer(realm);
    let fail = |err: &str, desc: &str| redirect_with(ru, &iss, p.state.as_deref(), &[("error", err), ("error_description", desc)]);

    if p.response_type.as_deref() != Some("code") {
        return Err(fail("unsupported_response_type", "only response_type=code is supported"));
    }
    let challenge = match (p.code_challenge.as_deref(), p.code_challenge_method.as_deref()) {
        (Some(c), Some("S256")) if c.len() == 43 => c.to_string(),
        (None, _) => return Err(fail("invalid_request", "PKCE is required: send code_challenge with method S256")),
        _ => return Err(fail("invalid_request", "code_challenge must be a 43-char S256 challenge")),
    };
    let scope = p.scope.as_deref().unwrap_or("openid").split_whitespace().filter(|s| SUPPORTED_SCOPES.contains(s)).collect::<Vec<_>>().join(" ");
    Ok((rl, Valid { client, redirect_uri: ru.to_string(), scope, state: p.state.clone(), nonce: p.nonce.clone(), challenge }))
}

fn hidden(p: &AuthParams) -> Vec<(&'static str, String)> {
    let mut v = Vec::new();
    for (k, val) in [
        ("response_type", &p.response_type),
        ("client_id", &p.client_id),
        ("redirect_uri", &p.redirect_uri),
        ("scope", &p.scope),
        ("state", &p.state),
        ("nonce", &p.nonce),
        ("code_challenge", &p.code_challenge),
        ("code_challenge_method", &p.code_challenge_method),
    ] {
        if let Some(x) = val {
            v.push((k, x.clone()));
        }
    }
    v
}

/// Unambiguous canonical form of the authorization request carried by the login form.
fn csrf_context(p: &AuthParams) -> String {
    let mut out = String::new();
    for (k, v) in hidden(p) {
        out.push_str(&format!("{}:{}={}:{};", k.len(), k, v.len(), v));
    }
    out
}

fn login_page_response(
    st: &Shared,
    rl: &Realm,
    p: &AuthParams,
    headers: &HeaderMap,
    error: Option<&str>,
    username: &str,
    status: StatusCode,
) -> Response {
    let issued = csrf::issue(st, headers, &rl.name, csrf::OIDC_LOGIN, &csrf_context(p));
    let mut h = hidden(p);
    h.push(("csrf", issued.token.clone()));
    let social = social_links(st, &rl.name, p);
    let mut r = html(
        status,
        login_page(&LoginView { realm_name: &rl.display_name, realm_slug: Some(&rl.name), error, username, hidden: &h, social: &social }),
    );
    csrf::attach_cookie(&mut r, &issued);
    r
}

pub(crate) fn csrf_refused() -> Response {
    html(
        StatusCode::FORBIDDEN,
        error_page("Request refused", "The sign-in form is missing, stale or expired. Go back to the application, start sign-in again and retry."),
    )
}

pub(crate) const SSO_COOKIE: &str = "rampart_sso";
const SSO_TTL_SECS: i64 = 8 * 3600;

pub(crate) fn cookie_value<'a>(h: &'a HeaderMap, name: &str) -> Option<&'a str> {
    h.get(header::COOKIE)?.to_str().ok()?.split(';').filter_map(|c| c.trim().split_once('=')).find(|(k, _)| *k == name).map(|(_, v)| v)
}

fn set_cookie(st: &Shared, realm: &str, value: &str, max_age: i64) -> String {
    format!(
        "{SSO_COOKIE}={value}; Path=/realms/{realm}; HttpOnly; SameSite=Lax; Max-Age={max_age}{}",
        if st.secure_cookies() { "; Secure" } else { "" }
    )
}

/// The signed-in user for this browser, if the SSO cookie maps to a live session.
pub(crate) fn current_session(st: &Shared, realm: &str, h: &HeaderMap) -> Result<Option<(User, Session)>, Response> {
    let Some(tok) = cookie_value(h, SSO_COOKIE) else {
        return Ok(None);
    };
    let Some(sess) = st.store.get_session(&crypto::sha256_b64(tok)).map_err(internal)? else {
        return Ok(None);
    };
    if sess.realm != realm || sess.expires_at < crypto::now() {
        return Ok(None);
    }
    let user = st.store.get_user_by_id(realm, &sess.user_id).map_err(internal)?.filter(|u| u.enabled);
    Ok(user.map(|u| (u, sess)))
}

/// Issues an authorization code for an authenticated user and redirects back to the client.
pub(crate) fn finish(st: &Shared, realm: &str, v: &Valid, user_id: &str, auth_time: i64, cookie: Option<String>, sid: &str) -> Response {
    let code = crypto::random_token(32);
    let ac = AuthCode {
        code_hash: crypto::sha256_b64(&code),
        realm: realm.to_string(),
        client_id: v.client.client_id.clone(),
        user_id: user_id.to_string(),
        redirect_uri: v.redirect_uri.clone(),
        scope: v.scope.clone(),
        nonce: v.nonce.clone(),
        code_challenge: v.challenge.clone(),
        expires_at: crypto::now() + 60,
        auth_time,
        sid: Some(sid.to_string()),
    };
    if let Err(e) = st.store.save_auth_code(&ac) {
        return internal(e);
    }
    let mut r = redirect_with(&v.redirect_uri, &st.issuer(realm), v.state.as_deref(), &[("code", &code)]);
    if let Some(c) = cookie {
        if let Ok(hv) = c.parse() {
            r.headers_mut().append(header::SET_COOKIE, hv);
        }
    }
    r
}

pub async fn show(State(st): State<Shared>, Path(realm): Path<String>, headers: HeaderMap, Query(p): Query<AuthParams>) -> Response {
    let (rl, v) = match validate(&st, &realm, &p) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let prompt: Vec<&str> = p.prompt.as_deref().unwrap_or("").split_whitespace().collect();
    if !prompt.contains(&"login") {
        match current_session(&st, &realm, &headers) {
            Err(r) => return r,
            Ok(Some((user, sess))) => return finish(&st, &realm, &v, &user.id, sess.auth_time, None, &sess.token_hash),
            Ok(None) => {}
        }
    }
    if prompt.contains(&"none") {
        return redirect_with(&v.redirect_uri, &st.issuer(&realm), v.state.as_deref(), &[("error", "login_required")]);
    }
    login_page_response(&st, &rl, &p, &headers, None, "", StatusCode::OK)
}

pub(crate) async fn verify_pw(password: String, hash: Option<String>) -> bool {
    tokio::task::spawn_blocking(move || crypto::verify_password_or_dummy(&password, hash.as_deref())).await.unwrap_or(false)
}

/// "Continue with ..." buttons for the realm's identity providers, carrying the authorization request along.
fn social_links(st: &Shared, realm: &str, p: &AuthParams) -> Vec<(String, String)> {
    let Ok(idps) = st.store.list_idps(realm) else {
        return vec![];
    };
    let mut q = url::form_urlencoded::Serializer::new(String::new());
    for (k, v) in hidden(p) {
        q.append_pair(k, &v);
    }
    let q = q.finish();
    idps.into_iter()
        .map(|i| {
            let label = match i.kind.as_str() {
                "google" => "Continue with Google".to_string(),
                "microsoft" => "Continue with Microsoft".to_string(),
                _ => format!("Continue with {}", i.alias),
            };
            (label, format!("/realms/{realm}/broker/{}/login?{q}", i.alias))
        })
        .collect()
}

fn login_error(st: &Shared, rl: &Realm, p: &AuthParams, headers: &HeaderMap, username: &str, status: StatusCode, msg: &str) -> Response {
    login_page_response(st, rl, p, headers, Some(msg), username, status)
}

/// Replaces a foreign hash (e.g. imported from Keycloak) with argon2id after a successful login.
async fn upgrade_hash(st: &Shared, user: &User, password: String) {
    if let Ok(h) = tokio::task::spawn_blocking(move || crypto::hash_password(&password)).await {
        let mut u = user.clone();
        u.password_hash = Some(h);
        if let Err(e) = st.store.upsert_user(&u) {
            tracing::warn!("could not upgrade password hash for {}: {e}", u.username);
        }
    }
}

pub(crate) enum LoginFail {
    Throttled(i64),
    Invalid,
    Internal(Response),
}

pub(crate) fn throttle_message(secs: i64) -> String {
    let mins = (secs + 59) / 60;
    format!("Too many failed attempts. Try again in {mins} minute{}.", if mins == 1 { "" } else { "s" })
}

/// Throttle, verify the password in constant-ish time, upgrade foreign hashes. Shared by the OIDC
/// login form and the account page.
pub(crate) async fn password_login(st: &Shared, realm: &str, ip: &str, username: &str, password: &str) -> Result<User, LoginFail> {
    let now = crypto::now();
    let ukey = format!("u:{realm}:{}", username.to_lowercase());
    let ikey = format!("ip:{ip}");
    if let Some(secs) = st.limiter.blocked(&ukey, MAX_USER_FAILS, now).max(st.limiter.blocked(&ikey, MAX_IP_FAILS, now)) {
        rampart_core::audit::log(st.store.as_ref(), Some(realm), username, "login.throttled", &format!("ip={ip}"));
        return Err(LoginFail::Throttled(secs));
    }
    let user = st.store.get_user_by_username(realm, username).map_err(|e| LoginFail::Internal(internal(e)))?;
    let stored_hash = user.as_ref().and_then(|u| u.password_hash.clone());
    let ok = verify_pw(password.to_string(), stored_hash.clone()).await;
    let user = match user {
        Some(u) if ok && u.enabled => u,
        _ => {
            st.limiter.fail(&ukey, now);
            st.limiter.fail(&ikey, now);
            rampart_core::audit::log(st.store.as_ref(), Some(realm), username, "login.failure", &format!("password; ip={ip}"));
            return Err(LoginFail::Invalid);
        }
    };
    st.limiter.clear(&ukey);
    rampart_core::audit::log(st.store.as_ref(), Some(realm), username, "login.password", &format!("ip={ip}"));
    if stored_hash.as_deref().map_or(false, crypto::needs_rehash) {
        upgrade_hash(st, &user, password.to_string()).await;
    }
    Ok(user)
}

/// Creates an SSO session (dropping the one this browser already had) and returns its Set-Cookie value.
pub(crate) fn start_session(st: &Shared, realm: &str, user_id: &str, headers: &HeaderMap) -> Result<(Session, String), Response> {
    if let Some(old) = cookie_value(headers, SSO_COOKIE) {
        let _ = st.store.delete_session(&crypto::sha256_b64(old));
    }
    let now = crypto::now();
    let token = crypto::random_token(32);
    let sess = Session {
        token_hash: crypto::sha256_b64(&token),
        realm: realm.to_string(),
        user_id: user_id.to_string(),
        auth_time: now,
        expires_at: now + SSO_TTL_SECS,
    };
    st.store.save_session(&sess).map_err(internal)?;
    let cookie = set_cookie(st, realm, &token, SSO_TTL_SECS);
    Ok((sess, cookie))
}

pub async fn submit(
    State(st): State<Shared>,
    Path(realm): Path<String>,
    headers: HeaderMap,
    Extension(ip): Extension<ClientIp>,
    Form(f): Form<LoginForm>,
) -> Response {
    let (rl, v) = match validate(&st, &realm, &f.p) {
        Ok(x) => x,
        Err(r) => return r,
    };
    if !csrf::verify(&st, &headers, &realm, csrf::OIDC_LOGIN, &csrf_context(&f.p), f.csrf.as_deref()) {
        return csrf_refused();
    }
    match password_login(&st, &realm, &ip.0, &f.username, &f.password).await {
        Ok(user) => {
            match crate::mfa::after_password(&st, &rl, &user, crate::mfa::Next::Oidc { params: f.p.clone() }) {
                Ok(Some(r)) => return r,
                Ok(None) => {
                    rampart_core::audit::log(st.store.as_ref(), Some(&realm), &user.username, "login.success", &format!("password; ip={}", ip.0));
                }
                Err(r) => return r,
            }
            let (sess, cookie) = match start_session(&st, &realm, &user.id, &headers) {
                Ok(x) => x,
                Err(r) => return r,
            };
            finish(&st, &realm, &v, &user.id, sess.auth_time, Some(cookie), &sess.token_hash)
        }
        Err(LoginFail::Internal(r)) => r,
        Err(LoginFail::Invalid) => login_error(&st, &rl, &f.p, &headers, &f.username, StatusCode::UNAUTHORIZED, "Invalid username or password."),
        Err(LoginFail::Throttled(secs)) => {
            let mut r = login_error(&st, &rl, &f.p, &headers, &f.username, StatusCode::TOO_MANY_REQUESTS, &throttle_message(secs));
            if let Ok(hv) = secs.to_string().parse() {
                r.headers_mut().insert(header::RETRY_AFTER, hv);
            }
            r
        }
    }
}

#[derive(Deserialize, Default)]
pub struct LogoutParams {
    client_id: Option<String>,
    post_logout_redirect_uri: Option<String>,
    state: Option<String>,
}

/// RP-initiated logout. Ends the browser's SSO session. Redirects back only to a redirect URI that
/// is registered for the named client; otherwise shows a confirmation page.
/// Refresh tokens issued under the session are revoked with it; offline_access tokens are not.
pub async fn logout(State(st): State<Shared>, Path(realm): Path<String>, headers: HeaderMap, Query(q): Query<LogoutParams>) -> Response {
    match st.store.get_realm(&realm) {
        Ok(Some(_)) => {}
        Ok(None) => return html(StatusCode::NOT_FOUND, error_page("Not found", "This realm does not exist.")),
        Err(e) => return internal(e),
    }
    if let Some(tok) = cookie_value(&headers, SSO_COOKIE) {
        let sid = crypto::sha256_b64(tok);
        if let Ok(Some((u, _))) = current_session(&st, &realm, &headers) {
            rampart_core::audit::log(st.store.as_ref(), Some(&realm), &u.username, "logout", "");
        }
        // tokens issued under this session die with it (offline_access tokens carry no sid)
        if let Err(e) = st.store.delete_refresh_by_session(&sid).and_then(|_| st.store.delete_session(&sid)) {
            return internal(e);
        }
    }
    let clear = set_cookie(&st, &realm, "", 0);
    let target = match (&q.client_id, &q.post_logout_redirect_uri) {
        (Some(cid), Some(uri)) => match st.store.get_client(&realm, cid) {
            Ok(Some(c)) if c.redirect_uris.iter().any(|u| u == uri) => Some(uri.clone()),
            Ok(_) => None,
            Err(e) => return internal(e),
        },
        _ => None,
    };
    let mut r = match target {
        Some(uri) => {
            let mut u = match url::Url::parse(&uri) {
                Ok(u) => u,
                Err(_) => return html(StatusCode::BAD_REQUEST, error_page("Invalid request", "Bad redirect URI.")),
            };
            if let Some(s) = &q.state {
                u.query_pairs_mut().append_pair("state", s);
            }
            see_other(u.as_str())
        }
        None => html(StatusCode::OK, error_page("Signed out", "You have been signed out.")),
    };
    if let Ok(hv) = clear.parse() {
        r.headers_mut().append(header::SET_COOKIE, hv);
    }
    r
}
