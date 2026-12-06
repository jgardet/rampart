//! Social login ("identity brokering"): Rampart acts as an OIDC client of Google, Microsoft or any issuer,
//! then signs the person in locally and continues the original authorization request.
//!
//! Safety rules, all enforced here:
//! * state, nonce and PKCE on every upstream request; state is single use and bound to the browser by a cookie
//! * the id_token signature, issuer, audience, expiry and nonce are verified (see `upstream`)
//! * an external identity is keyed by (provider, stable subject), never by e-mail
//! * an existing local account is linked only after its owner proves it with the account password, and only when
//!   the provider vouches for the e-mail address (never for Microsoft)
use crate::authorize::{self, AuthParams, LoginFail};
use crate::upstream::{self, ExternalIdentity};
use crate::{ClientIp, Shared};
use axum::{
    extract::{Path, Query, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Extension, Form,
};
use rampart_core::limiter::MAX_IP_FAILS;
use rampart_core::{audit, crypto, keyring, model::*};
use rampart_web as web;
use serde::Deserialize;
use serde_json::Value;
use std::{collections::HashMap, sync::Mutex};

const COOKIE: &str = "rampart_broker";
const PENDING_TTL_SECS: i64 = 600;

enum Pending {
    Auth { alias: String, params: AuthParams, verifier: String, nonce: String },
    Link { alias: String, identity: ExternalIdentity, user_id: String, username: String, params: AuthParams },
}

struct Entry {
    realm: String,
    cookie_hash: String,
    expires_at: i64,
    pending: Pending,
}

/// In-memory, single-use state of sign-ins in flight (per instance, lost on restart).
#[derive(Default)]
pub struct Broker {
    inner: Mutex<HashMap<String, Entry>>,
}

impl Broker {
    fn put(&self, id: String, e: Entry) {
        let now = crypto::now();
        let mut m = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        if m.len() > 10_000 {
            m.retain(|_, e| e.expires_at > now);
        }
        m.insert(id, e);
    }

    fn take(&self, id: &str) -> Option<Entry> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner()).remove(id)
    }
}

fn page(status: StatusCode, title: &str, detail: &str) -> Response {
    authorize::html(status, web::error_page(title, detail))
}

fn label(idp: &IdentityProvider) -> String {
    match idp.kind.as_str() {
        "google" => "Google".into(),
        "microsoft" => "Microsoft".into(),
        _ => idp.alias.clone(),
    }
}

fn cookie(st: &Shared, realm: &str, value: &str, max_age: i64) -> String {
    format!(
        "{COOKIE}={value}; Path=/realms/{realm}/broker; HttpOnly; SameSite=Lax; Max-Age={max_age}{}",
        if st.secure_cookies() { "; Secure" } else { "" }
    )
}

fn callback_url(st: &Shared, realm: &str, alias: &str) -> String {
    format!("{}/realms/{realm}/broker/{alias}/callback", st.issuer_base.trim_end_matches('/'))
}

fn short(s: &str) -> String {
    crypto::sha256_b64(s)[..10].to_string()
}

fn domain_ok(idp: &IdentityProvider, id: &ExternalIdentity) -> bool {
    if idp.allowed_domains.is_empty() {
        return true;
    }
    let allowed = |d: &str| idp.allowed_domains.iter().any(|a| a == &d.to_lowercase());
    match idp.kind.as_str() {
        // Google vouches for a Workspace domain through `hd`; the e-mail domain alone is not enough
        "google" => id.hd.as_deref().map_or(false, allowed),
        _ => id.email_trusted && id.email.as_deref().and_then(|e| e.rsplit_once('@')).map_or(false, |(_, d)| allowed(d)),
    }
}

fn find_idp(st: &Shared, realm: &str, alias: &str) -> Result<IdentityProvider, Response> {
    match st.store.get_idp(realm, alias) {
        Ok(Some(i)) => Ok(i),
        Ok(None) => Err(page(StatusCode::NOT_FOUND, "Not found", "This sign-in option does not exist.")),
        Err(e) => Err(crate::internal(e)),
    }
}

/// Signs the person in locally and returns to the client that started the request.
fn complete(st: &Shared, realm: &str, params: &AuthParams, user: &User, headers: &HeaderMap) -> Response {
    let (_, v) = match authorize::validate(st, realm, params) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let (sess, set) = match authorize::start_session(st, realm, &user.id, headers) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let mut r = authorize::finish(st, realm, &v, &user.id, sess.auth_time, Some(set), &sess.token_hash);
    if let Ok(hv) = cookie(st, realm, "", 0).parse() {
        r.headers_mut().append(header::SET_COOKIE, hv);
    }
    r
}

// ---------------------------------------------------------------- step 1: send the person to the provider

pub async fn login(State(st): State<Shared>, Path((realm, alias)): Path<(String, String)>, Query(p): Query<AuthParams>) -> Response {
    if let Err(r) = authorize::validate(&st, &realm, &p) {
        return r;
    }
    let idp = match find_idp(&st, &realm, &alias) {
        Ok(i) => i,
        Err(r) => return r,
    };
    let unavailable = |why: String| {
        tracing::error!("social login ({realm}/{alias}): {why}");
        page(
            StatusCode::BAD_GATEWAY,
            "Sign-in unavailable",
            &format!("We could not reach {}. Try again, or use another sign-in method.", label(&idp)),
        )
    };
    let disc = match upstream::discover(st.http.as_ref(), &st.upstream, &idp).await {
        Ok(d) => d,
        Err(e) => return unavailable(e),
    };
    if let Err(e) = upstream::check_url(&disc.authorization_endpoint) {
        return unavailable(e);
    }
    let (verifier, state, nonce, browser) = (crypto::random_token(32), crypto::random_token(24), crypto::random_token(24), crypto::random_token(24));
    let mut u = match url::Url::parse(&disc.authorization_endpoint) {
        Ok(u) => u,
        Err(e) => return unavailable(e.to_string()),
    };
    u.query_pairs_mut()
        .append_pair("client_id", &idp.client_id)
        .append_pair("redirect_uri", &callback_url(&st, &realm, &alias))
        .append_pair("response_type", "code")
        .append_pair("scope", "openid email profile")
        .append_pair("state", &state)
        .append_pair("nonce", &nonce)
        .append_pair("code_challenge", &crypto::sha256_b64(&verifier))
        .append_pair("code_challenge_method", "S256")
        .append_pair("prompt", "select_account");
    st.broker.put(
        state,
        Entry {
            realm: realm.clone(),
            cookie_hash: crypto::sha256_b64(&browser),
            expires_at: crypto::now() + PENDING_TTL_SECS,
            pending: Pending::Auth { alias, params: p, verifier, nonce },
        },
    );
    let mut r = (StatusCode::SEE_OTHER, [(header::LOCATION, u.to_string()), (header::CACHE_CONTROL, "no-store".to_string())]).into_response();
    if let Ok(hv) = cookie(&st, &realm, &browser, PENDING_TTL_SECS).parse() {
        r.headers_mut().append(header::SET_COOKIE, hv);
    }
    r
}

// ---------------------------------------------------------------- step 2: the provider sends the person back

#[derive(Deserialize, Default)]
pub struct CallbackQuery {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
}

enum Resolved {
    Known(User),
    Link(User, ExternalIdentity),
    Reject(&'static str, &'static str),
}

pub async fn callback(
    State(st): State<Shared>,
    Path((realm, alias)): Path<(String, String)>,
    headers: HeaderMap,
    Extension(ip): Extension<ClientIp>,
    Query(q): Query<CallbackQuery>,
) -> Response {
    let now = crypto::now();
    let ikey = format!("ip:{}", ip.0);
    if let Some(secs) = st.limiter.blocked(&ikey, MAX_IP_FAILS, now) {
        return page(StatusCode::TOO_MANY_REQUESTS, "Too many attempts", &authorize::throttle_message(secs));
    }
    let bad = |reason: &str| {
        st.limiter.fail(&ikey, now);
        audit::log(st.store.as_ref(), Some(&realm), &alias, "broker.failure", &format!("{reason}; ip={}", ip.0));
        page(StatusCode::BAD_REQUEST, "Sign-in failed", "Your sign-in could not be completed. Please start again from the application.")
    };

    let Some(state) = q.state.clone() else {
        return bad("missing state");
    };
    // the state is consumed by any attempt, successful or not
    let entry = st.broker.take(&state);
    let Some(browser) = authorize::cookie_value(&headers, COOKIE) else {
        return bad("missing browser cookie");
    };
    let Some(entry) = entry else {
        return bad("unknown or already used state");
    };
    if entry.realm != realm || entry.expires_at < now || !crypto::ct_eq(&entry.cookie_hash, &crypto::sha256_b64(browser)) {
        return bad("state does not belong to this browser or has expired");
    }
    let Pending::Auth { alias: a, params, verifier, nonce } = entry.pending else {
        return bad("wrong kind of state");
    };
    if a != alias {
        return bad("state belongs to another provider");
    }
    let idp = match find_idp(&st, &realm, &alias) {
        Ok(i) => i,
        Err(r) => return r,
    };
    if let Some(err) = q.error {
        let code: String = err.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '_').take(40).collect();
        audit::log(st.store.as_ref(), Some(&realm), &alias, "broker.failure", &format!("provider returned error {code}; ip={}", ip.0));
        return page(
            StatusCode::BAD_REQUEST,
            "Sign-in cancelled",
            &format!("{} did not complete the sign-in ({code}). You can try again.", label(&idp)),
        );
    }
    let Some(code) = q.code else {
        return bad("no code and no error");
    };
    if let Err(r) = authorize::validate(&st, &realm, &params) {
        return r;
    }
    let secret = match keyring::open(st.master_key.as_ref(), &keyring::idp_aad(&realm, &alias), &idp.client_secret) {
        Ok(s) => s,
        Err(e) => return crate::internal(e),
    };
    let disc = match upstream::discover(st.http.as_ref(), &st.upstream, &idp).await {
        Ok(d) => d,
        Err(e) => {
            tracing::error!("social login ({realm}/{alias}): {e}");
            return page(StatusCode::BAD_GATEWAY, "Sign-in unavailable", &format!("We could not reach {}.", label(&idp)));
        }
    };
    let form = vec![
        ("grant_type".to_string(), "authorization_code".to_string()),
        ("code".to_string(), code),
        ("redirect_uri".to_string(), callback_url(&st, &realm, &alias)),
        ("client_id".to_string(), idp.client_id.clone()),
        ("client_secret".to_string(), secret),
        ("code_verifier".to_string(), verifier),
    ];
    let resp = match st.http.post_form(&disc.token_endpoint, &form).await {
        Ok(r) => r,
        Err(e) => {
            tracing::error!("social login ({realm}/{alias}): token request failed: {e}");
            return page(StatusCode::BAD_GATEWAY, "Sign-in unavailable", &format!("We could not reach {}.", label(&idp)));
        }
    };
    if resp.status != 200 {
        return bad(&format!("token endpoint answered HTTP {}", resp.status));
    }
    let id_token = match serde_json::from_slice::<Value>(&resp.body).ok().and_then(|v| v.get("id_token").and_then(Value::as_str).map(String::from)) {
        Some(t) => t,
        None => return bad("token response has no id_token"),
    };
    let ident = match upstream::verify_id_token(st.http.as_ref(), &st.upstream, &idp, &disc, &id_token, &nonce).await {
        Ok(i) => i,
        Err(e) => return bad(&e),
    };
    if !domain_ok(&idp, &ident) {
        audit::log(
            st.store.as_ref(),
            Some(&realm),
            &alias,
            "broker.failure",
            &format!("domain not allowed; sub={}; ip={}", short(&ident.subject), ip.0),
        );
        return page(StatusCode::FORBIDDEN, "Account not allowed", &format!("This {} account is not allowed to sign in here.", label(&idp)));
    }

    let resolved = match resolve(&st, &realm, &idp, &ident, now) {
        Ok(r) => r,
        Err(r) => return r,
    };
    match resolved {
        Resolved::Reject(title, detail) => {
            audit::log(st.store.as_ref(), Some(&realm), &alias, "broker.failure", &format!("{title}; sub={}; ip={}", short(&ident.subject), ip.0));
            page(StatusCode::FORBIDDEN, title, detail)
        }
        Resolved::Known(user) => {
            audit::log(
                st.store.as_ref(),
                Some(&realm),
                &user.username,
                "broker.login",
                &format!("{alias}; sub={}; ip={}", short(&ident.subject), ip.0),
            );
            complete(&st, &realm, &params, &user, &headers)
        }
        Resolved::Link(user, identity) => {
            let ticket = crypto::random_token(24);
            let rl = match st.store.get_realm(&realm) {
                Ok(Some(r)) => r,
                Ok(None) => return page(StatusCode::NOT_FOUND, "Not found", "This realm does not exist."),
                Err(e) => return crate::internal(e),
            };
            let html = web::link_page(
                &rl.display_name,
                &label(&idp),
                identity.email.as_deref().unwrap_or(""),
                &user.username,
                &ticket,
                &format!("/realms/{realm}/broker/{alias}/link"),
                None,
            );
            st.broker.put(
                ticket,
                Entry {
                    realm: realm.clone(),
                    cookie_hash: crypto::sha256_b64(browser),
                    expires_at: now + PENDING_TTL_SECS,
                    pending: Pending::Link { alias: alias.clone(), identity, user_id: user.id.clone(), username: user.username.clone(), params },
                },
            );
            authorize::html(StatusCode::OK, html)
        }
    }
}

/// Decides who this external identity is. Order matters: a stored link wins; an e-mail the provider vouches for
/// may offer to link an existing account (with proof); only then may a new account be created.
fn resolve(st: &Shared, realm: &str, idp: &IdentityProvider, id: &ExternalIdentity, now: i64) -> Result<Resolved, Response> {
    let ie = crate::internal;
    if let Some(f) = st.store.find_identity(realm, &idp.alias, &id.subject).map_err(ie)? {
        return Ok(match st.store.get_user_by_id(realm, &f.user_id).map_err(ie)? {
            Some(u) if u.enabled => {
                st.store.touch_identity(realm, &idp.alias, &id.subject, now).map_err(ie)?;
                Resolved::Known(u)
            }
            Some(_) => Resolved::Reject("Account disabled", "This account has been disabled. Contact an administrator."),
            None => Resolved::Reject("Account unavailable", "The account linked to this sign-in no longer exists."),
        });
    }
    if id.email_trusted {
        if let Some(email) = &id.email {
            let users = st.store.find_users_by_email(realm, email).map_err(ie)?;
            match users.len() {
                0 => {}
                1 => {
                    let u = users.into_iter().next().unwrap();
                    return Ok(if !u.enabled {
                        Resolved::Reject("Account disabled", "This account has been disabled. Contact an administrator.")
                    } else if u.password_hash.is_none() {
                        Resolved::Reject(
                            "Cannot link automatically",
                            "An account with this e-mail exists but has no password to confirm ownership with. Ask an administrator to link it.",
                        )
                    } else {
                        Resolved::Link(u, id.clone())
                    });
                }
                _ => return Ok(Resolved::Reject("Ambiguous account", "More than one account uses this e-mail address. Contact an administrator.")),
            }
        }
    }
    if !idp.auto_create {
        return Ok(Resolved::Reject("No account", "No account is linked to this sign-in. Ask an administrator to create or link one."));
    }
    let fallback = format!("{}.{}", idp.alias, short(&id.subject));
    let mut username = match (&id.email, id.email_trusted) {
        (Some(e), true) if e.chars().count() <= 64 => e.clone(),
        _ => fallback.clone(),
    };
    if st.store.get_user_by_username(realm, &username).map_err(ie)?.is_some() {
        username = fallback;
    }
    let user = User {
        id: crypto::random_token(16),
        realm: realm.to_string(),
        username,
        // an unverified address must not become a local identifier
        email: if id.email_trusted { id.email.clone() } else { None },
        password_hash: None,
        enabled: true,
    };
    st.store.upsert_user(&user).map_err(ie)?;
    let fed = FederatedIdentity {
        realm: realm.to_string(),
        alias: idp.alias.clone(),
        subject: id.subject.clone(),
        user_id: user.id.clone(),
        email: id.email.clone(),
        created_at: now,
        last_login: Some(now),
    };
    if !st.store.link_identity(&fed).map_err(ie)? {
        // lost a race with a parallel sign-in of the same person: use the winner
        if let Some(f) = st.store.find_identity(realm, &idp.alias, &id.subject).map_err(ie)? {
            if let Some(u) = st.store.get_user_by_id(realm, &f.user_id).map_err(ie)?.filter(|u| u.enabled) {
                return Ok(Resolved::Known(u));
            }
        }
        return Ok(Resolved::Reject("Account unavailable", "Please try again."));
    }
    audit::log(st.store.as_ref(), Some(realm), &user.username, "broker.create", &format!("{}; sub={}", idp.alias, short(&id.subject)));
    Ok(Resolved::Known(user))
}

/// Links the external identity after local account ownership has been proven (password plus any
/// required second factor), then completes the original OIDC authorization request.
pub(crate) fn complete_link(
    st: &Shared,
    realm: &str,
    alias: &str,
    identity: &ExternalIdentity,
    user_id: &str,
    params: &AuthParams,
    headers: &HeaderMap,
    ip: &str,
    browser_hash: &str,
) -> Response {
    let bound = authorize::cookie_value(headers, COOKIE).map_or(false, |browser| crypto::ct_eq(&crypto::sha256_b64(browser), browser_hash));
    if !bound {
        return page(StatusCode::BAD_REQUEST, "Link request expired", "Please start the sign-in again from the application.");
    }
    let user = match st.store.get_user_by_id(realm, user_id) {
        Ok(Some(u)) if u.enabled => u,
        Ok(_) => return page(StatusCode::FORBIDDEN, "Account unavailable", "This account is disabled or no longer exists."),
        Err(e) => return crate::internal(e),
    };
    let fed = FederatedIdentity {
        realm: realm.to_string(),
        alias: alias.to_string(),
        subject: identity.subject.clone(),
        user_id: user.id.clone(),
        email: identity.email.clone(),
        created_at: crypto::now(),
        last_login: Some(crypto::now()),
    };
    match st.store.link_identity(&fed) {
        Ok(true) => {}
        Ok(false) => return page(StatusCode::CONFLICT, "Already linked", "This sign-in is already linked to an account."),
        Err(e) => return crate::internal(e),
    }
    audit::log(st.store.as_ref(), Some(realm), &user.username, "broker.link", &format!("{alias}; sub={}; ip={ip}", short(&identity.subject)));
    complete(st, realm, params, &user, headers)
}

// ---------------------------------------------------------------- step 3 (only when an account must be linked)

#[derive(Deserialize)]
pub struct LinkForm {
    ticket: String,
    username: String,
    password: String,
}

pub async fn link(
    State(st): State<Shared>,
    Path((realm, alias)): Path<(String, String)>,
    headers: HeaderMap,
    Extension(ip): Extension<ClientIp>,
    Form(f): Form<LinkForm>,
) -> Response {
    let expired = || page(StatusCode::BAD_REQUEST, "Link request expired", "Please start the sign-in again from the application.");
    let Some(browser) = authorize::cookie_value(&headers, COOKIE) else {
        return expired();
    };
    let chash = crypto::sha256_b64(browser);
    let Some(entry) = st.broker.take(&f.ticket) else {
        return expired();
    };
    if entry.realm != realm || entry.expires_at < crypto::now() || !crypto::ct_eq(&entry.cookie_hash, &chash) {
        return expired();
    }
    let (expires_at, pending) = (entry.expires_at, entry.pending);
    let Pending::Link { alias: a, identity, user_id, username, params } = pending else {
        return expired();
    };
    if a != alias {
        return expired();
    }
    let idp = match find_idp(&st, &realm, &alias) {
        Ok(i) => i,
        Err(r) => return r,
    };
    let rl = match st.store.get_realm(&realm) {
        Ok(Some(r)) => r,
        Ok(None) => return page(StatusCode::NOT_FOUND, "Not found", "This realm does not exist."),
        Err(e) => return crate::internal(e),
    };
    // keep the ticket usable for another try
    let restore = |identity: ExternalIdentity, params: AuthParams| {
        st.broker.put(
            f.ticket.clone(),
            Entry {
                realm: realm.clone(),
                cookie_hash: chash.clone(),
                expires_at,
                pending: Pending::Link { alias: alias.clone(), identity, user_id: user_id.clone(), username: username.clone(), params },
            },
        );
    };
    let again = |status: StatusCode, msg: &str, identity: &ExternalIdentity| {
        authorize::html(
            status,
            web::link_page(
                &rl.display_name,
                &label(&idp),
                identity.email.as_deref().unwrap_or(""),
                &username,
                &f.ticket,
                &format!("/realms/{realm}/broker/{alias}/link"),
                Some(msg),
            ),
        )
    };
    match authorize::password_login(&st, &realm, &ip.0, &f.username, &f.password).await {
        Ok(user) if user.id == user_id => {
            match crate::mfa::after_password(
                &st,
                &rl,
                &user,
                crate::mfa::Next::Link { alias: alias.clone(), identity: identity.clone(), params: params.clone(), browser_hash: chash.clone() },
            ) {
                Ok(Some(r)) => return r,
                Ok(None) => {}
                Err(r) => return r,
            }
            complete_link(&st, &realm, &alias, &identity, &user.id, &params, &headers, &ip.0, &chash)
        }
        Ok(_) => {
            restore(identity.clone(), params);
            again(StatusCode::FORBIDDEN, "That is not the account this sign-in matches.", &identity)
        }
        Err(LoginFail::Invalid) => {
            restore(identity.clone(), params);
            again(StatusCode::UNAUTHORIZED, "Invalid username or password.", &identity)
        }
        Err(LoginFail::Throttled(secs)) => {
            restore(identity.clone(), params);
            again(StatusCode::TOO_MANY_REQUESTS, &authorize::throttle_message(secs), &identity)
        }
        Err(LoginFail::Internal(r)) => r,
    }
}
