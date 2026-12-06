//! TOTP second-factor enrollment, verification and recovery-code flows.
//!
//! Password verification produces a high-entropy pending ticket instead of a session when the user
//! has TOTP enabled (or the realm requires enrollment). The ticket never contains the password and is
//! single-use. Like WebAuthn ceremony state it is currently per-instance; moving it to shared storage
//! is part of the multi-instance backlog item.
use crate::authorize::{self, AuthParams};
use crate::upstream::ExternalIdentity;
use crate::{internal, ClientIp, Shared};
use axum::http::HeaderMap;
use axum::{
    extract::{Path, State},
    http::{header, StatusCode},
    response::{IntoResponse, Response},
    Extension, Form,
};
use rampart_core::limiter::{MAX_IP_FAILS, MAX_USER_FAILS};
use rampart_core::{audit, crypto, csrf as csrf_tokens, keyring, model::*, totp};
use rampart_web as web;
use serde::Deserialize;
use std::{collections::HashMap, sync::Mutex};

const MFA_TTL_SECS: i64 = 600;

#[derive(Clone)]
pub(crate) enum Next {
    Oidc { params: AuthParams },
    AccountLogin,
    Manage,
    Link { alias: String, identity: ExternalIdentity, params: AuthParams, browser_hash: String },
}

#[derive(Clone)]
enum Stage {
    Verify,
    Enroll { secret: String, recovery: Vec<String> },
    Recovery,
}

#[derive(Clone)]
struct Challenge {
    realm: String,
    user_id: String,
    username: String,
    expires_at: i64,
    stage: Stage,
    next: Next,
}

/// In-memory pending second-factor state. Tickets are random capabilities and single-use at the
/// final transition; failed code attempts keep the ticket usable until it expires.
#[derive(Default)]
pub struct Mfa {
    inner: Mutex<HashMap<String, Challenge>>,
}

impl Mfa {
    fn put(&self, c: Challenge) -> String {
        let now = crypto::now();
        let mut m = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        if m.len() > 10_000 {
            m.retain(|_, c| c.expires_at > now);
        }
        let id = crypto::random_token(24);
        m.insert(id.clone(), c);
        id
    }

    fn peek(&self, id: &str, realm: &str) -> Option<Challenge> {
        let c = self.inner.lock().unwrap_or_else(|p| p.into_inner()).get(id)?.clone();
        (c.realm == realm && c.expires_at >= crypto::now()).then_some(c)
    }

    fn take(&self, id: &str, realm: &str) -> Option<Challenge> {
        let c = self.inner.lock().unwrap_or_else(|p| p.into_inner()).remove(id)?;
        (c.realm == realm && c.expires_at >= crypto::now()).then_some(c)
    }
}

fn expired() -> Response {
    authorize::html(StatusCode::BAD_REQUEST, web::error_page("Sign-in expired", "This sign-in or setup expired. Please start again."))
}

fn challenge_page(rl: &Realm, ticket: &str, error: Option<&str>) -> Response {
    authorize::html(
        if error.is_some() { StatusCode::UNAUTHORIZED } else { StatusCode::OK },
        web::totp_challenge_page(&rl.display_name, &rl.name, ticket, error),
    )
}

fn enroll_page(rl: &Realm, c: &Challenge, ticket: &str, error: Option<&str>) -> Response {
    let Stage::Enroll { secret, .. } = &c.stage else {
        return expired();
    };
    let url = totp::otpauth_url(&rl.display_name, &c.username, secret);
    let qr = web::qr_svg(&url);
    authorize::html(
        if error.is_some() { StatusCode::UNAUTHORIZED } else { StatusCode::OK },
        web::totp_enroll_page(&rl.display_name, &rl.name, ticket, secret, &url, &qr, error),
    )
}

fn make_challenge(st: &Shared, user: &User, stage: Stage, next: Next) -> String {
    st.mfa.put(Challenge {
        realm: user.realm.clone(),
        user_id: user.id.clone(),
        username: user.username.clone(),
        expires_at: crypto::now() + MFA_TTL_SECS,
        stage,
        next,
    })
}

fn new_enrollment(st: &Shared, user: &User, next: Next) -> String {
    make_challenge(st, user, Stage::Enroll { secret: totp::generate_secret(), recovery: totp::generate_recovery_codes() }, next)
}

/// Returns the page that must be completed before a password login may continue, or `None` when the
/// account has no TOTP and the realm does not require it.
pub(crate) fn after_password(st: &Shared, rl: &Realm, user: &User, next: Next) -> Result<Option<Response>, Response> {
    let enrolled = st.store.get_totp(&rl.name, &user.id).map_err(internal)?.is_some();
    let (ticket, enrolled) = if enrolled {
        (make_challenge(st, user, Stage::Verify, next), true)
    } else if rl.require_totp {
        (new_enrollment(st, user, next), false)
    } else {
        return Ok(None);
    };
    let c = st.mfa.peek(&ticket, &rl.name).ok_or_else(expired)?;
    Ok(Some(if enrolled { challenge_page(rl, &ticket, None) } else { enroll_page(rl, &c, &ticket, None) }))
}

enum Factor {
    Totp,
    Recovery,
}

/// Verifies and consumes a user's second factor. TOTP steps are anti-replay protected; recovery
/// codes are deleted atomically on use.
fn verify_user_factor(st: &Shared, realm: &str, user_id: &str, code: &str, allow_recovery: bool) -> Result<Option<Factor>, Response> {
    let Some(rec) = st.store.get_totp(realm, user_id).map_err(internal)? else {
        return Ok(None);
    };
    let secret = keyring::open(st.master_key.as_ref(), &keyring::totp_aad(realm, user_id), &rec.secret).map_err(internal)?;
    let now = crypto::now();
    if let Some(step) = totp::verify_at(&secret, code, now, 1) {
        if rec.last_step.map_or(false, |last| step <= last) {
            return Ok(None);
        }
        return match st.store.mark_totp_step(realm, user_id, step).map_err(internal)? {
            true => Ok(Some(Factor::Totp)),
            false => Ok(None),
        };
    }
    if !allow_recovery {
        return Ok(None);
    }
    let hash = totp::hash_recovery_code(code);
    if st.store.consume_totp_recovery(realm, user_id, &hash).map_err(internal)? {
        return Ok(Some(Factor::Recovery));
    }
    Ok(None)
}

fn blocked_secs(st: &Shared, realm: &str, username: &str, ip: &str) -> Option<i64> {
    let now = crypto::now();
    st.limiter.blocked(&format!("mfa:u:{realm}:{}", username.to_lowercase()), MAX_USER_FAILS, now).max(st.limiter.blocked(
        &format!("ip:{ip}"),
        MAX_IP_FAILS,
        now,
    ))
}

fn record_factor_failure(st: &Shared, c: &Challenge, ip: &str) {
    let now = crypto::now();
    st.limiter.fail(&format!("mfa:u:{}:{}", c.realm, c.username.to_lowercase()), now);
    st.limiter.fail(&format!("ip:{ip}"), now);
    audit::log(st.store.as_ref(), Some(&c.realm), &c.username, "login.mfa_failure", &format!("ip={ip}"));
}

fn enabled_user(st: &Shared, realm: &str, user_id: &str) -> Result<User, Response> {
    match st.store.get_user_by_id(realm, user_id).map_err(internal)? {
        Some(u) if u.enabled => Ok(u),
        _ => Err(authorize::html(StatusCode::FORBIDDEN, web::error_page("Account unavailable", "This account is disabled or no longer exists."))),
    }
}

fn finish_account_login(st: &Shared, realm: &str, user_id: &str, headers: &HeaderMap) -> Response {
    let (_sess, cookie) = match authorize::start_session(st, realm, user_id, headers) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let mut r =
        (StatusCode::SEE_OTHER, [(header::LOCATION, format!("/realms/{realm}/account")), (header::CACHE_CONTROL, "no-store".into())]).into_response();
    if let Ok(hv) = cookie.parse() {
        r.headers_mut().append(header::SET_COOKIE, hv);
    }
    r
}

fn complete_next(st: &Shared, c: Challenge, headers: &HeaderMap, ip: &str) -> Response {
    let user = match enabled_user(st, &c.realm, &c.user_id) {
        Ok(u) => u,
        Err(r) => return r,
    };
    match c.next {
        Next::Manage => {
            (StatusCode::SEE_OTHER, [(header::LOCATION, format!("/realms/{}/account", c.realm)), (header::CACHE_CONTROL, "no-store".into())])
                .into_response()
        }
        Next::AccountLogin => finish_account_login(st, &c.realm, &user.id, headers),
        Next::Oidc { params } => {
            let (_, v) = match authorize::validate(st, &c.realm, &params) {
                Ok(x) => x,
                Err(r) => return r,
            };
            let (sess, cookie) = match authorize::start_session(st, &c.realm, &user.id, headers) {
                Ok(x) => x,
                Err(r) => return r,
            };
            authorize::finish(st, &c.realm, &v, &user.id, sess.auth_time, Some(cookie), &sess.token_hash)
        }
        Next::Link { alias, identity, params, browser_hash } => {
            crate::broker::complete_link(st, &c.realm, &alias, &identity, &user.id, &params, headers, ip, &browser_hash)
        }
    }
}

#[derive(Deserialize)]
pub struct CodeForm {
    ticket: String,
    code: String,
}

#[derive(Deserialize)]
pub struct TicketForm {
    ticket: String,
}

#[derive(Deserialize)]
pub struct ManageCodeForm {
    csrf: String,
    code: String,
}

#[derive(Deserialize)]
pub struct ManageCsrfForm {
    csrf: String,
}

const MANAGE_CSRF_PURPOSE: &str = "account-manage";
const MANAGE_CSRF_TTL_SECS: i64 = 8 * 3600;

/// Stateless CSRF token for simple authenticated account-management forms. It is bound to the
/// secret SSO cookie value, realm and user id; the cookie itself never appears in the HTML.
pub(crate) fn management_csrf(st: &Shared, headers: &HeaderMap, realm: &str, user: &User) -> Result<String, Response> {
    let Some(cookie) = authorize::cookie_value(headers, authorize::SSO_COOKIE) else {
        return Err(authorize::html(StatusCode::UNAUTHORIZED, web::error_page("Sign in first", "Your session is missing or expired.")));
    };
    Ok(csrf_tokens::issue(&st.csrf_secret, Some(cookie), MANAGE_CSRF_PURPOSE, realm, &user.id, MANAGE_CSRF_TTL_SECS).token)
}

fn valid_management_csrf(st: &Shared, headers: &HeaderMap, realm: &str, user: &User, token: &str) -> bool {
    authorize::cookie_value(headers, authorize::SSO_COOKIE)
        .map(|cookie| csrf_tokens::verify(&st.csrf_secret, Some(cookie), MANAGE_CSRF_PURPOSE, realm, &user.id, token))
        .unwrap_or(false)
}

fn management_csrf_refused() -> Response {
    authorize::html(
        StatusCode::FORBIDDEN,
        web::error_page("Request refused", "The form token is missing or stale. Reload the account page and try again."),
    )
}

fn check_management_csrf(st: &Shared, headers: &HeaderMap, realm: &str, user: &User, token: &str) -> Result<(), Response> {
    valid_management_csrf(st, headers, realm, user, token).then_some(()).ok_or_else(management_csrf_refused)
}

fn realm_or_404(st: &Shared, realm: &str) -> Result<Realm, Response> {
    match st.store.get_realm(realm) {
        Ok(Some(r)) => Ok(r),
        Ok(None) => Err(authorize::html(StatusCode::NOT_FOUND, web::error_page("Not found", "This realm does not exist."))),
        Err(e) => Err(internal(e)),
    }
}

pub async fn verify(
    State(st): State<Shared>,
    Path(realm): Path<String>,
    headers: HeaderMap,
    Extension(ip): Extension<ClientIp>,
    Form(f): Form<CodeForm>,
) -> Response {
    let rl = match realm_or_404(&st, &realm) {
        Ok(r) => r,
        Err(r) => return r,
    };
    let Some(c) = st.mfa.peek(&f.ticket, &realm) else {
        return expired();
    };
    if !matches!(c.stage, Stage::Verify) {
        return expired();
    }
    if let Some(secs) = blocked_secs(&st, &realm, &c.username, &ip.0) {
        return challenge_page(&rl, &f.ticket, Some(&authorize::throttle_message(secs)));
    }
    match verify_user_factor(&st, &realm, &c.user_id, &f.code, true) {
        Ok(Some(factor)) => {
            let Some(c) = st.mfa.take(&f.ticket, &realm) else {
                return expired();
            };
            let method = match factor {
                Factor::Totp => "password+totp",
                Factor::Recovery => "password+recovery",
            };
            st.limiter.clear(&format!("mfa:u:{realm}:{}", c.username.to_lowercase()));
            audit::log(st.store.as_ref(), Some(&realm), &c.username, "login.success", &format!("{method}; ip={}", ip.0));
            complete_next(&st, c, &headers, &ip.0)
        }
        Ok(None) => {
            record_factor_failure(&st, &c, &ip.0);
            challenge_page(&rl, &f.ticket, Some("That code is not valid or has already been used."))
        }
        Err(r) => r,
    }
}

pub async fn enroll(
    State(st): State<Shared>,
    Path(realm): Path<String>,
    headers: HeaderMap,
    Extension(ip): Extension<ClientIp>,
    Form(f): Form<CodeForm>,
) -> Response {
    let rl = match realm_or_404(&st, &realm) {
        Ok(r) => r,
        Err(r) => return r,
    };
    let Some(c) = st.mfa.peek(&f.ticket, &realm) else {
        return expired();
    };
    let Stage::Enroll { secret, recovery } = c.stage.clone() else {
        return expired();
    };
    if let Some(secs) = blocked_secs(&st, &realm, &c.username, &ip.0) {
        return enroll_page(&rl, &c, &f.ticket, Some(&authorize::throttle_message(secs)));
    }
    let Some(step) = totp::verify_at(&secret, &f.code, crypto::now(), 1) else {
        record_factor_failure(&st, &c, &ip.0);
        return enroll_page(&rl, &c, &f.ticket, Some("That code does not match this setup. Check the setup key and try again."));
    };
    let Some(c) = st.mfa.take(&f.ticket, &realm) else {
        return expired();
    };
    let stored_secret = match st.master_key.as_ref() {
        Some(m) => keyring::seal(m, &keyring::totp_aad(&realm, &c.user_id), &secret),
        None => secret,
    };
    let hashes: Vec<String> = recovery.iter().map(|c| totp::hash_recovery_code(c)).collect();
    let rec = TotpRecord {
        realm: realm.clone(),
        user_id: c.user_id.clone(),
        secret: stored_secret,
        created_at: crypto::now(),
        last_step: Some(step),
        recovery_count: hashes.len(),
    };
    if let Err(r) = enabled_user(&st, &realm, &c.user_id) {
        return r;
    }
    // Self-service enrollment was authorized by an SSO session when the ticket was issued. The
    // enrollment endpoint itself is unauthenticated so mandatory password enrollment can use it;
    // for the self-service case, require that a session for the same user is still active before
    // creating the authenticator. Otherwise a ticket abandoned before an admin/sign-out revocation
    // would remain a way to write new second-factor state.
    if matches!(c.next, Next::Manage) {
        match authorize::current_session(&st, &realm, &headers) {
            Ok(Some((session_user, _))) if session_user.id == c.user_id => {}
            Ok(_) => {
                return authorize::html(
                    StatusCode::UNAUTHORIZED,
                    web::error_page("Sign in again", "Your session ended before setup finished. Sign in and start again."),
                )
            }
            Err(r) => return r,
        }
    }
    match st.store.create_totp(&rec, &hashes) {
        Ok(true) => {}
        Ok(false) => {
            return authorize::html(
                StatusCode::CONFLICT,
                web::error_page("Authenticator already enabled", "This account already has an authenticator. Start again to sign in."),
            )
        }
        Err(e) => return internal(e),
    }
    audit::log(st.store.as_ref(), Some(&realm), &c.username, "totp.enable", &format!("ip={}", ip.0));
    let shell_user = User { id: c.user_id, realm: realm.clone(), username: c.username.clone(), email: None, password_hash: None, enabled: true };
    let ticket = make_challenge(&st, &shell_user, Stage::Recovery, c.next);
    authorize::html(StatusCode::OK, web::recovery_codes_page(&rl.display_name, &rl.name, &ticket, &recovery))
}

pub async fn finish(
    State(st): State<Shared>,
    Path(realm): Path<String>,
    headers: HeaderMap,
    Extension(ip): Extension<ClientIp>,
    Form(f): Form<TicketForm>,
) -> Response {
    let Some(c) = st.mfa.peek(&f.ticket, &realm) else {
        return expired();
    };
    if !matches!(c.stage, Stage::Recovery) {
        return expired();
    }
    let Some(c) = st.mfa.take(&f.ticket, &realm) else {
        return expired();
    };
    complete_next(&st, c, &headers, &ip.0)
}

// ------------------------------------------------------------------ account self-service

fn account_user(st: &Shared, realm: &str, headers: &HeaderMap) -> Result<(Realm, User), Response> {
    let rl = realm_or_404(st, realm)?;
    let user = crate::passkey::require_user(st, realm, headers)?;
    Ok((rl, user))
}

pub async fn account_start(State(st): State<Shared>, Path(realm): Path<String>, headers: HeaderMap, Form(f): Form<ManageCsrfForm>) -> Response {
    let (rl, user) = match account_user(&st, &realm, &headers) {
        Ok(x) => x,
        Err(r) => return r,
    };
    if let Err(r) = check_management_csrf(&st, &headers, &realm, &user, &f.csrf) {
        return r;
    }
    match st.store.get_totp(&realm, &user.id) {
        Ok(Some(_)) => {
            return authorize::html(StatusCode::CONFLICT, web::error_page("Already enabled", "An authenticator is already enabled for this account."))
        }
        Ok(None) => {}
        Err(e) => return internal(e),
    }
    let ticket = new_enrollment(&st, &user, Next::Manage);
    let c = match st.mfa.peek(&ticket, &realm) {
        Some(c) => c,
        None => return expired(),
    };
    enroll_page(&rl, &c, &ticket, None)
}

/// Verifies a self-service management action without turning it into a login challenge.
fn verify_management(st: &Shared, realm: &str, user: &User, code: &str, ip: &str, allow_recovery: bool) -> Result<Option<Factor>, Response> {
    if let Some(secs) = blocked_secs(st, realm, &user.username, ip) {
        return Err(authorize::html(StatusCode::TOO_MANY_REQUESTS, web::error_page("Too many attempts", &authorize::throttle_message(secs))));
    }
    match verify_user_factor(st, realm, &user.id, code, allow_recovery) {
        Ok(Some(f)) => Ok(Some(f)),
        Ok(None) => {
            let now = crypto::now();
            st.limiter.fail(&format!("mfa:u:{realm}:{}", user.username.to_lowercase()), now);
            st.limiter.fail(&format!("ip:{ip}"), now);
            audit::log(st.store.as_ref(), Some(realm), &user.username, "totp.management_failure", &format!("ip={ip}"));
            Ok(None)
        }
        Err(r) => Err(r),
    }
}

fn management_refused() -> Response {
    authorize::html(
        StatusCode::UNAUTHORIZED,
        web::error_page("Code not accepted", "The authenticator or recovery code is not valid, or has already been used."),
    )
}

fn account_redirect(realm: &str) -> Response {
    (StatusCode::SEE_OTHER, [(header::LOCATION, format!("/realms/{realm}/account")), (header::CACHE_CONTROL, "no-store".into())]).into_response()
}

pub async fn account_disable(
    State(st): State<Shared>,
    Path(realm): Path<String>,
    headers: HeaderMap,
    Extension(ip): Extension<ClientIp>,
    Form(f): Form<ManageCodeForm>,
) -> Response {
    let (_rl, user) = match account_user(&st, &realm, &headers) {
        Ok(x) => x,
        Err(r) => return r,
    };
    if let Err(r) = check_management_csrf(&st, &headers, &realm, &user, &f.csrf) {
        return r;
    }
    match verify_management(&st, &realm, &user, &f.code, &ip.0, true) {
        Ok(Some(_)) => match st.store.delete_totp(&realm, &user.id) {
            Ok(_) => {
                audit::log(st.store.as_ref(), Some(&realm), &user.username, "totp.disable", &format!("ip={}", ip.0));
                account_redirect(&realm)
            }
            Err(e) => internal(e),
        },
        Ok(None) => management_refused(),
        Err(r) => r,
    }
}

pub async fn account_recovery(
    State(st): State<Shared>,
    Path(realm): Path<String>,
    headers: HeaderMap,
    Extension(ip): Extension<ClientIp>,
    Form(f): Form<ManageCodeForm>,
) -> Response {
    let (rl, user) = match account_user(&st, &realm, &headers) {
        Ok(x) => x,
        Err(r) => return r,
    };
    if let Err(r) = check_management_csrf(&st, &headers, &realm, &user, &f.csrf) {
        return r;
    }
    match verify_management(&st, &realm, &user, &f.code, &ip.0, false) {
        Ok(Some(Factor::Totp)) => {
            let Some(mut rec) = (match st.store.get_totp(&realm, &user.id) {
                Ok(r) => r,
                Err(e) => return internal(e),
            }) else {
                return management_refused();
            };
            let recovery = totp::generate_recovery_codes();
            let hashes: Vec<String> = recovery.iter().map(|c| totp::hash_recovery_code(c)).collect();
            rec.recovery_count = hashes.len();
            if let Err(e) = st.store.save_totp(&rec, &hashes) {
                return internal(e);
            }
            audit::log(st.store.as_ref(), Some(&realm), &user.username, "totp.recovery_reset", &format!("ip={}", ip.0));
            let ticket = make_challenge(&st, &user, Stage::Recovery, Next::Manage);
            authorize::html(StatusCode::OK, web::recovery_codes_page(&rl.display_name, &rl.name, &ticket, &recovery))
        }
        Ok(_) => management_refused(),
        Err(r) => r,
    }
}
