//! End-to-end TOTP enrollment, mandatory second-factor, replay and recovery-code tests.
use axum::{
    body::Body,
    http::{header, HeaderMap, Method, Request, StatusCode},
    Router,
};
use http_body_util::BodyExt;
use rampart_core::spec::{apply, RealmSpec};
use rampart_core::{crypto, totp, Store};
use rampart_oidc::{router, AppState};
use std::sync::Arc;
use tower::ServiceExt;

const SPEC: &str = r#"
realm: demo
display_name: Demo Realm
clients:
  - client_id: web
    public: true
    redirect_uris: ["http://localhost:3000/cb"]
users:
  - username: alice
    password: correct horse
"#;
const SPEC_REQUIRED: &str = r#"
realm: demo
display_name: Demo Realm
require_totp: true
clients:
  - client_id: web
    public: true
    redirect_uris: ["http://localhost:3000/cb"]
users:
  - username: alice
    password: correct horse
"#;
const R: &str = "/realms/demo";
const BASE: &str = "/realms/demo/protocol/openid-connect";
const CB: &str = "http://localhost:3000/cb";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

fn app_for(spec: &str) -> (Router, Arc<rampart_store::SqliteStore>) {
    let store = Arc::new(rampart_store::SqliteStore::open(":memory:").unwrap());
    apply(store.as_ref(), &RealmSpec::from_yaml(spec).unwrap(), false).unwrap();
    (router(Arc::new(AppState::new(store.clone(), "http://localhost:8080", false))), store)
}

async fn send(app: &Router, req: Request<Body>) -> (StatusCode, HeaderMap, String) {
    let resp = app.clone().oneshot(req).await.unwrap();
    let (parts, body) = resp.into_parts();
    let bytes = body.collect().await.unwrap().to_bytes();
    (parts.status, parts.headers, String::from_utf8_lossy(&bytes).into_owned())
}

fn form(pairs: &[(&str, &str)]) -> String {
    url::form_urlencoded::Serializer::new(String::new()).extend_pairs(pairs).finish()
}

fn post_form(path: &str, pairs: &[(&str, &str)], cookie: Option<&str>) -> Request<Body> {
    let mut b = Request::builder().method(Method::POST).uri(path).header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
    if let Some(c) = cookie {
        b = b.header(header::COOKIE, c);
    }
    b.body(Body::from(form(pairs))).unwrap()
}

fn get(path: &str, cookie: Option<&str>) -> Request<Body> {
    let mut b = Request::builder().uri(path);
    if let Some(c) = cookie {
        b = b.header(header::COOKIE, c);
    }
    b.body(Body::empty()).unwrap()
}

fn cookie_named(h: &HeaderMap, name: &str) -> Option<String> {
    h.get_all(header::SET_COOKIE).iter().filter_map(|v| v.to_str().ok()).find_map(|c| {
        let pair = c.split(';').next().unwrap();
        pair.split_once('=').filter(|(k, _)| *k == name).map(|_| pair.to_string())
    })
}

fn hidden_input(body: &str, name: &str) -> String {
    let needle = format!("name=\"{name}\" value=\"");
    let i = body.find(&needle).unwrap_or_else(|| panic!("hidden input {name} missing from {body}")) + needle.len();
    body[i..i + body[i..].find('"').unwrap()].to_string()
}

fn secret_from_enrollment(body: &str) -> String {
    let i = body.find("secret=").expect("otpauth secret missing") + "secret=".len();
    body[i..].chars().take_while(|c| c.is_ascii_uppercase() || c.is_ascii_digit()).collect()
}

fn recovery_codes(body: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = body;
    while let Some(i) = rest.find("<li><code>") {
        rest = &rest[i + 10..];
        let end = rest.find("</code>").unwrap();
        out.push(rest[..end].to_string());
    }
    out
}

fn auth_pairs() -> Vec<(&'static str, &'static str)> {
    vec![
        ("response_type", "code"),
        ("client_id", "web"),
        ("redirect_uri", CB),
        ("scope", "openid"),
        ("state", "xyz"),
        ("code_challenge", CHALLENGE),
        ("code_challenge_method", "S256"),
    ]
}

async fn oidc_password_submit(app: &Router, user: &str, password: &str) -> (StatusCode, HeaderMap, String) {
    let auth = auth_pairs();
    let (s, h, page) = send(app, get(&format!("{BASE}/auth?{}", form(&auth)), None)).await;
    assert_eq!(s, StatusCode::OK, "{page}");
    let preauth = cookie_named(&h, "rampart_preauth").unwrap();
    let csrf = hidden_input(&page, "csrf");
    let mut pairs = auth.clone();
    pairs.push(("csrf", &csrf));
    pairs.push(("username", user));
    pairs.push(("password", password));
    send(app, post_form(&format!("{BASE}/auth"), &pairs, Some(&preauth))).await
}

async fn account_password_submit(app: &Router, user: &str, password: &str) -> (StatusCode, HeaderMap, String) {
    let (s, h, page) = send(app, get(&format!("{R}/account"), None)).await;
    assert_eq!(s, StatusCode::OK, "{page}");
    let preauth = cookie_named(&h, "rampart_preauth").unwrap();
    let csrf = hidden_input(&page, "csrf");
    send(app, post_form(&format!("{R}/account"), &[("csrf", &csrf), ("username", user), ("password", password)], Some(&preauth))).await
}

async fn finish_enrollment(app: &Router, page: &str, cookie: Option<&str>) -> (String, Vec<String>) {
    let ticket = hidden_input(page, "ticket");
    let secret = secret_from_enrollment(page);
    let code = totp::code_at(&secret, crypto::now()).unwrap();
    let (s, _h, recovery_page) = send(app, post_form(&format!("{R}/mfa/enroll"), &[("ticket", &ticket), ("code", &code)], cookie)).await;
    assert_eq!(s, StatusCode::OK, "{recovery_page}");
    let codes = recovery_codes(&recovery_page);
    assert_eq!(codes.len(), totp::RECOVERY_COUNT);
    (secret, codes)
}

async fn continue_recovery(app: &Router, recovery_page: &str) -> (StatusCode, HeaderMap, String) {
    let ticket = hidden_input(recovery_page, "ticket");
    send(app, post_form(&format!("{R}/mfa/continue"), &[("ticket", &ticket)], None)).await
}

async fn answer_challenge(app: &Router, page: &str, code: &str) -> (StatusCode, HeaderMap, String) {
    let ticket = hidden_input(page, "ticket");
    send(app, post_form(&format!("{R}/mfa/verify"), &[("ticket", &ticket), ("code", code)], None)).await
}

fn wrong_code(secret: &str) -> String {
    let now = crypto::now();
    let valid: Vec<String> = [-1, 0, 1].iter().map(|d| totp::code_at(secret, now + d * totp::STEP_SECS).unwrap()).collect();
    (0..1_000_000u32).map(|n| format!("{n:06}")).find(|c| !valid.contains(c)).unwrap()
}

fn code_offset(secret: &str, steps: i64) -> String {
    totp::code_at(secret, crypto::now() + steps * totp::STEP_SECS).unwrap()
}

fn next_code(secret: &str) -> String {
    code_offset(secret, 1)
}

#[tokio::test]
async fn voluntary_enrollment_then_oidc_and_account_password_logins_require_a_factor() {
    let (app, store) = app_for(SPEC);

    // Enroll from the authenticated account page.
    let (s, h, page) = account_password_submit(&app, "alice", "correct horse").await;
    assert_eq!(s, StatusCode::SEE_OTHER, "{page}");
    let account_cookie = cookie_named(&h, "rampart_sso").unwrap();
    let (s, _, account) = send(&app, get(&format!("{R}/account"), Some(&account_cookie))).await;
    assert!(s == StatusCode::OK && account.contains("Set up an authenticator"), "{account}");
    let account_csrf = hidden_input(&account, "csrf");
    let (s, _, _) = send(&app, post_form(&format!("{R}/account/totp/start"), &[("csrf", "wrong")], Some(&account_cookie))).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "account management forms require their CSRF token");
    let (s, _, enroll_page) = send(&app, post_form(&format!("{R}/account/totp/start"), &[("csrf", &account_csrf)], Some(&account_cookie))).await;
    assert_eq!(s, StatusCode::OK, "{enroll_page}");
    assert!(enroll_page.contains("otpauth://totp/") && enroll_page.contains("<svg"), "setup secret and local QR are shown");
    let (secret, codes) = finish_enrollment(&app, &enroll_page, Some(&account_cookie)).await;
    let alice = store.get_user_by_username("demo", "alice").unwrap().unwrap();
    let rec = store.get_totp("demo", &alice.id).unwrap().unwrap();
    assert_eq!(rec.recovery_count, totp::RECOVERY_COUNT);

    // OIDC password login stops at the second-factor page; a wrong code does not continue.
    let (s, h, challenge) = oidc_password_submit(&app, "alice", "correct horse").await;
    assert!(s == StatusCode::OK && challenge.contains("Two-factor sign-in"), "{challenge}");
    assert!(h.get(header::LOCATION).is_none() && cookie_named(&h, "rampart_sso").is_none(), "no session or client redirect before MFA");
    let (s, _, bad) = answer_challenge(&app, &challenge, &wrong_code(&secret)).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "{bad}");

    // A fresh authenticator code completes the original authorization request.
    let (s, _h, challenge) = oidc_password_submit(&app, "alice", "correct horse").await;
    assert_eq!(s, StatusCode::OK, "{challenge}");
    let first_code = next_code(&secret);
    let (s, h, b) = answer_challenge(&app, &challenge, &first_code).await;
    assert_eq!(s, StatusCode::SEE_OTHER, "{b}");
    assert!(cookie_named(&h, "rampart_sso").is_some());
    let (s, _, _) = answer_challenge(&app, &challenge, &first_code).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "a completed ticket is single-use");

    // The same authenticator code cannot be reused for a later sign-in either.
    let (_, _, challenge) = oidc_password_submit(&app, "alice", "correct horse").await;
    let (s, _, b) = answer_challenge(&app, &challenge, &first_code).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "TOTP replay must fail: {b}");

    // Recovery codes work once and only once.
    let (_, _, challenge) = oidc_password_submit(&app, "alice", "correct horse").await;
    let (s, h, b) = answer_challenge(&app, &challenge, &codes[0]).await;
    assert_eq!(s, StatusCode::SEE_OTHER, "{b}");
    assert!(h[header::LOCATION].to_str().unwrap().starts_with(CB));
    let (_, _, challenge) = oidc_password_submit(&app, "alice", "correct horse").await;
    let (s, _, b) = answer_challenge(&app, &challenge, &codes[0]).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "recovery code replay must fail: {b}");

    // The standalone account login is enforced too.
    let (s, _, challenge) = account_password_submit(&app, "alice", "correct horse").await;
    assert!(s == StatusCode::OK && challenge.contains("Two-factor sign-in"), "{challenge}");
    let (s, h, b) = answer_challenge(&app, &challenge, &codes[1]).await;
    assert_eq!(s, StatusCode::SEE_OTHER, "{b}");
    assert_eq!(h[header::LOCATION].to_str().unwrap(), "/realms/demo/account");
    let cookie = cookie_named(&h, "rampart_sso").unwrap();

    // Disabling requires a valid factor; afterwards password login is single-factor again.
    let (_, _, account) = send(&app, get(&format!("{R}/account"), Some(&cookie))).await;
    let account_csrf = hidden_input(&account, "csrf");
    let (s, _, _) = send(&app, post_form(&format!("{R}/account/totp/disable"), &[("csrf", &account_csrf), ("code", "000000")], Some(&cookie))).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, _, b) = send(&app, post_form(&format!("{R}/account/totp/disable"), &[("csrf", &account_csrf), ("code", &codes[2])], Some(&cookie))).await;
    assert_eq!(s, StatusCode::SEE_OTHER, "{b}");
    assert!(store.get_totp("demo", &alice.id).unwrap().is_none());
    let (s, h, _) = oidc_password_submit(&app, "alice", "correct horse").await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    assert!(h[header::LOCATION].to_str().unwrap().starts_with(CB));
}

#[tokio::test]
async fn realm_policy_forces_enrollment_before_the_first_password_login_finishes() {
    let (app, store) = app_for(SPEC_REQUIRED);
    let (s, h, enroll) = oidc_password_submit(&app, "alice", "correct horse").await;
    assert!(s == StatusCode::OK && enroll.contains("Set up two-factor sign-in"), "{enroll}");
    assert!(h.get(header::LOCATION).is_none() && cookie_named(&h, "rampart_sso").is_none(), "no access before enrollment");

    let ticket = hidden_input(&enroll, "ticket");
    let secret = secret_from_enrollment(&enroll);
    let (s, _, bad) = send(&app, post_form(&format!("{R}/mfa/enroll"), &[("ticket", &ticket), ("code", &wrong_code(&secret))], None)).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "{bad}");

    let code = totp::code_at(&secret, crypto::now()).unwrap();
    let (s, _, recovery_page) = send(&app, post_form(&format!("{R}/mfa/enroll"), &[("ticket", &ticket), ("code", &code)], None)).await;
    assert_eq!(s, StatusCode::OK, "{recovery_page}");
    assert_eq!(recovery_codes(&recovery_page).len(), totp::RECOVERY_COUNT);
    let (s, h, b) = continue_recovery(&app, &recovery_page).await;
    assert_eq!(s, StatusCode::SEE_OTHER, "{b}");
    let loc = h[header::LOCATION].to_str().unwrap();
    assert!(loc.starts_with(CB) && loc.contains("code="), "{loc}");
    assert!(cookie_named(&h, "rampart_sso").is_some());

    let alice = store.get_user_by_username("demo", "alice").unwrap().unwrap();
    assert!(store.get_totp("demo", &alice.id).unwrap().is_some());
    let exported = rampart_core::spec::export(store.as_ref(), "demo").unwrap().unwrap();
    assert!(exported.require_totp);
    assert!(exported.to_yaml().contains("require_totp: true"));
}

async fn enroll_from_account(app: &Router) -> (String, String, Vec<String>) {
    let (s, h, page) = account_password_submit(app, "alice", "correct horse").await;
    assert_eq!(s, StatusCode::SEE_OTHER, "{page}");
    let cookie = cookie_named(&h, "rampart_sso").unwrap();
    let (s, _, account) = send(app, get(&format!("{R}/account"), Some(&cookie))).await;
    assert_eq!(s, StatusCode::OK, "{account}");
    let csrf = hidden_input(&account, "csrf");
    let (s, _, enroll) = send(app, post_form(&format!("{R}/account/totp/start"), &[("csrf", &csrf)], Some(&cookie))).await;
    assert_eq!(s, StatusCode::OK, "{enroll}");
    let (secret, codes) = finish_enrollment(app, &enroll, Some(&cookie)).await;
    (cookie, secret, codes)
}

#[tokio::test]
async fn totp_replay_and_management_recovery_code_rules() {
    let (app, store) = app_for(SPEC);
    let (cookie, secret, codes) = enroll_from_account(&app).await;
    let alice = store.get_user_by_username("demo", "alice").unwrap().unwrap();
    let (_, _, account) = send(&app, get(&format!("{R}/account"), Some(&cookie))).await;
    let account_csrf = hidden_input(&account, "csrf");

    // Regenerating recovery codes accepts only the authenticator, not a recovery code. The refused
    // recovery code must not be consumed as a side effect.
    let (s, _, _) =
        send(&app, post_form(&format!("{R}/account/totp/recovery"), &[("csrf", &account_csrf), ("code", &codes[0])], Some(&cookie))).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert_eq!(store.get_totp("demo", &alice.id).unwrap().unwrap().recovery_count, totp::RECOVERY_COUNT);
    let (_, _, challenge) = oidc_password_submit(&app, "alice", "correct horse").await;
    let (s, _, b) = answer_challenge(&app, &challenge, &codes[0]).await;
    assert_eq!(s, StatusCode::SEE_OTHER, "refused recovery code was consumed: {b}");

    // A fresh authenticator code regenerates the set. Old recovery codes are invalidated atomically.
    let regen_code = next_code(&secret);
    let (s, _, page) =
        send(&app, post_form(&format!("{R}/account/totp/recovery"), &[("csrf", &account_csrf), ("code", &regen_code)], Some(&cookie))).await;
    assert_eq!(s, StatusCode::OK, "{page}");
    let new_codes = recovery_codes(&page);
    assert_eq!(new_codes.len(), totp::RECOVERY_COUNT);
    assert_ne!(new_codes, codes);
    let (s, h, b) = continue_recovery(&app, &page).await;
    assert_eq!(s, StatusCode::SEE_OTHER, "{b}");
    assert_eq!(h[header::LOCATION].to_str().unwrap(), "/realms/demo/account");

    let (_, _, challenge) = oidc_password_submit(&app, "alice", "correct horse").await;
    let (s, _, _) = answer_challenge(&app, &challenge, &codes[1]).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "old recovery sets are replaced");
    let (_, _, challenge) = oidc_password_submit(&app, "alice", "correct horse").await;
    let (s, _, b) = answer_challenge(&app, &challenge, &new_codes[0]).await;
    assert_eq!(s, StatusCode::SEE_OTHER, "new recovery code should work: {b}");
}

#[tokio::test]
async fn mfa_throttling_survives_restarting_the_password_login() {
    let (app, _store) = app_for(SPEC);
    let (_cookie, secret, _codes) = enroll_from_account(&app).await;
    let wrong = wrong_code(&secret);

    let (_, _, challenge) = oidc_password_submit(&app, "alice", "correct horse").await;
    for _ in 0..rampart_core::limiter::MAX_USER_FAILS {
        let (s, _, _) = answer_challenge(&app, &challenge, &wrong).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
    }
    let good = next_code(&secret);
    let (s, _, _) = answer_challenge(&app, &challenge, &good).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "the user second-factor limiter is active");

    // Restarting password login clears the password failure counter, but must not reset the separate
    // second-factor failure counter and turn it into a brute-force oracle.
    let (s, h, challenge) = oidc_password_submit(&app, "alice", "correct horse").await;
    assert_eq!(s, StatusCode::OK, "{challenge}");
    let (s, h2, _) = answer_challenge(&app, &challenge, &good).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert!(cookie_named(&h, "rampart_sso").is_none() && cookie_named(&h2, "rampart_sso").is_none());
}

#[tokio::test]
async fn a_second_enrollment_cannot_replace_the_first_secret() {
    let (app, store) = app_for(SPEC);
    let (s, h, page) = account_password_submit(&app, "alice", "correct horse").await;
    assert_eq!(s, StatusCode::SEE_OTHER, "{page}");
    let cookie = cookie_named(&h, "rampart_sso").unwrap();

    let (_, _, account) = send(&app, get(&format!("{R}/account"), Some(&cookie))).await;
    let account_csrf = hidden_input(&account, "csrf");
    let start = || post_form(&format!("{R}/account/totp/start"), &[("csrf", &account_csrf)], Some(&cookie));
    let (s, _, first_page) = send(&app, start()).await;
    assert_eq!(s, StatusCode::OK, "{first_page}");
    let (s, _, second_page) = send(&app, start()).await;
    assert_eq!(s, StatusCode::OK, "{second_page}");
    let first_secret = secret_from_enrollment(&first_page);
    let second_secret = secret_from_enrollment(&second_page);
    assert_ne!(first_secret, second_secret);

    let (_secret, _codes) = finish_enrollment(&app, &first_page, Some(&cookie)).await;
    let ticket = hidden_input(&second_page, "ticket");
    let code = totp::code_at(&second_secret, crypto::now()).unwrap();
    let (s, _, b) = send(&app, post_form(&format!("{R}/mfa/enroll"), &[("ticket", &ticket), ("code", &code)], Some(&cookie))).await;
    assert_eq!(s, StatusCode::CONFLICT, "{b}");

    let alice = store.get_user_by_username("demo", "alice").unwrap().unwrap();
    assert_eq!(store.get_totp("demo", &alice.id).unwrap().unwrap().secret, first_secret);
    let (s, _, _) = send(&app, start()).await;
    assert_eq!(s, StatusCode::CONFLICT, "starting enrollment again is refused while enabled");
}

#[tokio::test]
async fn enrollment_seals_the_secret_with_the_configured_master_key() {
    let store = Arc::new(rampart_store::SqliteStore::open(":memory:").unwrap());
    apply(store.as_ref(), &RealmSpec::from_yaml(SPEC).unwrap(), false).unwrap();
    let master = rampart_core::keyring::MasterKey::from_base64(&rampart_core::keyring::MasterKey::generate()).unwrap();
    let app = router(Arc::new(AppState::new(store.clone(), "http://localhost:8080", false).with_master_key(Some(master.clone()))));

    let (_cookie, secret, _codes) = enroll_from_account(&app).await;
    let alice = store.get_user_by_username("demo", "alice").unwrap().unwrap();
    let stored = store.get_totp("demo", &alice.id).unwrap().unwrap().secret;
    assert!(stored.starts_with("enc:v1:") && !stored.contains(&secret), "database does not contain the plaintext secret");
    let opened = rampart_core::keyring::open(Some(&master), &rampart_core::keyring::totp_aad("demo", &alice.id), &stored).unwrap();
    assert_eq!(opened, secret);
}

#[tokio::test]
async fn self_service_enrollment_requires_a_live_session_at_activation() {
    let (app, store) = app_for(SPEC);
    let (s, h, page) = account_password_submit(&app, "alice", "correct horse").await;
    assert_eq!(s, StatusCode::SEE_OTHER, "{page}");
    let cookie = cookie_named(&h, "rampart_sso").unwrap();
    let (_, _, account) = send(&app, get(&format!("{R}/account"), Some(&cookie))).await;
    let account_csrf = hidden_input(&account, "csrf");
    let (s, _, enroll) = send(&app, post_form(&format!("{R}/account/totp/start"), &[("csrf", &account_csrf)], Some(&cookie))).await;
    assert_eq!(s, StatusCode::OK, "{enroll}");

    // Revoking the session after the setup page is shown must invalidate its capability to write
    // second-factor state; otherwise a pending ticket would outlive the authorization that created it.
    let token = cookie.strip_prefix("rampart_sso=").unwrap();
    store.delete_session(&crypto::sha256_b64(token)).unwrap();
    let ticket = hidden_input(&enroll, "ticket");
    let secret = secret_from_enrollment(&enroll);
    let code = totp::code_at(&secret, crypto::now()).unwrap();
    let (s, _, _) = send(&app, post_form(&format!("{R}/mfa/enroll"), &[("ticket", &ticket), ("code", &code)], Some(&cookie))).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let alice = store.get_user_by_username("demo", "alice").unwrap().unwrap();
    assert!(store.get_totp("demo", &alice.id).unwrap().is_none());
}
