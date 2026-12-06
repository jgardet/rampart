//! Social login against a mock upstream provider. The mock verifies what Rampart sends (client secret,
//! redirect URI, PKCE) and can issue forged tokens, so both directions are exercised.
use axum::{
    body::Body,
    extract::State,
    http::{header, HeaderMap, Method, Request, StatusCode},
    routing::{get, post},
    Form, Json, Router,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use http_body_util::BodyExt;
use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
use p256::{elliptic_curve::sec1::ToSec1Point, pkcs8::DecodePrivateKey, SecretKey};
use rampart_core::{
    crypto,
    keyring::{self, MasterKey},
    spec::{apply_with, RealmSpec},
    Store,
};
use rampart_oidc::{
    router,
    upstream::{BoxFuture, HttpResponse, UpstreamHttp},
    AppState,
};
use serde_json::{json, Value};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};
use tower::ServiceExt;

const GOOGLE: &str = "https://accounts.google.com";
const MS_TEMPLATE: &str = "https://login.microsoftonline.com/{tenantid}/v2.0";
const TID: &str = "11111111-2222-3333-4444-555555555555";
const OTHER_TID: &str = "99999999-2222-3333-4444-555555555555";
const OID: &str = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
const R: &str = "/realms/demo";
const BASE: &str = "/realms/demo/protocol/openid-connect";
const CB: &str = "http://localhost:3000/cb";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

// ------------------------------------------------------------------ mock upstream provider

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Normal,
    WrongKey,
    Hs256,
    NoneAlg,
    Down,
}

struct Mock {
    pem: String,
    other_pem: String,
    jwk: Value,
    issuer: String,
    claims: Mutex<Value>,
    challenge: Mutex<String>,
    mode: Mutex<Mode>,
    last_form: Mutex<HashMap<String, String>>,
}

impl Mock {
    fn new(issuer: &str) -> Arc<Self> {
        let pem = keyring::new_key_pem().unwrap();
        let sk = SecretKey::from_pkcs8_pem(&pem).unwrap();
        let pt = sk.public_key().to_sec1_point(false);
        let jwk =
            json!({"kty":"EC","crv":"P-256","use":"sig","alg":"ES256","kid":"up-1","x":B64.encode(pt.x().unwrap()),"y":B64.encode(pt.y().unwrap())});
        Arc::new(Mock {
            pem,
            other_pem: keyring::new_key_pem().unwrap(),
            jwk,
            issuer: issuer.into(),
            claims: Mutex::new(json!({})),
            challenge: Mutex::new(String::new()),
            mode: Mutex::new(Mode::Normal),
            last_form: Mutex::new(HashMap::new()),
        })
    }

    fn set(&self, claims: Value, challenge: &str) {
        *self.claims.lock().unwrap() = claims;
        *self.challenge.lock().unwrap() = challenge.into();
    }

    fn mode(&self, m: Mode) {
        *self.mode.lock().unwrap() = m;
    }
}

async fn up_discovery(State(m): State<Arc<Mock>>) -> axum::response::Response {
    use axum::response::IntoResponse;
    if *m.mode.lock().unwrap() == Mode::Down {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }
    Json(json!({
        "issuer": m.issuer,
        "authorization_endpoint": "https://upstream.test/authorize",
        "token_endpoint": "https://upstream.test/token",
        "jwks_uri": "https://upstream.test/jwks"
    }))
    .into_response()
}

async fn up_jwks(State(m): State<Arc<Mock>>) -> Json<Value> {
    Json(json!({"keys": [m.jwk]}))
}

async fn up_token(State(m): State<Arc<Mock>>, Form(f): Form<HashMap<String, String>>) -> axum::response::Response {
    use axum::response::IntoResponse;
    *m.last_form.lock().unwrap() = f.clone();
    let get = |k: &str| f.get(k).map(String::as_str).unwrap_or("");
    let pkce_ok = crypto::sha256_b64(get("code_verifier")) == *m.challenge.lock().unwrap();
    if get("grant_type") != "authorization_code"
        || get("client_id") != "g-client"
        || get("client_secret") != "g-secret"
        || get("code") != "up-code"
        || !pkce_ok
    {
        return (StatusCode::BAD_REQUEST, Json(json!({"error": "invalid_grant"}))).into_response();
    }
    let claims = m.claims.lock().unwrap().clone();
    let mut h = Header::new(Algorithm::ES256);
    h.kid = Some("up-1".into());
    let token = match *m.mode.lock().unwrap() {
        Mode::WrongKey => encode(&h, &claims, &EncodingKey::from_ec_pem(m.other_pem.as_bytes()).unwrap()).unwrap(),
        Mode::Hs256 => {
            let mut h = Header::new(Algorithm::HS256);
            h.kid = Some("up-1".into());
            encode(&h, &claims, &EncodingKey::from_secret(b"secret").unwrap()).unwrap()
        }
        Mode::NoneAlg => format!("{}.{}.", B64.encode(r#"{"alg":"none","typ":"JWT"}"#), B64.encode(claims.to_string())),
        _ => encode(&h, &claims, &EncodingKey::from_ec_pem(m.pem.as_bytes()).unwrap()).unwrap(),
    };
    Json(json!({"id_token": token, "access_token": "at", "token_type": "Bearer"})).into_response()
}

struct MockHttp {
    router: Router,
}

impl MockHttp {
    async fn call(&self, req: Request<Body>) -> Result<HttpResponse, String> {
        let r = self.router.clone().oneshot(req).await.expect("in-memory router is infallible");
        let status = r.status().as_u16();
        let body = r.into_body().collect().await.map_err(|e| e.to_string())?.to_bytes().to_vec();
        Ok(HttpResponse { status, body })
    }
}

impl UpstreamHttp for MockHttp {
    fn get<'a>(&'a self, url: &'a str) -> BoxFuture<'a, Result<HttpResponse, String>> {
        Box::pin(async move {
            let u = url::Url::parse(url).map_err(|e| e.to_string())?;
            self.call(Request::builder().uri(u.path()).body(Body::empty()).unwrap()).await
        })
    }

    fn post_form<'a>(&'a self, url: &'a str, form: &'a [(String, String)]) -> BoxFuture<'a, Result<HttpResponse, String>> {
        Box::pin(async move {
            let u = url::Url::parse(url).map_err(|e| e.to_string())?;
            let body = url::form_urlencoded::Serializer::new(String::new()).extend_pairs(form.iter().map(|(k, v)| (k.as_str(), v.as_str()))).finish();
            self.call(
                Request::builder()
                    .method(Method::POST)
                    .uri(u.path())
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
        })
    }
}

// ------------------------------------------------------------------ environment and helpers

struct Env {
    app: Router,
    store: Arc<rampart_store::SqliteStore>,
    mock: Arc<Mock>,
}

fn spec(idps: &str) -> String {
    format!(
        "realm: demo\ndisplay_name: Demo Realm\nclients:\n  - client_id: web\n    public: true\n    redirect_uris: [\"{CB}\"]\nusers:\n  - username: alice\n    email: alice@example.com\n    password: alice-password\n  - username: bob\n    password: bob-password\nidentity_providers:\n{idps}"
    )
}

const GOOGLE_AUTO: &str = "  - alias: google\n    kind: google\n    client_id: g-client\n    client_secret: g-secret\n    auto_create: true\n";
const GOOGLE_EXISTING_ONLY: &str = "  - alias: google\n    kind: google\n    client_id: g-client\n    client_secret: g-secret\n";

impl Env {
    fn new(idps: &str, issuer: &str, master: Option<&MasterKey>, app_master: Option<&MasterKey>) -> Env {
        let mock = Mock::new(issuer);
        let up = Router::new()
            .route("/.well-known/openid-configuration", get(up_discovery))
            .route("/:tenant/v2.0/.well-known/openid-configuration", get(up_discovery))
            .route("/jwks", get(up_jwks))
            .route("/token", post(up_token))
            .with_state(mock.clone());
        let store = Arc::new(rampart_store::SqliteStore::open(":memory:").unwrap());
        apply_with(store.as_ref(), &RealmSpec::from_yaml(&spec(idps)).unwrap(), false, master).unwrap();
        let state = AppState::new(store.clone(), "http://localhost:8080", false)
            .with_http(Arc::new(MockHttp { router: up }))
            .with_master_key(app_master.cloned());
        Env { app: router(Arc::new(state)), store, mock }
    }

    fn google(idps: &str) -> Env {
        Env::new(idps, GOOGLE, None, None)
    }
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

fn get_req(path: &str, cookie: Option<&str>) -> Request<Body> {
    let mut b = Request::builder().uri(path);
    if let Some(c) = cookie {
        b = b.header(header::COOKIE, c);
    }
    b.body(Body::empty()).unwrap()
}

fn post_form(path: &str, pairs: &[(&str, &str)], cookie: Option<&str>) -> Request<Body> {
    let mut b = Request::builder().method(Method::POST).uri(path).header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
    if let Some(c) = cookie {
        b = b.header(header::COOKIE, c);
    }
    b.body(Body::from(form(pairs))).unwrap()
}

fn auth_pairs() -> Vec<(&'static str, &'static str)> {
    vec![
        ("response_type", "code"),
        ("client_id", "web"),
        ("redirect_uri", CB),
        ("scope", "openid email"),
        ("state", "xyz"),
        ("nonce", "n1"),
        ("code_challenge", CHALLENGE),
        ("code_challenge_method", "S256"),
    ]
}

fn query_of(url: &str) -> HashMap<String, String> {
    url::Url::parse(url).unwrap().query_pairs().into_owned().collect()
}

fn now() -> i64 {
    crypto::now()
}

fn between<'a>(s: &'a str, a: &str, b: &str) -> &'a str {
    let i = s.find(a).unwrap_or_else(|| panic!("`{a}` not found in:\n{s}")) + a.len();
    &s[i..i + s[i..].find(b).unwrap()]
}

/// Starts a social sign-in; returns the upstream authorization parameters and the browser cookie pair.
async fn start(env: &Env, alias: &str) -> (HashMap<String, String>, String, String) {
    let (s, h, b) = send(&env.app, get_req(&format!("{R}/broker/{alias}/login?{}", form(&auth_pairs())), None)).await;
    assert_eq!(s, StatusCode::SEE_OTHER, "{b}");
    let loc = h[header::LOCATION].to_str().unwrap();
    assert!(loc.starts_with("https://upstream.test/authorize?"), "{loc}");
    let set = h[header::SET_COOKIE].to_str().unwrap().to_string();
    (query_of(loc), set.split(';').next().unwrap().to_string(), set)
}

async fn callback(env: &Env, alias: &str, state: &str, cookie: Option<&str>) -> (StatusCode, HeaderMap, String) {
    send(&env.app, get_req(&format!("{R}/broker/{alias}/callback?{}", form(&[("code", "up-code"), ("state", state)])), cookie)).await
}

fn claims(iss: &str, up: &HashMap<String, String>, extra: Value) -> Value {
    let mut c = json!({"iss": iss, "aud": "g-client", "exp": now() + 300, "iat": now(), "nonce": up["nonce"]});
    for (k, v) in extra.as_object().unwrap() {
        c[k] = v.clone();
    }
    c
}

/// A complete Google sign-in with the given claims on top of valid ones.
async fn google_flow(env: &Env, extra: Value) -> (StatusCode, HeaderMap, String) {
    let (up, cookie, _) = start(env, "google").await;
    env.mock.set(claims(GOOGLE, &up, extra), &up["code_challenge"]);
    callback(env, "google", &up["state"], Some(&cookie)).await
}

fn ok_google() -> Value {
    json!({"sub": "g-123", "email": "New.User@Example.com", "email_verified": true})
}

fn user_count(env: &Env) -> usize {
    env.store.list_users("demo").unwrap().len()
}

async fn exchange(env: &Env, code: &str) -> Value {
    let (s, _, b) = send(
        &env.app,
        post_form(
            &format!("{BASE}/token"),
            &[("grant_type", "authorization_code"), ("client_id", "web"), ("code", code), ("redirect_uri", CB), ("code_verifier", VERIFIER)],
            None,
        ),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{b}");
    serde_json::from_str(&b).unwrap()
}

// ------------------------------------------------------------------ tests

#[tokio::test]
async fn google_signin_creates_an_account_and_continues_the_authorization() {
    let env = Env::google(GOOGLE_AUTO);

    // the login page offers the button and carries the authorization request along
    let (s, _, b) = send(&env.app, get_req(&format!("{BASE}/auth?{}", form(&auth_pairs())), None)).await;
    assert!(s == StatusCode::OK && b.contains("Continue with Google") && b.contains("/realms/demo/broker/google/login?"));
    assert!(b.contains("code_challenge="), "the request must survive the round trip");

    let (up, cookie, set) = start(&env, "google").await;
    assert!(set.contains("HttpOnly") && set.contains("SameSite=Lax") && set.contains("Path=/realms/demo/broker"));
    for (k, v) in [("client_id", "g-client"), ("response_type", "code"), ("scope", "openid email profile"), ("code_challenge_method", "S256")] {
        assert_eq!(up[k], v, "{k}");
    }
    assert_eq!(up["redirect_uri"], "http://localhost:8080/realms/demo/broker/google/callback");
    assert!(up["state"].len() >= 24 && up["nonce"].len() >= 24 && up["code_challenge"].len() == 43);

    env.mock.set(claims(GOOGLE, &up, ok_google()), &up["code_challenge"]);
    let (s, h, b) = callback(&env, "google", &up["state"], Some(&cookie)).await;
    assert_eq!(s, StatusCode::SEE_OTHER, "{b}");
    let q = query_of(h[header::LOCATION].to_str().unwrap());
    assert!(h[header::LOCATION].to_str().unwrap().starts_with(CB));
    assert_eq!(q["state"], "xyz");
    assert!(h.get_all(header::SET_COOKIE).iter().any(|c| c.to_str().unwrap().starts_with("rampart_sso=")), "a local SSO session starts");

    // what Rampart sent upstream
    let f = env.mock.last_form.lock().unwrap().clone();
    assert_eq!(f["client_secret"], "g-secret");
    assert_eq!(f["redirect_uri"], "http://localhost:8080/realms/demo/broker/google/callback");

    // the local code works like any other; the account was created from the verified e-mail
    let t = exchange(&env, &q["code"]).await;
    let ui = send(
        &env.app,
        Request::builder()
            .uri(format!("{BASE}/userinfo"))
            .header(header::AUTHORIZATION, format!("Bearer {}", t["access_token"].as_str().unwrap()))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(serde_json::from_str::<Value>(&ui.2).unwrap()["preferred_username"], "new.user@example.com");
    let u = env.store.get_user_by_username("demo", "new.user@example.com").unwrap().expect("account created");
    assert_eq!((u.email.as_deref(), u.password_hash.is_none()), (Some("new.user@example.com"), true));
    assert!(env.store.find_identity("demo", "google", "g-123").unwrap().is_some());
    assert!(env.store.list_audit(Some("demo"), 50).unwrap().iter().any(|e| e.action == "broker.create"));

    // second sign-in reuses the link; nothing is duplicated
    let before = user_count(&env);
    let (s, _, _) = google_flow(&env, ok_google()).await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    assert_eq!(user_count(&env), before);
    assert!(env.store.list_audit(Some("demo"), 50).unwrap().iter().any(|e| e.action == "broker.login"));
}

#[tokio::test]
async fn unknown_identity_is_rejected_when_auto_create_is_off() {
    let env = Env::google(GOOGLE_EXISTING_ONLY);
    let before = user_count(&env);
    let (s, h, b) = google_flow(&env, ok_google()).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert!(b.contains("No account") && h.get(header::LOCATION).is_none());
    assert!(!h.get_all(header::SET_COOKIE).iter().any(|c| c.to_str().unwrap().starts_with("rampart_sso=")));
    assert_eq!(user_count(&env), before);
    assert!(env.store.find_identity("demo", "google", "g-123").unwrap().is_none());
}

#[tokio::test]
async fn existing_account_is_linked_only_after_password_proof() {
    let env = Env::google(GOOGLE_AUTO);
    let before = user_count(&env);
    let alice_google = json!({"sub": "g-77", "email": "Alice@Example.com", "email_verified": true});
    let (up, cookie, _) = start(&env, "google").await;
    env.mock.set(claims(GOOGLE, &up, alice_google.clone()), &up["code_challenge"]);
    let (s, h, b) = callback(&env, "google", &up["state"], Some(&cookie)).await;
    assert!(s == StatusCode::OK && b.contains("Link and sign in") && b.contains("alice"), "{b}");
    assert!(h.get(header::LOCATION).is_none(), "no sign-in before proof");
    assert_eq!(user_count(&env), before, "no duplicate account is created");
    assert!(env.store.find_identity("demo", "google", "g-77").unwrap().is_none());
    let ticket = between(&b, "name=\"ticket\" value=\"", "\"").to_string();
    let link = format!("{R}/broker/google/link");

    // without the browser cookie the ticket is useless
    let (s, _, _) = send(&env.app, post_form(&link, &[("ticket", &ticket), ("username", "alice"), ("password", "alice-password")], None)).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // wrong password, then another valid account: both refused, nothing linked
    let (_, cookie2, _) = (0, cookie.clone(), 0);
    let (up2, cookie2b, _) = start(&env, "google").await;
    env.mock.set(claims(GOOGLE, &up2, alice_google), &up2["code_challenge"]);
    let (_, _, b2) = callback(&env, "google", &up2["state"], Some(&cookie2b)).await;
    let ticket = between(&b2, "name=\"ticket\" value=\"", "\"").to_string();
    let _ = cookie2;
    let (s, _, b) = send(&env.app, post_form(&link, &[("ticket", &ticket), ("username", "alice"), ("password", "wrong")], Some(&cookie2b))).await;
    assert!(s == StatusCode::UNAUTHORIZED && b.contains("Invalid username or password"));
    let (s, _, _) =
        send(&env.app, post_form(&link, &[("ticket", &ticket), ("username", "bob"), ("password", "bob-password")], Some(&cookie2b))).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "proof of a different account must not link this identity");
    assert!(env.store.find_identity("demo", "google", "g-77").unwrap().is_none());

    // the right proof links and signs in
    let (s, h, b) =
        send(&env.app, post_form(&link, &[("ticket", &ticket), ("username", "alice"), ("password", "alice-password")], Some(&cookie2b))).await;
    assert_eq!(s, StatusCode::SEE_OTHER, "{b}");
    assert!(h[header::LOCATION].to_str().unwrap().starts_with(CB));
    let alice = env.store.get_user_by_username("demo", "alice").unwrap().unwrap();
    assert_eq!(env.store.find_identity("demo", "google", "g-77").unwrap().unwrap().user_id, alice.id);
    assert_eq!(user_count(&env), before);
    // the ticket is single use, and the next sign-in is direct
    let (s, _, _) =
        send(&env.app, post_form(&link, &[("ticket", &ticket), ("username", "alice"), ("password", "alice-password")], Some(&cookie2b))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _, _) = google_flow(&env, json!({"sub": "g-77", "email": "alice@example.com", "email_verified": true})).await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    assert!(env.store.list_audit(Some("demo"), 50).unwrap().iter().any(|e| e.action == "broker.link"));
}

#[tokio::test]
async fn an_unverified_email_never_links_to_a_local_account() {
    let env = Env::google(GOOGLE_AUTO);
    let (s, _, b) = google_flow(&env, json!({"sub": "g-evil", "email": "alice@example.com", "email_verified": false})).await;
    assert_eq!(s, StatusCode::SEE_OTHER, "auto-create path: {b}");
    let alice = env.store.get_user_by_username("demo", "alice").unwrap().unwrap();
    let fed = env.store.find_identity("demo", "google", "g-evil").unwrap().unwrap();
    assert_ne!(fed.user_id, alice.id, "must not attach to alice");
    let created = env.store.get_user_by_id("demo", &fed.user_id).unwrap().unwrap();
    assert!(created.username.starts_with("google."), "{}", created.username);
    assert_eq!(created.email, None, "an unverified address is not stored as the user's e-mail");
    assert!(env.store.list_identities("demo", &alice.id).unwrap().is_empty());

    let env = Env::google(GOOGLE_EXISTING_ONLY);
    let (s, _, b) = google_flow(&env, json!({"sub": "g-evil", "email": "alice@example.com"})).await;
    assert!(s == StatusCode::FORBIDDEN && b.contains("No account"), "email_verified absent counts as unverified");
}

#[tokio::test]
async fn state_is_bound_to_the_browser_and_single_use() {
    let env = Env::google(GOOGLE_AUTO);
    let (up, cookie, _) = start(&env, "google").await;
    env.mock.set(claims(GOOGLE, &up, ok_google()), &up["code_challenge"]);

    assert_eq!(callback(&env, "google", &up["state"], None).await.0, StatusCode::BAD_REQUEST, "no cookie");
    // the failed attempt consumed the state: even with the cookie it is dead (login CSRF defence)
    assert_eq!(callback(&env, "google", &up["state"], Some(&cookie)).await.0, StatusCode::BAD_REQUEST);

    let (up, cookie, _) = start(&env, "google").await;
    env.mock.set(claims(GOOGLE, &up, ok_google()), &up["code_challenge"]);
    let (_, other_cookie, _) = start(&env, "google").await;
    assert_eq!(callback(&env, "google", &up["state"], Some(&other_cookie)).await.0, StatusCode::BAD_REQUEST, "another browser's cookie");

    let (up, cookie2, _) = start(&env, "google").await;
    let _ = cookie;
    env.mock.set(claims(GOOGLE, &up, ok_google()), &up["code_challenge"]);
    assert_eq!(callback(&env, "google", &up["state"], Some(&cookie2)).await.0, StatusCode::SEE_OTHER);
    assert_eq!(callback(&env, "google", &up["state"], Some(&cookie2)).await.0, StatusCode::BAD_REQUEST, "replay");
    assert_eq!(callback(&env, "google", "made-up", Some(&cookie2)).await.0, StatusCode::BAD_REQUEST);

    // the provider reporting an error is shown calmly and consumes the state
    let (up, cookie3, _) = start(&env, "google").await;
    let (s, _, b) = send(
        &env.app,
        get_req(&format!("{R}/broker/google/callback?{}", form(&[("error", "access_denied"), ("state", &up["state"])])), Some(&cookie3)),
    )
    .await;
    assert!(s == StatusCode::BAD_REQUEST && b.contains("did not complete") && b.contains("access_denied"));
    assert_eq!(callback(&env, "google", &up["state"], Some(&cookie3)).await.0, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn forged_or_invalid_id_tokens_are_rejected() {
    let env = Env::google(GOOGLE_AUTO);
    let before = user_count(&env);
    let cases: Vec<(&str, Mode, Value)> = vec![
        ("wrong audience", Mode::Normal, json!({"aud": "someone-else"})),
        ("wrong issuer", Mode::Normal, json!({"iss": "https://evil.example"})),
        ("expired", Mode::Normal, json!({"exp": now() - 3600})),
        ("not yet valid", Mode::Normal, json!({"nbf": now() + 3600})),
        ("wrongly typed nbf", Mode::Normal, json!({"nbf": "not-a-number"})),
        ("wrongly typed exp", Mode::Normal, json!({"exp": "not-a-number"})),
        ("wrongly typed aud", Mode::Normal, json!({"aud": 123})),
        ("wrongly typed iss", Mode::Normal, json!({"iss": 123})),
        ("wrongly typed sub", Mode::Normal, json!({"sub": 123})),
        ("wrong nonce", Mode::Normal, json!({"nonce": "not-mine"})),
        ("signed by another key", Mode::WrongKey, json!({})),
        ("HS256 with a guessed secret", Mode::Hs256, json!({})),
        ("alg none", Mode::NoneAlg, json!({})),
    ];
    for (name, mode, patch) in cases {
        env.mock.mode(mode);
        let (s, h, _) = google_flow(&env, {
            let mut c = ok_google();
            for (k, v) in patch.as_object().unwrap() {
                c[k] = v.clone();
            }
            c
        })
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{name}");
        assert!(h.get(header::LOCATION).is_none(), "{name}");
        assert_eq!(user_count(&env), before, "{name}");
    }
    // missing sub
    env.mock.mode(Mode::Normal);
    let (up, cookie, _) = start(&env, "google").await;
    let mut c = claims(GOOGLE, &up, ok_google());
    c.as_object_mut().unwrap().remove("sub");
    env.mock.set(c, &up["code_challenge"]);
    assert_eq!(callback(&env, "google", &up["state"], Some(&cookie)).await.0, StatusCode::BAD_REQUEST, "missing sub");
    assert!(env.store.find_identity("demo", "google", "g-123").unwrap().is_none());
    // the harness itself works
    assert_eq!(google_flow(&env, ok_google()).await.0, StatusCode::SEE_OTHER);
    assert!(env.store.list_audit(Some("demo"), 100).unwrap().iter().filter(|e| e.action == "broker.failure").count() >= 14);
}

#[tokio::test]
async fn google_domain_restriction_uses_the_hosted_domain_claim() {
    let env = Env::google(&format!("{GOOGLE_AUTO}    allowed_domains: [example.com]\n"));
    let (s, _, b) = google_flow(&env, json!({"sub": "g-1", "email": "x@example.com", "email_verified": true, "hd": "example.com"})).await;
    assert_eq!(s, StatusCode::SEE_OTHER, "{b}");
    let (s, _, _) = google_flow(&env, json!({"sub": "g-2", "email": "x@other.com", "email_verified": true, "hd": "other.com"})).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    // a verified address at the right domain is not enough without hd: consumer accounts can use any domain
    let (s, _, _) = google_flow(&env, json!({"sub": "g-3", "email": "y@example.com", "email_verified": true})).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert!(env.store.find_identity("demo", "google", "g-2").unwrap().is_none());
    assert!(env.store.find_identity("demo", "google", "g-3").unwrap().is_none());
}

fn ms_claims(tid: &str, extra: Value) -> Value {
    let mut c = json!({"iss": format!("https://login.microsoftonline.com/{tid}/v2.0"), "tid": tid, "oid": OID, "sub": "pairwise-per-app", "email": "alice@example.com", "preferred_username": "alice@example.com"});
    for (k, v) in extra.as_object().unwrap() {
        c[k] = v.clone();
    }
    c
}

async fn ms_flow(env: &Env, claims_in: Value) -> (StatusCode, HeaderMap, String) {
    let (up, cookie, _) = start(env, "ms").await;
    let c = claims(claims_in["iss"].as_str().unwrap(), &up, claims_in.clone());
    env.mock.set(c, &up["code_challenge"]);
    callback(env, "ms", &up["state"], Some(&cookie)).await
}

const MS_COMMON: &str = "  - alias: ms\n    kind: microsoft\n    client_id: g-client\n    client_secret: g-secret\n    auto_create: true\n";

#[tokio::test]
async fn microsoft_identity_is_tid_plus_oid_and_its_email_is_never_trusted() {
    let env = Env::new(MS_COMMON, MS_TEMPLATE, None, None);
    let alice = env.store.get_user_by_username("demo", "alice").unwrap().unwrap();
    // the token claims alice's e-mail, but Microsoft does not verify it: no link, no takeover
    let (s, _, b) = ms_flow(&env, ms_claims(TID, json!({}))).await;
    assert_eq!(s, StatusCode::SEE_OTHER, "{b}");
    let fed = env.store.find_identity("demo", "ms", &format!("{TID}.{OID}")).unwrap().expect("keyed by tid.oid");
    assert_ne!(fed.user_id, alice.id);
    let created = env.store.get_user_by_id("demo", &fed.user_id).unwrap().unwrap();
    assert!(created.username.starts_with("ms."));
    assert_eq!(created.email, None);
    assert!(env.store.list_identities("demo", &alice.id).unwrap().is_empty());
    // `sub` is per-application; changing it must not create another account
    let before = user_count(&env);
    let (s, _, _) = ms_flow(&env, ms_claims(TID, json!({"sub": "another-pairwise-value"}))).await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    assert_eq!(user_count(&env), before);
    // the issuer must match the token's own tenant
    let mut bad = ms_claims(TID, json!({}));
    bad["iss"] = json!(format!("https://login.microsoftonline.com/{OTHER_TID}/v2.0"));
    assert_eq!(ms_flow(&env, bad).await.0, StatusCode::BAD_REQUEST);
    // missing oid
    let mut no_oid = ms_claims(TID, json!({}));
    no_oid.as_object_mut().unwrap().remove("oid");
    assert_eq!(ms_flow(&env, no_oid).await.0, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn microsoft_tenant_restriction_is_enforced() {
    let idp = format!("{MS_COMMON}    tenant: {TID}\n");
    let env = Env::new(&idp, MS_TEMPLATE, None, None);
    assert_eq!(ms_flow(&env, ms_claims(TID, json!({}))).await.0, StatusCode::SEE_OTHER);
    let (s, _, _) = ms_flow(&env, ms_claims(OTHER_TID, json!({"oid": "bbbbbbbb-bbbb-cccc-dddd-eeeeeeeeeeee"}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "a different tenant is refused");
    assert!(env.store.find_identity("demo", "ms", &format!("{OTHER_TID}.bbbbbbbb-bbbb-cccc-dddd-eeeeeeeeeeee")).unwrap().is_none());
}

#[tokio::test]
async fn disabled_linked_user_cannot_sign_in() {
    let env = Env::google(GOOGLE_AUTO);
    assert_eq!(google_flow(&env, ok_google()).await.0, StatusCode::SEE_OTHER);
    let mut u = env.store.get_user_by_username("demo", "new.user@example.com").unwrap().unwrap();
    u.enabled = false;
    env.store.upsert_user(&u).unwrap();
    let (s, h, b) = google_flow(&env, ok_google()).await;
    assert!(s == StatusCode::FORBIDDEN && b.contains("disabled") && h.get(header::LOCATION).is_none());
}

#[tokio::test]
async fn provider_secret_is_sealed_at_rest_and_needs_the_master_key() {
    let m = MasterKey::from_base64(&MasterKey::generate()).unwrap();
    let env = Env::new(GOOGLE_AUTO, GOOGLE, Some(&m), Some(&m));
    let stored = env.store.get_idp("demo", "google").unwrap().unwrap().client_secret;
    assert!(stored.starts_with("enc:v1:") && !stored.contains("g-secret"));
    assert_eq!(google_flow(&env, ok_google()).await.0, StatusCode::SEE_OTHER, "decrypted secret reaches the provider");
    assert_eq!(keyring::count_plaintext(env.store.as_ref()).unwrap(), 0);
    // re-applying the same secret is a no-op (no needless re-encryption)
    let plan = apply_with(env.store.as_ref(), &RealmSpec::from_yaml(&spec(GOOGLE_AUTO)).unwrap(), true, Some(&m)).unwrap();
    assert!(plan.iter().all(|c| c.action != rampart_core::spec::Action::Update), "{plan:?}");

    // sealed secret but no key configured on the server: refuses cleanly
    let env2 = Env::new(GOOGLE_AUTO, GOOGLE, Some(&m), None);
    let (s, _, _) = google_flow(&env2, ok_google()).await;
    assert_eq!(s, StatusCode::INTERNAL_SERVER_ERROR);
}

#[tokio::test]
async fn an_unreachable_provider_gives_a_friendly_error() {
    let env = Env::google(GOOGLE_AUTO);
    env.mock.mode(Mode::Down);
    let (s, h, b) = send(&env.app, get_req(&format!("{R}/broker/google/login?{}", form(&auth_pairs())), None)).await;
    assert!(s == StatusCode::BAD_GATEWAY && b.contains("could not reach Google") && h.get(header::SET_COOKIE).is_none());
    let (s, _, _) = send(&env.app, get_req(&format!("{R}/broker/nope/login?{}", form(&auth_pairs())), None)).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    // invalid authorization requests are refused before anything leaves the building
    let (s, _, _) = send(&env.app, get_req(&format!("{R}/broker/google/login?client_id=web&redirect_uri=http://evil.example/cb"), None)).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn generic_oidc_provider_works_and_pins_its_issuer() {
    let idp = "  - alias: corp\n    kind: oidc\n    client_id: g-client\n    client_secret: g-secret\n    issuer: \"https://idp.example.test\"\n    auto_create: true\n    allowed_domains: [example.com]\n";
    let env = Env::new(idp, "https://idp.example.test", None, None);
    let (s, _, b) = corp_flow(&env, json!({"sub": "c-1", "email": "p@example.com", "email_verified": true})).await;
    assert_eq!(s, StatusCode::SEE_OTHER, "{b}");
    assert!(env.store.get_user_by_username("demo", "p@example.com").unwrap().is_some());
    // generic providers need a verified e-mail in an allowed domain
    assert_eq!(corp_flow(&env, json!({"sub": "c-2", "email": "q@example.com", "email_verified": false})).await.0, StatusCode::FORBIDDEN);
    assert_eq!(corp_flow(&env, json!({"sub": "c-3", "email": "q@other.com", "email_verified": true})).await.0, StatusCode::FORBIDDEN);
    assert!(env.store.find_identity("demo", "corp", "c-2").unwrap().is_none());

    // a discovery document that names a different issuer than the configured one is refused
    let env = Env::new(idp, "https://impostor.example.test", None, None);
    let (s, _, b) = send(&env.app, get_req(&format!("{R}/broker/corp/login?{}", form(&auth_pairs())), None)).await;
    assert!(s == StatusCode::BAD_GATEWAY && b.contains("could not reach"), "{b}");
}

async fn corp_flow(env: &Env, extra: Value) -> (StatusCode, HeaderMap, String) {
    let (up, cookie, _) = start(env, "corp").await;
    env.mock.set(claims("https://idp.example.test", &up, extra), &up["code_challenge"]);
    callback(env, "corp", &up["state"], Some(&cookie)).await
}

#[tokio::test]
async fn linking_an_account_also_requires_totp_when_enrolled() {
    let env = Env::google(GOOGLE_AUTO);
    let alice = env.store.get_user_by_username("demo", "alice").unwrap().unwrap();
    let secret = rampart_core::totp::generate_secret();
    let rec = rampart_core::model::TotpRecord {
        realm: "demo".into(),
        user_id: alice.id.clone(),
        secret: secret.clone(),
        created_at: crypto::now(),
        last_step: None,
        recovery_count: 1,
    };
    env.store.save_totp(&rec, &[rampart_core::totp::hash_recovery_code("AAAA-BBBB-CCCC")]).unwrap();

    let google = json!({"sub": "g-mfa-link", "email": "alice@example.com", "email_verified": true});
    let (up, browser, _) = start(&env, "google").await;
    env.mock.set(claims(GOOGLE, &up, google), &up["code_challenge"]);
    let (s, _, b) = callback(&env, "google", &up["state"], Some(&browser)).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let link_ticket = between(&b, "name=\"ticket\" value=\"", "\"").to_string();
    let link = format!("{R}/broker/google/link");

    // The password is right, but linking still cannot complete before the second factor.
    let (s, h, challenge) =
        send(&env.app, post_form(&link, &[("ticket", &link_ticket), ("username", "alice"), ("password", "alice-password")], Some(&browser))).await;
    assert!(s == StatusCode::OK && challenge.contains("Two-factor sign-in"), "{challenge}");
    assert!(h.get(header::LOCATION).is_none());
    assert!(env.store.find_identity("demo", "google", "g-mfa-link").unwrap().is_none());

    let mfa_ticket = between(&challenge, "name=\"ticket\" value=\"", "\"").to_string();
    let verify = format!("{R}/mfa/verify");
    let (s, _, _) = send(&env.app, post_form(&verify, &[("ticket", &mfa_ticket), ("code", "000000")], Some(&browser))).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert!(env.store.find_identity("demo", "google", "g-mfa-link").unwrap().is_none());

    let code = rampart_core::totp::code_at(&secret, crypto::now()).unwrap();
    let (s, h, b) = send(&env.app, post_form(&verify, &[("ticket", &mfa_ticket), ("code", &code)], Some(&browser))).await;
    assert_eq!(s, StatusCode::SEE_OTHER, "{b}");
    assert!(h[header::LOCATION].to_str().unwrap().starts_with(CB));
    assert_eq!(env.store.find_identity("demo", "google", "g-mfa-link").unwrap().unwrap().user_id, alice.id);
}
