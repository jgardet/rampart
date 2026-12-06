//! End-to-end test of the full authorization-code + PKCE flow against an in-memory store,
//! driving the real axum router (no network).
use axum::{
    body::Body,
    http::{header, HeaderMap, Method, Request, StatusCode},
    Router,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use http_body_util::BodyExt;
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use rampart_core::model::User;
use rampart_core::spec::{apply, RealmSpec};
use rampart_core::Store;
use rampart_oidc::{router, AppState};
use serde_json::Value;
use std::{collections::HashMap, sync::Arc};
use tower::ServiceExt;

const SPEC: &str = r#"
realm: demo
display_name: Demo Realm
clients:
  - client_id: web
    public: true
    redirect_uris: ["http://localhost:3000/cb"]
  - client_id: backend
    secret: s3cr3t
    redirect_uris: ["https://app.example.com/cb"]
users:
  - username: alice
    email: alice@example.com
    password: correct horse
  - username: mallory
    password: whatever
    enabled: false
"#;
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
const WRONG_VERIFIER: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const BASE: &str = "/realms/demo/protocol/openid-connect";
const CB: &str = "http://localhost:3000/cb";

fn app_and_store() -> (Router, Arc<rampart_store::SqliteStore>) {
    let store = Arc::new(rampart_store::SqliteStore::open(":memory:").unwrap());
    let spec = RealmSpec::from_yaml(SPEC).unwrap();
    apply(store.as_ref(), &spec, false).unwrap();
    (router(Arc::new(AppState::new(store.clone(), "http://localhost:8080", false))), store)
}

fn app() -> Router {
    app_and_store().0
}

fn form(pairs: &[(&str, &str)]) -> String {
    url::form_urlencoded::Serializer::new(String::new()).extend_pairs(pairs).finish()
}

async fn send(app: &Router, req: Request<Body>) -> (StatusCode, HeaderMap, String) {
    let resp = app.clone().oneshot(req).await.unwrap();
    let (parts, body) = resp.into_parts();
    let bytes = body.collect().await.unwrap().to_bytes();
    (parts.status, parts.headers, String::from_utf8_lossy(&bytes).into_owned())
}

fn post(path: &str, body: String, auth: Option<&str>) -> Request<Body> {
    let mut b = Request::builder()
        .method(Method::POST)
        .uri(path)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
    if let Some(a) = auth {
        b = b.header(header::AUTHORIZATION, a);
    }
    b.body(Body::from(body)).unwrap()
}

fn get(path: &str, bearer: Option<&str>) -> Request<Body> {
    let mut b = Request::builder().method(Method::GET).uri(path);
    if let Some(t) = bearer {
        b = b.header(header::AUTHORIZATION, format!("Bearer {t}"));
    }
    b.body(Body::empty()).unwrap()
}

fn cookie_named(h: &HeaderMap, name: &str) -> String {
    h.get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find_map(|c| {
            let pair = c.split(';').next().unwrap();
            pair.split_once('=').filter(|(k, _)| *k == name).map(|_| pair.to_string())
        })
        .unwrap_or_else(|| panic!("{name} cookie missing"))
}

fn hidden_input(body: &str, name: &str) -> String {
    let needle = format!("name=\"{name}\" value=\"");
    let i = body.find(&needle).unwrap_or_else(|| panic!("hidden input {name} missing")) + needle.len();
    body[i..i + body[i..].find('"').unwrap()].to_string()
}

fn post_cookie(path: &str, body: String, cookie: Option<&str>) -> Request<Body> {
    let mut b = Request::builder().method(Method::POST).uri(path).header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
    if let Some(c) = cookie {
        b = b.header(header::COOKIE, c);
    }
    b.body(Body::from(body)).unwrap()
}

fn login_form_body(auth: &[(&str, &str)], csrf: Option<&str>, user: &str, password: &str) -> String {
    let mut ser = url::form_urlencoded::Serializer::new(String::new());
    ser.extend_pairs(auth.iter().copied());
    if let Some(c) = csrf {
        ser.append_pair("csrf", c);
    }
    ser.append_pair("username", user);
    ser.append_pair("password", password);
    ser.finish()
}

/// Gets the rendered login form and returns the pre-auth cookie plus its CSRF token.
async fn login_form_state(app: &Router, auth: &[(&str, &str)]) -> (String, String) {
    let (s, h, body) = send(app, get(&format!("{BASE}/auth?{}", form(auth)), None)).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    (cookie_named(&h, "rampart_preauth"), hidden_input(&body, "csrf"))
}

async fn login_with_params(app: &Router, auth: &[(&str, &str)], user: &str, password: &str) -> (StatusCode, Option<String>, String, HeaderMap) {
    let (preauth, csrf) = login_form_state(app, auth).await;
    let body = login_form_body(auth, Some(&csrf), user, password);
    let (s, h, body) = send(app, post_cookie(&format!("{BASE}/auth"), body, Some(&preauth))).await;
    let loc = h.get(header::LOCATION).map(|v| v.to_str().unwrap().to_string());
    (s, loc, body, h)
}

fn auth_pairs(challenge: &str) -> Vec<(&str, &str)> {
    vec![
        ("response_type", "code"),
        ("client_id", "web"),
        ("redirect_uri", CB),
        ("scope", "openid email offline_access"),
        ("state", "xyz"),
        ("nonce", "n-0S6"),
        ("code_challenge", challenge),
        ("code_challenge_method", "S256"),
    ]
}

async fn login(app: &Router, user: &str, password: &str) -> (StatusCode, Option<String>, String) {
    let (s, loc, body, _) = login_with_params(app, &auth_pairs(CHALLENGE), user, password).await;
    (s, loc, body)
}

fn query_of(loc: &str) -> HashMap<String, String> {
    url::Url::parse(loc).unwrap().query_pairs().map(|(k, v)| (k.into_owned(), v.into_owned())).collect()
}

async fn fresh_code(app: &Router) -> String {
    let (s, loc, _) = login(app, "alice", "correct horse").await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    let q = query_of(&loc.unwrap());
    assert_eq!(q["state"], "xyz");
    assert_eq!(q["iss"], "http://localhost:8080/realms/demo");
    q["code"].clone()
}

async fn token(app: &Router, pairs: &[(&str, &str)], auth: Option<&str>) -> (StatusCode, Value) {
    let (s, _, b) = send(app, post(&format!("{BASE}/token"), form(pairs), auth)).await;
    (s, serde_json::from_str(&b).unwrap_or(Value::Null))
}

async fn refresh(app: &Router, tok: &str) -> (StatusCode, Value) {
    token(app, &[("grant_type", "refresh_token"), ("client_id", "web"), ("refresh_token", tok)], None).await
}

fn code_pairs<'a>(code: &'a str, verifier: &'a str) -> Vec<(&'a str, &'a str)> {
    vec![
        ("grant_type", "authorization_code"),
        ("client_id", "web"),
        ("code", code),
        ("redirect_uri", CB),
        ("code_verifier", verifier),
    ]
}

#[tokio::test]
async fn full_flow() {
    let app = app();

    // discovery
    let (s, _, b) = send(&app, get("/realms/demo/.well-known/openid-configuration", None)).await;
    assert_eq!(s, StatusCode::OK);
    let d: Value = serde_json::from_str(&b).unwrap();
    assert_eq!(d["issuer"], "http://localhost:8080/realms/demo");
    assert_eq!(d["code_challenge_methods_supported"][0], "S256");
    let (s, _, _) = send(&app, get("/realms/nope/.well-known/openid-configuration", None)).await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    // login page + request validation
    let q = form(&auth_pairs(CHALLENGE));
    let (s, h, b) = send(&app, get(&format!("{BASE}/auth?{q}"), None)).await;
    assert_eq!(s, StatusCode::OK);
    assert!(b.contains("<form") && b.contains("Demo Realm"));
    assert_eq!(h[header::X_FRAME_OPTIONS], "DENY");

    let mut bad = auth_pairs(CHALLENGE);
    bad[2] = ("redirect_uri", "http://evil.example/cb");
    let (s, h, _) = send(&app, get(&format!("{BASE}/auth?{}", form(&bad)), None)).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "unregistered redirect_uri must never redirect");
    assert!(h.get(header::LOCATION).is_none());

    let nopkce: Vec<_> = auth_pairs(CHALLENGE).into_iter().filter(|(k, _)| !k.starts_with("code_challenge")).collect();
    let (s, h, _) = send(&app, get(&format!("{BASE}/auth?{}", form(&nopkce)), None)).await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    let q = query_of(h[header::LOCATION].to_str().unwrap());
    assert_eq!(q["error"], "invalid_request");

    // bad credentials: same generic message for wrong password, unknown user, disabled user
    for (u, p) in [("alice", "wrong"), ("nobody", "x"), ("mallory", "whatever")] {
        let (s, loc, body) = login(&app, u, p).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED, "{u}");
        assert!(loc.is_none());
        assert!(body.contains("Invalid username or password."));
    }

    // code exchange
    let code = fresh_code(&app).await;
    let (s, t) = token(&app, &code_pairs(&code, VERIFIER), None).await;
    assert_eq!(s, StatusCode::OK, "{t}");
    let (access, id_token, refresh_tok) = (
        t["access_token"].as_str().unwrap().to_string(),
        t["id_token"].as_str().unwrap().to_string(),
        t["refresh_token"].as_str().unwrap().to_string(),
    );

    // id_token verifies against the published JWKS
    let (_, _, jwks) = send(&app, get(&format!("{BASE}/certs"), None)).await;
    let jwks: Value = serde_json::from_str(&jwks).unwrap();
    let k = &jwks["keys"][0];
    let key = DecodingKey::from_ec_components(k["x"].as_str().unwrap(), k["y"].as_str().unwrap()).unwrap();
    let mut v = Validation::new(Algorithm::ES256);
    v.set_audience(&["web"]);
    v.set_issuer(&["http://localhost:8080/realms/demo"]);
    let idc = jsonwebtoken::decode::<Value>(&id_token, &key, &v).unwrap().claims;
    assert_eq!(idc["nonce"], "n-0S6");
    assert_eq!(idc["preferred_username"], "alice");
    assert_eq!(idc["email"], "alice@example.com");
    let header = jsonwebtoken::decode_header(&id_token).unwrap();
    assert_eq!(header.kid.as_deref(), k["kid"].as_str());

    // code is single-use
    let (s, t) = token(&app, &code_pairs(&code, VERIFIER), None).await;
    assert_eq!((s, t["error"].as_str()), (StatusCode::BAD_REQUEST, Some("invalid_grant")));

    // wrong PKCE verifier
    let code2 = fresh_code(&app).await;
    let (s, t) = token(&app, &code_pairs(&code2, WRONG_VERIFIER), None).await;
    assert_eq!((s, t["error"].as_str()), (StatusCode::BAD_REQUEST, Some("invalid_grant")));

    // userinfo; an id_token must not work as an access token
    let (s, _, b) = send(&app, get(&format!("{BASE}/userinfo"), Some(&access))).await;
    assert_eq!(s, StatusCode::OK);
    let ui: Value = serde_json::from_str(&b).unwrap();
    assert_eq!((ui["preferred_username"].as_str(), ui["email"].as_str()), (Some("alice"), Some("alice@example.com")));
    let (s, _, _) = send(&app, get(&format!("{BASE}/userinfo"), Some(&id_token))).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, _, _) = send(&app, get(&format!("{BASE}/userinfo"), None)).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);

    // refresh rotation: new token works, old one is dead
    let (s, t2) = refresh(&app, &refresh_tok).await;
    assert_eq!(s, StatusCode::OK, "{t2}");
    let refresh2 = t2["refresh_token"].as_str().unwrap().to_string();
    assert_ne!(refresh_tok, refresh2);
    let (s, t3) = refresh(&app, &refresh_tok).await;
    assert_eq!((s, t3["error"].as_str()), (StatusCode::BAD_REQUEST, Some("invalid_grant")));

    // revocation (public client authenticates by client_id only)
    let (s, _, _) = send(&app, post(&format!("{BASE}/revoke"), form(&[("client_id", "web"), ("token", &refresh2)]), None)).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = refresh(&app, &refresh2).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // confidential client: client_credentials + introspection
    let basic = format!("Basic {}", STANDARD.encode("backend:s3cr3t"));
    let (s, t) = token(&app, &[("grant_type", "client_credentials")], Some(&basic)).await;
    assert_eq!(s, StatusCode::OK, "{t}");
    assert!(t.get("refresh_token").is_none() && t.get("id_token").is_none());
    let svc = t["access_token"].as_str().unwrap().to_string();
    let bad_basic = format!("Basic {}", STANDARD.encode("backend:nope"));
    let (s, _) = token(&app, &[("grant_type", "client_credentials")], Some(&bad_basic)).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, t) = token(&app, &[("grant_type", "client_credentials"), ("client_id", "web")], None).await;
    assert_eq!((s, t["error"].as_str()), (StatusCode::BAD_REQUEST, Some("unauthorized_client")));

    let (_, _, b) = send(&app, post(&format!("{BASE}/token/introspect"), form(&[("token", &access)]), Some(&basic))).await;
    let i: Value = serde_json::from_str(&b).unwrap();
    assert_eq!((i["active"].as_bool(), i["username"].as_str(), i["client_id"].as_str()), (Some(true), Some("alice"), Some("web")));
    let (_, _, b) = send(&app, post(&format!("{BASE}/token/introspect"), form(&[("token", &svc)]), Some(&basic))).await;
    assert_eq!(serde_json::from_str::<Value>(&b).unwrap()["active"], true);
    let (_, _, b) = send(&app, post(&format!("{BASE}/token/introspect"), form(&[("token", "garbage")]), Some(&basic))).await;
    assert_eq!(serde_json::from_str::<Value>(&b).unwrap()["active"], false);
    let (s, _, _) = send(&app, post(&format!("{BASE}/token/introspect"), form(&[("token", &access), ("client_id", "web")]), None)).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "public clients may not introspect");
}

#[tokio::test]
async fn password_login_requires_a_valid_csrf_token() {
    let app = app();
    let auth = auth_pairs(CHALLENGE);
    let mut p = auth.clone();
    p.push(("username", "alice"));
    p.push(("password", "correct horse"));

    // Neither a missing token nor a token separated from its browser cookie is accepted.
    let (s, h, body) = send(&app, post(&format!("{BASE}/auth"), form(&p), None)).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert!(h.get(header::LOCATION).is_none() && body.contains("sign-in form"));

    let (preauth, csrf) = login_form_state(&app, &auth).await;
    let (s, h, _) = send(&app, post_cookie(&format!("{BASE}/auth"), login_form_body(&auth, Some(&csrf), "alice", "correct horse"), None)).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert!(h.get(header::LOCATION).is_none(), "token without its cookie must not produce a code");

    let (s, _, _) = send(&app, post_cookie(&format!("{BASE}/auth"), login_form_body(&auth, Some("wrong"), "alice", "correct horse"), Some(&preauth))).await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    // Tokens are also bound to the exact authorization request that rendered the form.
    let mut changed = auth.clone();
    changed[4] = ("state", "other-state");
    let (s, _, _) = send(&app, post_cookie(&format!("{BASE}/auth"), login_form_body(&changed, Some(&csrf), "alice", "correct horse"), Some(&preauth))).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "a token minted for one authorization request is not reusable for another");

    // The untouched browser flow still succeeds.
    let (s, loc, _, _) = login_with_params(&app, &auth, "alice", "correct horse").await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    assert!(loc.unwrap().contains("code="));
}

// ---------------------------------------------------------------------------------------------
// SSO sessions, prompt handling, logout
// ---------------------------------------------------------------------------------------------

fn auth_req(extra: &[(&str, &str)], cookie: Option<&str>) -> Request<Body> {
    let mut pairs = auth_pairs(CHALLENGE);
    pairs.extend_from_slice(extra);
    let mut b = Request::builder().uri(format!("{BASE}/auth?{}", form(&pairs)));
    if let Some(c) = cookie {
        b = b.header(header::COOKIE, c);
    }
    b.body(Body::empty()).unwrap()
}

async fn login_with_cookie(app: &Router) -> (String, String) {
    let (s, _, _, h) = login_with_params(app, &auth_pairs(CHALLENGE), "alice", "correct horse").await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    let sc = h.get(header::SET_COOKIE).expect("session cookie").to_str().unwrap().to_string();
    let cookie = sc.split(';').next().unwrap().to_string();
    (cookie, sc)
}

#[tokio::test]
async fn sso_session_prompt_and_logout() {
    let app = app();
    let (cookie, set_cookie) = login_with_cookie(&app).await;
    assert!(set_cookie.contains("HttpOnly") && set_cookie.contains("SameSite=Lax") && set_cookie.contains("Path=/realms/demo"));
    assert!(!set_cookie.contains("Secure"), "http issuer must not set Secure");

    // silent re-authentication: no form, straight back with a code that is redeemable
    let (s, h, body) = send(&app, auth_req(&[], Some(&cookie))).await;
    assert_eq!(s, StatusCode::SEE_OTHER, "{body}");
    let q = query_of(h[header::LOCATION].to_str().unwrap());
    assert_eq!(q["state"], "xyz");
    let (s, t) = token(&app, &code_pairs(&q["code"], VERIFIER), None).await;
    assert_eq!(s, StatusCode::OK, "{t}");

    // no cookie -> login form; prompt=login forces the form even with a session
    let (s, _, body) = send(&app, auth_req(&[], None)).await;
    assert!(s == StatusCode::OK && body.contains("<form"));
    let (s, _, body) = send(&app, auth_req(&[("prompt", "login")], Some(&cookie))).await;
    assert!(s == StatusCode::OK && body.contains("<form"));

    // prompt=none: error without a session, code with one
    let (s, h, _) = send(&app, auth_req(&[("prompt", "none")], None)).await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    let q = query_of(h[header::LOCATION].to_str().unwrap());
    assert_eq!((q["error"].as_str(), q["state"].as_str()), ("login_required", "xyz"));
    let (_, h, _) = send(&app, auth_req(&[("prompt", "none")], Some(&cookie))).await;
    assert!(query_of(h[header::LOCATION].to_str().unwrap()).contains_key("code"));

    // a forged cookie is just "no session"
    let (s, _, body) = send(&app, auth_req(&[], Some("rampart_sso=forged"))).await;
    assert!(s == StatusCode::OK && body.contains("<form"));

    // logout to an unregistered URI never redirects, but clears the cookie and ends the session
    let logout = |qs: String, c: &str| {
        Request::builder().uri(format!("{BASE}/logout?{qs}")).header(header::COOKIE, c.to_string()).body(Body::empty()).unwrap()
    };
    let (s, h, body) = send(&app, logout(form(&[("client_id", "web"), ("post_logout_redirect_uri", "http://evil.example/")]), &cookie)).await;
    assert_eq!(s, StatusCode::OK);
    assert!(body.contains("signed out") && h.get(header::LOCATION).is_none());
    assert!(h[header::SET_COOKIE].to_str().unwrap().contains("Max-Age=0"));
    let (s, _, body) = send(&app, auth_req(&[], Some(&cookie))).await;
    assert!(s == StatusCode::OK && body.contains("<form"), "session must be gone after logout");

    // logout to a registered URI redirects and echoes state
    let (cookie2, _) = login_with_cookie(&app).await;
    let (s, h, _) = send(&app, logout(form(&[("client_id", "web"), ("post_logout_redirect_uri", CB), ("state", "bye")]), &cookie2)).await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    let loc = h[header::LOCATION].to_str().unwrap();
    assert!(loc.starts_with(CB) && query_of(loc)["state"] == "bye");
}

// ---------------------------------------------------------------------------------------------
// brute-force throttle
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn failed_logins_are_throttled_before_password_check() {
    let app = app();
    for _ in 0..8 {
        let (s, _, _) = login(&app, "alice", "wrong").await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
    }
    // even the correct password is refused once the window is exhausted
    let (s, _, body, h) = login_with_params(&app, &auth_pairs(CHALLENGE), "alice", "correct horse").await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS);
    assert!(h.get(header::LOCATION).is_none() && h.contains_key(header::RETRY_AFTER));
    assert!(body.contains("Too many failed attempts"));
    // a different account is unaffected
    let (s, _, _) = login(&app, "nobody", "x").await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
}

// ---------------------------------------------------------------------------------------------
// Keycloak password migration
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn imported_keycloak_hash_logs_in_and_is_upgraded_to_argon2() {
    let (app, store) = app_and_store();
    let kc = "$kc-pbkdf2$sha256$1000$AAECAwQFBgcICQoLDA0ODw==$yRTMTwbMbo9G0VfjobWqerzuuxe7BETNTErBbKKumGQ=";
    store
        .upsert_user(&User {
            id: "kc1".into(),
            realm: "demo".into(),
            username: "kcuser".into(),
            email: None,
            password_hash: Some(kc.into()),
            enabled: true,
        })
        .unwrap();
    let (s, _, _) = login(&app, "kcuser", "wrong").await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert_eq!(store.get_user_by_username("demo", "kcuser").unwrap().unwrap().password_hash.as_deref(), Some(kc));

    let (s, _, _) = login(&app, "kcuser", "correct horse").await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    let h = store.get_user_by_username("demo", "kcuser").unwrap().unwrap().password_hash.unwrap();
    assert!(h.starts_with("$argon2"), "hash must be upgraded after first login, got {h}");

    let (s, _, _) = login(&app, "kcuser", "correct horse").await;
    assert_eq!(s, StatusCode::SEE_OTHER, "login keeps working with the upgraded hash");
}

// ---------------------------------------------------------------------------------------------
// refresh token families
// ---------------------------------------------------------------------------------------------

fn auth_get(scope: &str, cookie: Option<&str>) -> Request<Body> {
    let mut pairs = auth_pairs(CHALLENGE);
    pairs.retain(|(k, _)| *k != "scope");
    pairs.push(("scope", scope));
    let mut b = Request::builder().uri(format!("{BASE}/auth?{}", form(&pairs)));
    if let Some(c) = cookie {
        b = b.header(header::COOKIE, c);
    }
    b.body(Body::empty()).unwrap()
}

/// Logs in (or silently re-authenticates) with `scope` and returns (cookie, refresh token).
async fn login_for_refresh(app: &Router, scope: &str, cookie: Option<&str>) -> (String, String) {
    let (cookie, loc) = match cookie {
        Some(c) => {
            let (_, h, _) = send(app, auth_get(scope, Some(c))).await;
            (c.to_string(), h[header::LOCATION].to_str().unwrap().to_string())
        }
        None => {
            let mut p = auth_pairs(CHALLENGE);
            p.retain(|(k, _)| *k != "scope");
            p.push(("scope", scope));
            let (_, _, _, h) = login_with_params(app, &p, "alice", "correct horse").await;
            let c = h[header::SET_COOKIE].to_str().unwrap().split(';').next().unwrap().to_string();
            (c, h[header::LOCATION].to_str().unwrap().to_string())
        }
    };
    let code = query_of(&loc)["code"].clone();
    let (s, t) = token(app, &code_pairs(&code, VERIFIER), None).await;
    assert_eq!(s, StatusCode::OK, "{t}");
    (cookie, t["refresh_token"].as_str().unwrap().to_string())
}

#[tokio::test]
async fn refresh_token_reuse_revokes_the_whole_family() {
    let app = app();
    let (_, r1) = login_for_refresh(&app, "openid offline_access", None).await;
    let (s, t) = refresh(&app, &r1).await;
    assert_eq!(s, StatusCode::OK, "{t}");
    let r2 = t["refresh_token"].as_str().unwrap().to_string();
    let (s, t) = refresh(&app, &r2).await;
    assert_eq!(s, StatusCode::OK, "{t}");
    let r3 = t["refresh_token"].as_str().unwrap().to_string();

    // r1 was rotated out two steps ago; presenting it again means it leaked
    let (s, t) = refresh(&app, &r1).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert_eq!(t["error"], "invalid_grant");
    assert!(t["error_description"].as_str().unwrap().contains("reuse"));
    // the legitimate holder's newest token is dead too
    let (s, _) = refresh(&app, &r3).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "family must be revoked");
    // and an unknown token is a plain invalid_grant, not a reuse alarm
    let (s, t) = refresh(&app, "never-issued").await;
    assert_eq!((s, t["error"].as_str()), (StatusCode::BAD_REQUEST, Some("invalid_grant")));
    assert!(!t["error_description"].as_str().unwrap().contains("reuse"));
}

#[tokio::test]
async fn logout_revokes_session_tokens_but_not_offline_ones() {
    let app = app();
    let (cookie, online) = login_for_refresh(&app, "openid", None).await;
    let (_, offline) = login_for_refresh(&app, "openid offline_access", Some(&cookie)).await;

    let req = Request::builder().uri(format!("{BASE}/logout")).header(header::COOKIE, cookie.clone()).body(Body::empty()).unwrap();
    let (s, _, _) = send(&app, req).await;
    assert_eq!(s, StatusCode::OK);

    let (s, _) = refresh(&app, &online).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "session-bound refresh token must die with the session");
    let (s, t) = refresh(&app, &offline).await;
    assert_eq!(s, StatusCode::OK, "offline_access token must survive logout: {t}");
}

#[tokio::test]
async fn revoking_a_refresh_token_revokes_its_family() {
    let app = app();
    let (_, r1) = login_for_refresh(&app, "openid offline_access", None).await;
    let (_, t) = (0, refresh(&app, &r1).await.1);
    let r2 = t["refresh_token"].as_str().unwrap().to_string();
    let (s, _, _) = send(&app, post(&format!("{BASE}/revoke"), form(&[("client_id", "web"), ("token", &r2)]), None)).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = refresh(&app, &r2).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
}
