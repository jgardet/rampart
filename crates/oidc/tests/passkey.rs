//! Passkey registration and login against the real router, using webauthn-authenticator-rs'
//! software token (with user verification simulated: it has no biometric/PIN) as the authenticator (the same CBOR/COSE/signature paths a browser would exercise).
use axum::{
    body::Body,
    http::{header, HeaderMap, Method, Request, StatusCode},
    Router,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use http_body_util::BodyExt;
use rampart_core::spec::{apply, RealmSpec};
use rampart_oidc::{router, AppState};
use serde_json::{json, Value};
use std::sync::Arc;
use tower::ServiceExt;
use webauthn_authenticator_rs::{softtoken::SoftToken, WebauthnAuthenticator};
use webauthn_rs::prelude::{COSEAlgorithm, CreationChallengeResponse, Passkey, RequestChallengeResponse, Url};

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
  - username: bob
    password: bobs password
"#;
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
const ORIGIN: &str = "http://localhost:8080";
const R: &str = "/realms/demo";
const BASE: &str = "/realms/demo/protocol/openid-connect";

fn app() -> Router {
    let store = Arc::new(rampart_store::SqliteStore::open(":memory:").unwrap());
    apply(store.as_ref(), &RealmSpec::from_yaml(SPEC).unwrap(), false).unwrap();
    router(Arc::new(AppState::new(store, ORIGIN, false)))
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

fn get(path: &str, cookie: Option<&str>) -> Request<Body> {
    let mut b = Request::builder().uri(path);
    if let Some(c) = cookie {
        b = b.header(header::COOKIE, c);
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

fn post_json(path: &str, body: &Value, cookie: Option<&str>, origin: Option<&str>) -> Request<Body> {
    let mut b = Request::builder().method(Method::POST).uri(path).header(header::CONTENT_TYPE, "application/json");
    if let Some(c) = cookie {
        b = b.header(header::COOKIE, c);
    }
    if let Some(o) = origin {
        b = b.header(header::ORIGIN, o);
    }
    b.body(Body::from(body.to_string())).unwrap()
}

async fn account_cookie(app: &Router, user: &str, pw: &str) -> String {
    let (s, h, page) = send(app, get(&format!("{R}/account"), None)).await;
    assert_eq!(s, StatusCode::OK, "{page}");
    let preauth = cookie_named(&h, "rampart_preauth");
    let csrf = hidden_input(&page, "csrf");
    let mut ser = url::form_urlencoded::Serializer::new(String::new());
    ser.append_pair("csrf", &csrf);
    ser.append_pair("username", user);
    ser.append_pair("password", pw);
    let req = Request::builder()
        .method(Method::POST)
        .uri(format!("{R}/account"))
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(header::COOKIE, preauth)
        .body(Body::from(ser.finish()))
        .unwrap();
    let (s, h, _) = send(app, req).await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    cookie_named(&h, "rampart_sso")
}

fn params() -> Value {
    json!({
        "response_type": "code", "client_id": "web", "redirect_uri": "http://localhost:3000/cb",
        "scope": "openid", "state": "st1", "nonce": "n1",
        "code_challenge": CHALLENGE, "code_challenge_method": "S256"
    })
}

async fn register(app: &Router, cookie: &str, wa: &mut SoftToken, name: &str) -> Value {
    let (s, _, b) = send(app, post_json(&format!("{R}/account/passkeys/register/start"), &json!({}), Some(cookie), None)).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let start: Value = serde_json::from_str(&b).unwrap();
    let ccr: CreationChallengeResponse = serde_json::from_value(start["options"].clone()).unwrap();
    let cred = wa.do_registration(Url::parse(ORIGIN).unwrap(), ccr).expect("soft token registration");
    let cred = serde_json::to_value(&cred).unwrap();
    let (s, _, b) = send(
        app,
        post_json(&format!("{R}/account/passkeys/register/finish"), &json!({"cid": start["cid"], "name": name, "credential": cred}), Some(cookie), None),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{b}");
    cred
}

async fn login_start(app: &Router, user: &str) -> (StatusCode, Value) {
    let (s, _, b) = send(app, post_json(&format!("{BASE}/passkey/start"), &json!({"username": user}), None, Some(ORIGIN))).await;
    (s, serde_json::from_str(&b).unwrap_or(Value::Null))
}


#[test]
fn passkeys_serialised_by_webauthn_rs_05_remain_readable() {
    let pk: Passkey = serde_json::from_str(include_str!("fixtures/passkey-v0.5.json"))
        .expect("stored v0.5 passkeys must remain readable after the v0.6 upgrade");
    assert_eq!(pk.cred_id().len(), 64);
    assert_eq!(pk.cred_algorithm(), &COSEAlgorithm::ES256);
}

#[tokio::test]
async fn passkey_register_login_and_attacks() {
    let app = app();

    // account page: login form first, then the passkey manager
    let (s, _, b) = send(&app, get(&format!("{R}/account"), None)).await;
    assert!(s == StatusCode::OK && b.contains("Password") && !b.contains("Add a passkey"));

    // A cross-site form post without the pre-authentication token is refused before authentication.
    let req = Request::builder()
        .method(Method::POST)
        .uri(format!("{R}/account"))
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(form(&[("username", "alice"), ("password", "correct horse")])))
        .unwrap();
    let (s, h, _) = send(&app, req).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert!(h.get(header::SET_COOKIE).is_none(), "no session may be created without CSRF validation");

    let cookie = account_cookie(&app, "alice", "correct horse").await;
    let (_, _, b) = send(&app, get(&format!("{R}/account"), Some(&cookie))).await;
    assert!(b.contains("Add a passkey") && b.contains("signed in as"));

    // registration needs a session and a same-origin request
    let (s, _, _) = send(&app, post_json(&format!("{R}/account/passkeys/register/start"), &json!({}), None, None)).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, _, _) = send(&app, post_json(&format!("{R}/account/passkeys/register/start"), &json!({}), Some(&cookie), Some("http://evil.example"))).await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    let (mut wa, _) = SoftToken::new(true).unwrap();
    let cred = register(&app, &cookie, &mut wa, "Test key").await;
    let (_, _, b) = send(&app, get(&format!("{R}/account"), Some(&cookie))).await;
    assert!(b.contains("Test key"), "registered passkey must be listed");

    // login with the passkey from a browser that has no session
    let (s, start) = login_start(&app, "alice").await;
    assert_eq!(s, StatusCode::OK, "{start}");
    let rcr: RequestChallengeResponse = serde_json::from_value(start["options"].clone()).unwrap();
    let assertion = wa.do_authentication(Url::parse(ORIGIN).unwrap(), rcr).expect("soft token assertion");
    let finish = json!({"cid": start["cid"], "credential": assertion, "params": params()});
    let (s, h, b) = send(&app, post_json(&format!("{BASE}/passkey/finish"), &finish, None, Some(ORIGIN))).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert!(h.get(header::SET_COOKIE).is_some(), "passkey login must create an SSO session");
    let redirect = serde_json::from_str::<Value>(&b).unwrap()["redirect"].as_str().unwrap().to_string();
    let q: std::collections::HashMap<_, _> = Url::parse(&redirect).unwrap().query_pairs().into_owned().collect();
    assert_eq!(q["state"], "st1");

    // the code works like any other and identifies alice
    let req = Request::builder()
        .method(Method::POST)
        .uri(format!("{BASE}/token"))
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(form(&[
            ("grant_type", "authorization_code"), ("client_id", "web"), ("code", &q["code"]),
            ("redirect_uri", "http://localhost:3000/cb"), ("code_verifier", VERIFIER),
        ])))
        .unwrap();
    let (s, _, b) = send(&app, req).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let access = serde_json::from_str::<Value>(&b).unwrap()["access_token"].as_str().unwrap().to_string();
    let ui = Request::builder().uri(format!("{BASE}/userinfo")).header(header::AUTHORIZATION, format!("Bearer {access}")).body(Body::empty()).unwrap();
    let (_, _, b) = send(&app, ui).await;
    assert_eq!(serde_json::from_str::<Value>(&b).unwrap()["preferred_username"], "alice");

    // a challenge is single-use
    let (s, _, b) = send(&app, post_json(&format!("{BASE}/passkey/finish"), &finish, None, Some(ORIGIN))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");

    // phishing, layer 1: the authenticator itself refuses to sign for an origin that does not match the RP id
    let (_, start) = login_start(&app, "alice").await;
    let rcr: RequestChallengeResponse = serde_json::from_value(start["options"].clone()).unwrap();
    assert!(wa.do_authentication(Url::parse("http://evil.example").unwrap(), rcr.clone()).is_err());
    // layer 2: a genuine assertion whose clientDataJSON is rewritten to claim another origin is rejected by the server
    let genuine = wa.do_authentication(Url::parse(ORIGIN).unwrap(), rcr).unwrap();
    let mut forged = serde_json::to_value(&genuine).unwrap();
    let raw = B64.decode(forged["response"]["clientDataJSON"].as_str().unwrap()).unwrap();
    let tampered = String::from_utf8(raw).unwrap().replace("localhost:8080", "evil.example");
    forged["response"]["clientDataJSON"] = json!(B64.encode(tampered));
    let (s, _, _) = send(
        &app,
        post_json(&format!("{BASE}/passkey/finish"), &json!({"cid": start["cid"], "credential": forged, "params": params()}), None, Some(ORIGIN)),
    )
    .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);

    // no account enumeration: unknown user and a user without passkeys get the same answer
    let (s1, b1) = login_start(&app, "nobody").await;
    let (s2, b2) = login_start(&app, "bob").await;
    assert_eq!((s1, s2), (StatusCode::BAD_REQUEST, StatusCode::BAD_REQUEST));
    assert_eq!(b1, b2);
    // cross-origin start is refused
    let (s, _, _) = send(&app, post_json(&format!("{BASE}/passkey/start"), &json!({"username": "alice"}), None, Some("http://evil.example"))).await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    // login page offers the passkey button; the script is served with a strict CSP in place
    let q = form(&[("response_type", "code"), ("client_id", "web"), ("redirect_uri", "http://localhost:3000/cb"),
                   ("code_challenge", CHALLENGE), ("code_challenge_method", "S256")]);
    let (s, h, b) = send(&app, get(&format!("{BASE}/auth?{q}"), None)).await;
    assert!(s == StatusCode::OK && b.contains("pk-login") && b.contains("/realms/demo/static/passkey.js"));
    assert!(h[header::CONTENT_SECURITY_POLICY].to_str().unwrap().contains("script-src 'self'"));
    assert!(!b.contains("<script>"), "no inline scripts");
    let (s, h, b) = send(&app, get(&format!("{R}/static/passkey.js"), None)).await;
    assert!(s == StatusCode::OK && b.contains("navigator.credentials"));
    assert!(h[header::CONTENT_TYPE].to_str().unwrap().starts_with("text/javascript"));

    // removing the passkey turns passkey login off again
    let id = cred["id"].as_str().unwrap();
    let (s, _, _) = send(&app, post_json(&format!("{R}/account/passkeys/delete"), &json!({"id": id}), Some(&cookie), None)).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _) = login_start(&app, "alice").await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn one_user_cannot_delete_anothers_passkey() {
    let app = app();
    let alice = account_cookie(&app, "alice", "correct horse").await;
    let bob = account_cookie(&app, "bob", "bobs password").await;
    let (mut wa, _) = SoftToken::new(true).unwrap();
    let cred = register(&app, &alice, &mut wa, "Alice key").await;
    let (s, _, _) = send(&app, post_json(&format!("{R}/account/passkeys/delete"), &json!({"id": cred["id"]}), Some(&bob), None)).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _) = login_start(&app, "alice").await;
    assert_eq!(s, StatusCode::OK, "alice's passkey must still exist");
}
