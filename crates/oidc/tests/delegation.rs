//! Roles/groups claims, RFC 8693 token exchange and token-endpoint CORS,
//! driving the real axum router against an in-memory store.
use axum::{
    body::Body,
    http::{header, HeaderMap, Method, Request, StatusCode},
    Router,
};
use base64::{engine::general_purpose::STANDARD, engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use http_body_util::BodyExt;
use rampart_core::spec::{apply, RealmSpec};
use rampart_oidc::{router, AppState};
use serde_json::Value;
use std::sync::Arc;
use tower::ServiceExt;

const SPEC: &str = r#"
realm: demo
roles: [viewer, editor, wikid-agent]
groups: [staff, eng]
clients:
  - client_id: web
    public: true
    redirect_uris: ["http://localhost:3000/cb"]
    web_origins: ["http://localhost:3000"]
  - client_id: backend
    secret: s3cr3t
    roles: [wikid-agent]
    audience: wikid
users:
  - username: alice
    email: alice@example.com
    password: correct horse
    roles: [editor]
    groups: [staff, eng]
  - username: bob
    password: hunter2
"#;
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
const BASE: &str = "/realms/demo/protocol/openid-connect";
const CB: &str = "http://localhost:3000/cb";
const EXCHANGE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";

fn app() -> Router {
    let store = Arc::new(rampart_store::SqliteStore::open(":memory:").unwrap());
    let spec = RealmSpec::from_yaml(SPEC).unwrap();
    apply(store.as_ref(), &spec, false).unwrap();
    router(Arc::new(AppState::new(store.clone(), "http://localhost:8080", false)))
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

fn cookie_named(h: &HeaderMap, name: &str) -> String {
    h.get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find_map(|c| c.split(';').next().unwrap().split_once('=').filter(|(k, _)| *k == name).map(|_| c.split(';').next().unwrap().to_string()))
        .unwrap_or_else(|| panic!("{name} cookie missing"))
}

fn hidden_input(body: &str, name: &str) -> String {
    let needle = format!("name=\"{name}\" value=\"");
    let i = body.find(&needle).unwrap_or_else(|| panic!("hidden input {name} missing")) + needle.len();
    body[i..i + body[i..].find('"').unwrap()].to_string()
}

/// Decodes the payload of a JWT without checking the signature (the router signed it itself).
fn payload(tok: &str) -> Value {
    let mid = tok.split('.').nth(1).unwrap();
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(mid).unwrap()).unwrap()
}

/// Signs alice in through the real login form and returns her access token.
async fn user_token(app: &Router, user: &str, password: &str) -> String {
    let auth = [
        ("response_type", "code"),
        ("client_id", "web"),
        ("redirect_uri", CB),
        ("scope", "openid email"),
        ("state", "xyz"),
        ("code_challenge", CHALLENGE),
        ("code_challenge_method", "S256"),
    ];
    let (s, h, body) = send(app, {
        let mut b = Request::builder().method(Method::GET).uri(format!("{BASE}/auth?{}", form(&auth)));
        b.body(Body::empty()).unwrap()
    })
    .await;
    assert_eq!(s, StatusCode::OK, "{body}");
    let preauth = cookie_named(&h, "rampart_preauth");
    let csrf = hidden_input(&body, "csrf");
    let mut ser = url::form_urlencoded::Serializer::new(String::new());
    ser.extend_pairs(auth);
    ser.append_pair("csrf", &csrf);
    ser.append_pair("username", user);
    ser.append_pair("password", password);
    let (s, h, _) = send(app, {
        let mut b = Request::builder()
            .method(Method::POST)
            .uri(format!("{BASE}/auth"))
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(header::COOKIE, preauth);
        b.body(Body::from(ser.finish())).unwrap()
    })
    .await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    let loc = h[header::LOCATION].to_str().unwrap().to_string();
    let q: std::collections::HashMap<_, _> = url::Url::parse(&loc).unwrap().query_pairs().map(|(k, v)| (k.into_owned(), v.into_owned())).collect();
    let pairs = [
        ("grant_type", "authorization_code"),
        ("client_id", "web"),
        ("code", q["code"].as_str()),
        ("redirect_uri", CB),
        ("code_verifier", VERIFIER),
    ];
    let (s, _, b) = send(app, post(&format!("{BASE}/token"), form(&pairs), None)).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    serde_json::from_str::<Value>(&b).unwrap()["access_token"].as_str().unwrap().to_string()
}

fn basic(id: &str, secret: &str) -> String {
    format!("Basic {}", STANDARD.encode(format!("{id}:{secret}")))
}

async fn exchange(app: &Router, pairs: &[(&str, &str)], auth: Option<&str>) -> (StatusCode, Value) {
    let mut all = vec![("grant_type", EXCHANGE)];
    all.extend_from_slice(pairs);
    let (s, _, b) = send(app, post(&format!("{BASE}/token"), form(&all), auth)).await;
    (s, serde_json::from_str(&b).unwrap_or(Value::Null))
}

#[tokio::test]
async fn roles_and_groups_ride_in_access_token_and_userinfo() {
    let app = app();
    let tok = user_token(&app, "alice", "correct horse").await;
    let c = payload(&tok);
    assert_eq!(c["realm_access"]["roles"], serde_json::json!(["editor"]), "{c}");
    assert_eq!(c["groups"], serde_json::json!(["eng", "staff"]));

    // bob has neither: the claims stay out entirely
    let bob = user_token(&app, "bob", "hunter2").await;
    let c = payload(&bob);
    assert!(c.get("realm_access").is_none() && c.get("groups").is_none(), "{c}");

    // userinfo exposes them as well
    let (s, _, b) = send(&app, {
        let mut r = Request::builder().method(Method::GET).uri(format!("{BASE}/userinfo")).header(header::AUTHORIZATION, format!("Bearer {tok}"));
        r.body(Body::empty()).unwrap()
    })
    .await;
    assert_eq!(s, StatusCode::OK);
    let ui: Value = serde_json::from_str(&b).unwrap();
    assert_eq!(ui["realm_access"]["roles"], serde_json::json!(["editor"]));
    assert_eq!(ui["groups"], serde_json::json!(["eng", "staff"]));
}

#[tokio::test]
async fn client_credentials_carry_service_account_roles() {
    let app = app();
    let (s, _, b) = send(&app, post(&format!("{BASE}/token"), form(&[("grant_type", "client_credentials")]), Some(&basic("backend", "s3cr3t")))).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let tok = serde_json::from_str::<Value>(&b).unwrap()["access_token"].as_str().unwrap().to_string();
    let c = payload(&tok);
    assert_eq!(c["realm_access"]["roles"], serde_json::json!(["wikid-agent"]), "{c}");
    assert_eq!(c["sub"], "backend");
    assert_eq!(c["aud"], "wikid", "the client declares the resource server as audience");
    assert_eq!(c["azp"], "backend", "azp still says which client the token was issued to");
}

#[tokio::test]
async fn token_exchange_delegates_the_user_to_the_agent() {
    let app = app();
    let user_tok = user_token(&app, "alice", "correct horse").await;
    let alice_id = payload(&user_tok)["sub"].as_str().unwrap().to_string();
    let auth = basic("backend", "s3cr3t");

    // the happy path: backend exchanges alice's token; the result acts as alice, flagged with act
    let (s, t) = exchange(&app, &[("subject_token", &user_tok)], Some(&auth)).await;
    assert_eq!(s, StatusCode::OK, "{t}");
    assert_eq!(t["issued_token_type"], "urn:ietf:params:oauth:token-type:access_token");
    assert!(t.get("refresh_token").is_none() && t.get("id_token").is_none());
    assert!(t["expires_in"].as_i64().unwrap() <= 300);
    let c = payload(t["access_token"].as_str().unwrap());
    assert_eq!(c["sub"], alice_id);
    assert_eq!(c["act"]["sub"], "backend");
    assert_eq!(c["preferred_username"], "alice");
    assert_eq!(c["realm_access"]["roles"], serde_json::json!(["editor"]), "delegation keeps the user's roles");
    assert_eq!(c["azp"], "backend");

    // scope narrowing works, widening is refused
    let (s, t) = exchange(&app, &[("subject_token", &user_tok), ("scope", "openid")], Some(&auth)).await;
    assert_eq!(s, StatusCode::OK, "{t}");
    assert_eq!(payload(t["access_token"].as_str().unwrap())["scope"], "openid");
    let (s, t) = exchange(&app, &[("subject_token", &user_tok), ("scope", "openid admin")], Some(&auth)).await;
    assert_eq!((s, t["error"].as_str()), (StatusCode::BAD_REQUEST, Some("invalid_scope")));

    // a public client may not exchange
    let (s, t) = exchange(&app, &[("subject_token", &user_tok), ("client_id", "web")], None).await;
    assert_eq!((s, t["error"].as_str()), (StatusCode::BAD_REQUEST, Some("unauthorized_client")));

    // garbage and foreign tokens are refused
    let (s, t) = exchange(&app, &[("subject_token", "garbage")], Some(&auth)).await;
    assert_eq!((s, t["error"].as_str()), (StatusCode::BAD_REQUEST, Some("invalid_grant")));

    // re-delegation of an already delegated token is refused
    let (_, t) = exchange(&app, &[("subject_token", &user_tok)], Some(&auth)).await;
    let delegated = t["access_token"].as_str().unwrap().to_string();
    let (s, t2) = exchange(&app, &[("subject_token", &delegated)], Some(&auth)).await;
    assert_eq!((s, t2["error"].as_str()), (StatusCode::BAD_REQUEST, Some("invalid_grant")));
}

#[tokio::test]
async fn token_endpoint_cors_honours_only_registered_web_origins() {
    let app = app();
    let body = form(&[("grant_type", "client_credentials"), ("client_id", "web")]);
    let good = |origin: &str| {
        let mut b = Request::builder()
            .method(Method::POST)
            .uri(format!("{BASE}/token"))
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(header::ORIGIN, origin);
        b.body(Body::from(body.clone())).unwrap()
    };

    // registered origin: echoed back, even on an error response
    let (s, h, _) = send(&app, good("http://localhost:3000")).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "public client cannot use client_credentials, but CORS still applies");
    assert_eq!(h[header::ACCESS_CONTROL_ALLOW_ORIGIN], "http://localhost:3000");
    assert_eq!(h["cross-origin-resource-policy"], "cross-origin");

    // anything else: no CORS headers at all
    for origin in ["http://evil.example", "http://localhost:3000.evil.example", "http://localhost:3001", "https://localhost:3000"] {
        let (_, h, _) = send(&app, good(origin)).await;
        assert!(h.get(header::ACCESS_CONTROL_ALLOW_ORIGIN).is_none(), "{origin}");
    }

    // preflight
    let preflight = |origin: &str| {
        Request::builder()
            .method(Method::OPTIONS)
            .uri(format!("{BASE}/token"))
            .header(header::ORIGIN, origin)
            .header(header::ACCESS_CONTROL_REQUEST_METHOD, "POST")
            .body(Body::empty())
            .unwrap()
    };
    let (s, h, _) = send(&app, preflight("http://localhost:3000")).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    assert_eq!(h[header::ACCESS_CONTROL_ALLOW_ORIGIN], "http://localhost:3000");
    assert_eq!(h[header::ACCESS_CONTROL_ALLOW_METHODS], "POST, OPTIONS");
    assert!(h[header::ACCESS_CONTROL_ALLOW_HEADERS].to_str().unwrap().contains("authorization"));
    let (_, h, _) = send(&app, preflight("http://evil.example")).await;
    assert!(h.get(header::ACCESS_CONTROL_ALLOW_ORIGIN).is_none());
}
