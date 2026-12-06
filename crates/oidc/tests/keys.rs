//! Signing-key rotation, encryption at rest and client-authentication throttling.
use axum::{
    body::Body,
    http::{header, HeaderMap, Method, Request, StatusCode},
    Router,
};
use base64::{engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD}, Engine};
use http_body_util::BodyExt;
use rampart_core::keyring::{self, MasterKey};
use rampart_core::spec::{apply, RealmSpec};
use rampart_core::{crypto, Store};
use rampart_oidc::{router, AppState};
use serde_json::Value;
use std::sync::Arc;
use tower::ServiceExt;

const SPEC: &str = r#"
realm: demo
clients:
  - client_id: svc
    secret: svc-secret
    redirect_uris: []
  - client_id: other
    secret: other-secret
    redirect_uris: []
"#;
const BASE: &str = "/realms/demo/protocol/openid-connect";

fn store() -> Arc<rampart_store::SqliteStore> {
    let store = Arc::new(rampart_store::SqliteStore::open(":memory:").unwrap());
    apply(store.as_ref(), &RealmSpec::from_yaml(SPEC).unwrap(), false).unwrap();
    store
}

fn app_for(store: &Arc<rampart_store::SqliteStore>, master: Option<MasterKey>) -> Router {
    router(Arc::new(AppState::new(store.clone(), "http://localhost:8080", false).with_master_key(master)))
}

async fn send(app: &Router, req: Request<Body>) -> (StatusCode, HeaderMap, String) {
    let resp = app.clone().oneshot(req).await.unwrap();
    let (parts, body) = resp.into_parts();
    let bytes = body.collect().await.unwrap().to_bytes();
    (parts.status, parts.headers, String::from_utf8_lossy(&bytes).into_owned())
}

fn basic(id: &str, secret: &str) -> String {
    format!("Basic {}", STANDARD.encode(format!("{id}:{secret}")))
}

fn form_post(path: &str, auth: &str, body: &str) -> Request<Body> {
    Request::builder()
        .method(Method::POST)
        .uri(path)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(header::AUTHORIZATION, auth)
        .body(Body::from(body.to_string()))
        .unwrap()
}

async fn access_token(app: &Router) -> String {
    let (s, _, b) = send(app, form_post(&format!("{BASE}/token"), &basic("svc", "svc-secret"), "grant_type=client_credentials")).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    serde_json::from_str::<Value>(&b).unwrap()["access_token"].as_str().unwrap().to_string()
}

fn kid_of(token: &str) -> String {
    jsonwebtoken::decode_header(token).unwrap().kid.unwrap()
}

async fn jwks_kids(app: &Router) -> Vec<String> {
    let (s, _, b) = send(app, Request::builder().uri(format!("{BASE}/certs")).body(Body::empty()).unwrap()).await;
    assert_eq!(s, StatusCode::OK);
    serde_json::from_str::<Value>(&b).unwrap()["keys"].as_array().unwrap().iter().map(|k| k["kid"].as_str().unwrap().to_string()).collect()
}

async fn active(app: &Router, token: &str) -> bool {
    let (s, _, b) = send(app, form_post(&format!("{BASE}/token/introspect"), &basic("svc", "svc-secret"), &format!("token={token}"))).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    serde_json::from_str::<Value>(&b).unwrap()["active"].as_bool().unwrap()
}

#[tokio::test]
async fn emergency_key_revoke_replaces_the_active_key_and_unpublishes_it_immediately() {
    let store = store();
    let app = app_for(&store, None);
    let old_token = access_token(&app).await;
    let old_kid = kid_of(&old_token);
    let old_id = store
        .list_keys("demo")
        .unwrap()
        .into_iter()
        .find(|k| k.retired_at.is_none())
        .unwrap()
        .id;

    keyring::revoke_key(store.as_ref(), None, "demo", old_id, crypto::now()).unwrap();

    assert!(
        !active(&app, &old_token).await,
        "compromise response deliberately invalidates tokens signed by the removed key"
    );
    let kids = jwks_kids(&app).await;
    assert_eq!(kids.len(), 1, "the replacement is the only published key");
    assert!(
        !kids.contains(&old_kid),
        "removed key must leave the JWKS immediately"
    );
    let new_token = access_token(&app).await;
    assert!(
        active(&app, &new_token).await,
        "the realm keeps signing with its replacement key"
    );
    assert_ne!(kid_of(&new_token), old_kid);
}

fn with_header_alg(token: &str, alg: &str) -> String {
    let parts = token.split('.').collect::<Vec<_>>();
    let mut h: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[0]).unwrap()).unwrap();
    h["alg"] = serde_json::json!(alg);
    format!(
        "{}.{}.{}",
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(&h).unwrap()),
        parts[1],
        parts[2]
    )
}

#[tokio::test]
async fn algorithm_substitution_and_alg_none_are_rejected() {
    let store = store();
    let app = app_for(&store, None);
    let token = access_token(&app).await;
    assert!(active(&app, &token).await);
    for alg in ["none", "RS256", "HS256"] {
        let forged = with_header_alg(&token, alg);
        assert!(
            !active(&app, &forged).await,
            "alg substitution to {alg} must fail"
        );
    }
}

#[tokio::test]
async fn jwks_and_discovery_carry_explicit_algorithm_metadata() {
    let store = store();
    let app = app_for(&store, None);
    access_token(&app).await;
    let (s, _, body) = send(
        &app,
        Request::builder()
            .uri(format!("{BASE}/certs"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let jwks: Value = serde_json::from_str(&body).unwrap();
    assert!(jwks["keys"]
        .as_array()
        .unwrap()
        .iter()
        .all(|k| k["alg"] == "ES256"));
    let first = &jwks["keys"][0];
    let legacy_kid_input = format!(
        "{}.{}",
        first["x"].as_str().unwrap(),
        first["y"].as_str().unwrap()
    );
    assert_eq!(
        first["kid"].as_str().unwrap(),
        &crypto::sha256_b64(&legacy_kid_input)[..16],
        "ES256 key ids keep the pre-migration derivation so upgrade does not invalidate tokens"
    );

    let (s, _, body) = send(
        &app,
        Request::builder()
            .uri("/realms/demo/.well-known/openid-configuration")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    let discovery: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        discovery["id_token_signing_alg_values_supported"],
        serde_json::json!(["ES256"])
    );
}

#[tokio::test]
async fn rotation_keeps_old_key_published_until_its_tokens_expire() {
    let store = store();
    let app = app_for(&store, None);
    let t1 = access_token(&app).await;
    let kid1 = kid_of(&t1);
    assert_eq!(jwks_kids(&app).await, vec![kid1.clone()]);

    // rotate now: new tokens use the new key, the old key stays published and old tokens keep verifying
    keyring::rotate(store.as_ref(), None, "demo", crypto::now()).unwrap();
    let t2 = access_token(&app).await;
    let kid2 = kid_of(&t2);
    assert_ne!(kid1, kid2, "new tokens must be signed by the new key");
    let kids = jwks_kids(&app).await;
    assert!(kids.contains(&kid1) && kids.contains(&kid2) && kids.len() == 2);
    assert!(active(&app, &t1).await, "token signed before the rotation still verifies");
    assert!(active(&app, &t2).await);

    let keys = store.list_keys("demo").unwrap();
    assert_eq!(keys.iter().filter(|k| k.retired_at.is_none()).count(), 1, "exactly one active key");
}

#[tokio::test]
async fn retired_key_disappears_after_the_grace_period() {
    let store = store();
    let app = app_for(&store, None);
    let t1 = access_token(&app).await;
    // pretend the rotation happened long ago (grace = access ttl 300s + 300s margin)
    keyring::rotate(store.as_ref(), None, "demo", crypto::now() - 100_000).unwrap();
    let kids = jwks_kids(&app).await;
    assert_eq!(kids.len(), 1, "expired retired key is no longer published");
    assert_ne!(kids[0], kid_of(&t1));
    assert!(!active(&app, &t1).await, "token from a retired, expired key is rejected");
}

#[tokio::test]
async fn scheduled_rotation_only_touches_old_keys() {
    let store = store();
    let app = app_for(&store, None);
    access_token(&app).await; // creates the first key
    let now = crypto::now();
    assert!(keyring::rotate_due(store.as_ref(), None, 1000, now).unwrap().is_empty(), "fresh key is left alone");
    assert_eq!(keyring::rotate_due(store.as_ref(), None, 1000, now + 2000).unwrap(), vec!["demo".to_string()]);
    assert!(keyring::rotate_due(store.as_ref(), None, 1000, now + 2000).unwrap().is_empty(), "the new key starts a new clock");
    assert_eq!(store.list_keys("demo").unwrap().len(), 2);
}

#[tokio::test]
async fn keys_are_sealed_at_rest_with_a_master_key() {
    let master = MasterKey::from_base64(&MasterKey::generate()).unwrap();
    let store = store();
    let app = app_for(&store, Some(master.clone()));
    let t = access_token(&app).await;
    assert!(active(&app, &t).await);
    keyring::rotate(store.as_ref(), Some(&master), "demo", crypto::now()).unwrap();
    let keys = store.list_keys("demo").unwrap();
    assert_eq!(keys.len(), 2);
    assert!(keys.iter().all(|k| k.pem.starts_with("enc:v1:") && !k.pem.contains("PRIVATE KEY")), "nothing readable in the database");
    assert!(active(&app, &t).await, "sealed keys still verify, including the retired one");

    let other = MasterKey::from_base64(&MasterKey::generate()).unwrap();
    assert!(keyring::load(store.as_ref(), Some(&other), "demo", crypto::now()).unwrap_err().contains("cannot decrypt"));
    assert!(keyring::check_all(store.as_ref(), Some(&other)).is_err());
    assert!(keyring::check_all(store.as_ref(), None).unwrap_err().contains("RAMPART_MASTER_KEY"));
    keyring::check_all(store.as_ref(), Some(&master)).unwrap();
}

#[tokio::test]
async fn existing_plaintext_keys_can_be_sealed_without_changing_them() {
    let store = store();
    let app = app_for(&store, None);
    let t = access_token(&app).await;
    assert_eq!(keyring::count_plaintext(store.as_ref()).unwrap(), 1);

    let master = MasterKey::from_base64(&MasterKey::generate()).unwrap();
    assert_eq!(keyring::encrypt_all(store.as_ref(), &master).unwrap(), 1);
    assert_eq!(keyring::count_plaintext(store.as_ref()).unwrap(), 0);
    assert_eq!(keyring::encrypt_all(store.as_ref(), &master).unwrap(), 0, "idempotent");

    let app2 = app_for(&store, Some(master));
    assert!(active(&app2, &t).await, "same key, so earlier tokens still verify");
    assert_eq!(jwks_kids(&app2).await, vec![kid_of(&t)]);
}

#[tokio::test]
async fn repeated_bad_client_secrets_are_throttled() {
    let store = store();
    let app = app_for(&store, None);
    let cc = |secret: &str| form_post(&format!("{BASE}/token"), &basic("svc", secret), "grant_type=client_credentials");
    for _ in 0..10 {
        assert_eq!(send(&app, cc("wrong")).await.0, StatusCode::UNAUTHORIZED);
    }
    let (s, h, b) = send(&app, cc("svc-secret")).await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS, "the right secret is refused while locked: {b}");
    assert!(h.contains_key(header::RETRY_AFTER) && b.contains("too_many_requests"));
    // the other endpoints that authenticate clients share the lock
    let (s, _, _) = send(&app, form_post(&format!("{BASE}/token/introspect"), &basic("svc", "svc-secret"), "token=x")).await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS);
    // a different client from the same address is not locked out by this client's failures
    let (s, _, _) = send(&app, form_post(&format!("{BASE}/token"), &basic("other", "other-secret"), "grant_type=client_credentials")).await;
    assert_eq!(s, StatusCode::OK);
    // failures are in the audit log
    assert!(store.list_audit(Some("demo"), 50).unwrap().iter().any(|e| e.action == "client.auth_failure" && e.actor == "svc"));
}

#[tokio::test]
async fn a_successful_authentication_resets_the_client_counter() {
    let app = app_for(&store(), None);
    let cc = |secret: &str| form_post(&format!("{BASE}/token"), &basic("svc", secret), "grant_type=client_credentials");
    for round in 0..3 {
        for _ in 0..9 {
            assert_eq!(send(&app, cc("wrong")).await.0, StatusCode::UNAUTHORIZED, "round {round}");
        }
        assert_eq!(send(&app, cc("svc-secret")).await.0, StatusCode::OK, "round {round}");
    }
}

#[tokio::test]
async fn unknown_clients_count_against_the_address() {
    let app = app_for(&store(), None);
    let cc = |id: &str| form_post(&format!("{BASE}/token"), &basic(id, "x"), "grant_type=client_credentials");
    // 40 failures from one address (spread over many client ids) exhaust the per-IP budget
    for i in 0..40 {
        assert_eq!(send(&app, cc(&format!("ghost{i}"))).await.0, StatusCode::UNAUTHORIZED);
    }
    assert_eq!(send(&app, cc("ghost-final")).await.0, StatusCode::TOO_MANY_REQUESTS);
    let (s, _, _) = send(&app, form_post(&format!("{BASE}/token"), &basic("svc", "svc-secret"), "grant_type=client_credentials")).await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS, "a spraying address is locked out for every client");
}
