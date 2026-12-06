//! Admin console and API against in-memory storage, with the OIDC router mounted next to it so that
//! admin actions can be checked by their real effect (a rotated secret must stop/start working).
use axum::{
    body::Body,
    http::{header, HeaderMap, Method, Request, StatusCode},
    Router,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use http_body_util::BodyExt;
use rampart_admin::AdminState;
use rampart_core::model::{RefreshToken, Session, TotpRecord};
use rampart_core::spec::{apply, RealmSpec};
use rampart_core::store::RefreshTake;
use rampart_core::Store;
use rampart_oidc::AppState;
use std::sync::Arc;
use tower::ServiceExt;

const SPEC: &str = r#"
realm: demo
display_name: Demo Realm
clients:
  - client_id: svc
    secret: old-secret
    redirect_uris: []
  - client_id: web
    public: true
    redirect_uris: ["http://localhost:3000/cb"]
users:
  - username: alice
    email: alice@example.com
    password: correct horse
  - username: bob
    password: bobs password
"#;
const TOKEN: &str = "admin-token-123";

fn setup() -> (Router, Arc<rampart_store::SqliteStore>) {
    let store = Arc::new(rampart_store::SqliteStore::open(":memory:").unwrap());
    apply(store.as_ref(), &RealmSpec::from_yaml(SPEC).unwrap(), false).unwrap();
    let admin = rampart_admin::router(Arc::new(AdminState::new(store.clone(), TOKEN.into(), false, false)));
    let oidc = rampart_oidc::router(Arc::new(AppState::new(store.clone(), "http://localhost:8080", false)));
    (oidc.merge(admin), store)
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

fn post(path: &str, pairs: &[(&str, &str)], cookie: Option<&str>) -> Request<Body> {
    let mut b = Request::builder().method(Method::POST).uri(path).header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
    if let Some(c) = cookie {
        b = b.header(header::COOKIE, c);
    }
    b.body(Body::from(form(pairs))).unwrap()
}

fn between<'a>(s: &'a str, a: &str, b: &str) -> &'a str {
    let i = s.find(a).unwrap_or_else(|| panic!("`{a}` not found in:\n{s}")) + a.len();
    &s[i..i + s[i..].find(b).unwrap()]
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

/// Fetches the admin sign-in page and returns its pre-auth cookie plus CSRF token.
async fn admin_login_state(app: &Router) -> (String, String) {
    let (s, h, page) = send(app, get("/admin/ui", None)).await;
    assert_eq!(s, StatusCode::OK, "{page}");
    (cookie_named(&h, "rampart_admin_preauth"), between(&page, "name=\"csrf\" value=\"", "\"").to_string())
}

async fn admin_login_with_state(app: &Router, preauth: &str, csrf: &str, token: &str) -> (StatusCode, HeaderMap, String) {
    send(app, post("/admin/ui/login", &[("csrf", csrf), ("token", token)], Some(preauth))).await
}

/// Runs a browser-shaped OIDC password login and returns its status.
async fn oidc_password_login(app: &Router, username: &str, password: &str) -> StatusCode {
    let auth = [
        ("response_type", "code"),
        ("client_id", "web"),
        ("redirect_uri", "http://localhost:3000/cb"),
        ("code_challenge", "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"),
        ("code_challenge_method", "S256"),
    ];
    let (s, h, page) = send(app, get(&format!("/realms/demo/protocol/openid-connect/auth?{}", form(&auth)), None)).await;
    assert_eq!(s, StatusCode::OK, "{page}");
    let preauth = cookie_named(&h, "rampart_preauth");
    let csrf = between(&page, "name=\"csrf\" value=\"", "\"").to_string();
    let mut ser = url::form_urlencoded::Serializer::new(String::new());
    ser.extend_pairs(auth);
    ser.append_pair("csrf", &csrf);
    ser.append_pair("username", username);
    ser.append_pair("password", password);
    let req = Request::builder()
        .method(Method::POST)
        .uri("/realms/demo/protocol/openid-connect/auth")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(header::COOKIE, preauth)
        .body(Body::from(ser.finish()))
        .unwrap();
    send(app, req).await.0
}

/// Signs in and returns (cookie, csrf token).
async fn sign_in(app: &Router) -> (String, String) {
    let (preauth, login_csrf) = admin_login_state(app).await;
    let (s, h, _) = admin_login_with_state(app, &preauth, &login_csrf, TOKEN).await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    let cookie = cookie_named(&h, "rampart_admin");
    let (_, _, page) = send(app, get("/admin/ui", Some(&cookie))).await;
    let csrf = between(&page, "name=\"csrf\" value=\"", "\"").to_string();
    (cookie, csrf)
}

#[tokio::test]
async fn sign_in_gate_and_cookie_flags() {
    let (app, _) = setup();
    let (s, h, b) = send(&app, get("/admin/ui", None)).await;
    assert!(s == StatusCode::OK && b.contains("Admin token") && !b.contains("Rampart admin</strong>"));
    assert!(h[header::X_FRAME_OPTIONS] == "DENY" && h[header::CONTENT_SECURITY_POLICY].to_str().unwrap().contains("frame-ancestors 'none'"));
    let (s, h, _) = send(&app, get("/admin/ui/realms/demo", None)).await;
    assert!(s == StatusCode::SEE_OTHER && h[header::LOCATION] == "/admin/ui", "protected pages redirect to sign-in");

    // A cross-site post has no pre-authentication token and never reaches credential checking.
    let (s, _, _) = send(&app, post("/admin/ui/login", &[("token", TOKEN)], None)).await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    let (preauth, login_csrf) = admin_login_state(&app).await;
    let (s, h, b) = admin_login_with_state(&app, &preauth, &login_csrf, "wrong").await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert!(h.get(header::SET_COOKIE).is_none() && b.contains("not valid"));

    let (s, h, _) = admin_login_with_state(&app, &preauth, &login_csrf, TOKEN).await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    let c = h[header::SET_COOKIE].to_str().unwrap();
    assert!(c.contains("HttpOnly") && c.contains("SameSite=Strict") && c.contains("Path=/admin"));

    // a forged cookie is no session
    let (s, _, _) = send(&app, get("/admin/ui/realms/demo", Some("rampart_admin=forged"))).await;
    assert_eq!(s, StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn admin_login_is_throttled() {
    let (app, _) = setup();
    let (preauth, login_csrf) = admin_login_state(&app).await;
    for _ in 0..10 {
        let (s, _, _) = admin_login_with_state(&app, &preauth, &login_csrf, "nope").await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
    }
    let (s, h, _) = admin_login_with_state(&app, &preauth, &login_csrf, TOKEN).await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS, "even the right token is refused while locked");
    assert!(h.get(header::SET_COOKIE).is_none());
}

#[tokio::test]
async fn dashboard_realm_page_and_csrf() {
    let (app, store) = setup();
    let (cookie, csrf) = sign_in(&app).await;

    let (_, _, b) = send(&app, get("/admin/ui", Some(&cookie))).await;
    assert!(b.contains("demo") && b.contains("Demo Realm"));
    let (s, _, b) = send(&app, get("/admin/ui/realms/demo", Some(&cookie))).await;
    assert!(s == StatusCode::OK && b.contains("alice") && b.contains("bob") && b.contains("svc") && b.contains("Rotate secret"));
    assert!(!b.contains("$argon2"), "hashes must never reach the page");
    let (s, _, _) = send(&app, get("/admin/ui/realms/nope", Some(&cookie))).await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    let bob = store.get_user_by_username("demo", "bob").unwrap().unwrap();
    let toggle = format!("/admin/ui/realms/demo/users/{}/toggle", bob.id);
    let (s, _, _) = send(&app, post(&toggle, &[("csrf", "wrong")], Some(&cookie))).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _, _) = send(&app, post(&toggle, &[], Some(&cookie))).await;
    assert!(s.is_client_error(), "missing csrf field is rejected");
    assert!(store.get_user_by_username("demo", "bob").unwrap().unwrap().enabled, "refused requests change nothing");
    let (s, h, _) = send(&app, post(&toggle, &[("csrf", &csrf)], None)).await;
    assert!(s == StatusCode::SEE_OTHER && h[header::LOCATION] == "/admin/ui", "no session: bounced to sign-in");
    assert!(store.get_user_by_username("demo", "bob").unwrap().unwrap().enabled);

    // sign out kills the session
    let (s, _, _) = send(&app, post("/admin/ui/logout", &[("csrf", &csrf)], Some(&cookie))).await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    let (s, _, _) = send(&app, get("/admin/ui/realms/demo", Some(&cookie))).await;
    assert_eq!(s, StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn user_management_actions() {
    let (app, store) = setup();
    let (cookie, csrf) = sign_in(&app).await;

    // create (password hashed, validation enforced)
    let create = |u: &str, p: &str| {
        post("/admin/ui/realms/demo/users", &[("csrf", &csrf), ("username", u), ("email", "c@example.com"), ("password", p)], Some(&cookie))
    };
    let (_, h, _) = send(&app, create("carol", "short")).await;
    assert!(h[header::LOCATION].to_str().unwrap().contains("err=short-password"));
    let (_, h, _) = send(&app, create("alice", "long enough pw")).await;
    assert!(h[header::LOCATION].to_str().unwrap().contains("err=exists"));
    let (_, h, _) = send(&app, create("has space", "long enough pw")).await;
    assert!(h[header::LOCATION].to_str().unwrap().contains("err=bad-name"));
    let (_, h, _) = send(&app, create("carol", "long enough pw")).await;
    assert!(h[header::LOCATION].to_str().unwrap().contains("ok=user-created"));
    let carol = store.get_user_by_username("demo", "carol").unwrap().unwrap();
    assert!(carol.password_hash.as_deref().unwrap().starts_with("$argon2"));

    // seed grants for bob, then disable him: user is off and every grant is gone
    let bob = store.get_user_by_username("demo", "bob").unwrap().unwrap();
    store
        .save_session(&Session { token_hash: "sess-bob".into(), realm: "demo".into(), user_id: bob.id.clone(), auth_time: 1, expires_at: i64::MAX })
        .unwrap();
    store
        .save_refresh(&RefreshToken {
            token_hash: "rt-bob".into(),
            realm: "demo".into(),
            client_id: "web".into(),
            user_id: bob.id.clone(),
            scope: "openid offline_access".into(),
            expires_at: i64::MAX,
            auth_time: 1,
            family: "f1".into(),
            sid: None,
        })
        .unwrap();
    let (_, h, _) = send(&app, post(&format!("/admin/ui/realms/demo/users/{}/toggle", bob.id), &[("csrf", &csrf)], Some(&cookie))).await;
    assert!(h[header::LOCATION].to_str().unwrap().contains("ok=user-disabled"));
    assert!(!store.get_user_by_username("demo", "bob").unwrap().unwrap().enabled);
    assert!(store.get_session("sess-bob").unwrap().is_none());
    assert!(matches!(store.take_refresh("rt-bob").unwrap(), RefreshTake::Unknown), "offline tokens are revoked too");
    let (_, h, _) = send(&app, post(&format!("/admin/ui/realms/demo/users/{}/toggle", bob.id), &[("csrf", &csrf)], Some(&cookie))).await;
    assert!(h[header::LOCATION].to_str().unwrap().contains("ok=user-enabled"));

    // password reset rejects short passwords and revokes grants
    let pw = format!("/admin/ui/realms/demo/users/{}/password", bob.id);
    let (_, h, _) = send(&app, post(&pw, &[("csrf", &csrf), ("password", "short")], Some(&cookie))).await;
    assert!(h[header::LOCATION].to_str().unwrap().contains("err=short-password"));
    store
        .save_session(&Session { token_hash: "sess-bob2".into(), realm: "demo".into(), user_id: bob.id.clone(), auth_time: 1, expires_at: i64::MAX })
        .unwrap();
    let old_hash = bob.password_hash.clone();
    let (_, h, _) = send(&app, post(&pw, &[("csrf", &csrf), ("password", "a brand new password")], Some(&cookie))).await;
    assert!(h[header::LOCATION].to_str().unwrap().contains("ok=password-set"));
    let after = store.get_user_by_username("demo", "bob").unwrap().unwrap();
    assert_ne!(after.password_hash, old_hash);
    assert!(store.get_session("sess-bob2").unwrap().is_none());

    // explicit "sign out everywhere"
    store
        .save_session(&Session { token_hash: "sess-bob3".into(), realm: "demo".into(), user_id: bob.id.clone(), auth_time: 1, expires_at: i64::MAX })
        .unwrap();
    let (_, h, _) = send(&app, post(&format!("/admin/ui/realms/demo/users/{}/revoke", bob.id), &[("csrf", &csrf)], Some(&cookie))).await;
    assert!(h[header::LOCATION].to_str().unwrap().contains("ok=grants-revoked"));
    assert!(store.get_session("sess-bob3").unwrap().is_none());

    // unknown user id
    let (_, h, _) = send(&app, post("/admin/ui/realms/demo/users/nope/toggle", &[("csrf", &csrf)], Some(&cookie))).await;
    assert!(h[header::LOCATION].to_str().unwrap().contains("err=not-found"));
}

#[tokio::test]
async fn totp_reset_and_policy_are_visible_in_console_and_api() {
    let (app, store) = setup();
    let (cookie, csrf) = sign_in(&app).await;
    let alice = store.get_user_by_username("demo", "alice").unwrap().unwrap();
    let rec = TotpRecord {
        realm: "demo".into(),
        user_id: alice.id.clone(),
        secret: "TOTPSECRET".into(),
        created_at: 1,
        last_step: None,
        recovery_count: 1,
    };
    store.save_totp(&rec, &[rampart_core::totp::hash_recovery_code("AAAA-BBBB-CCCC")]).unwrap();
    store
        .save_session(&Session {
            token_hash: "sess-alice-totp".into(),
            realm: "demo".into(),
            user_id: alice.id.clone(),
            auth_time: 1,
            expires_at: i64::MAX,
        })
        .unwrap();

    let (_, _, page) = send(&app, get("/admin/ui/realms/demo", Some(&cookie))).await;
    assert!(page.contains("<span class=\"pill on\">enabled</span>") && page.contains("1 recovery code"), "{page}");
    let reset = format!("/admin/ui/realms/demo/users/{}/totp-reset", alice.id);
    let (s, _, _) = send(&app, post(&reset, &[("csrf", "wrong")], Some(&cookie))).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert!(store.get_totp("demo", &alice.id).unwrap().is_some(), "refused reset changes nothing");
    let (_, h, _) = send(&app, post(&reset, &[("csrf", &csrf)], Some(&cookie))).await;
    assert!(h[header::LOCATION].to_str().unwrap().contains("ok=totp-reset"));
    assert!(store.get_totp("demo", &alice.id).unwrap().is_none());
    assert!(store.get_session("sess-alice-totp").unwrap().is_none(), "reset signs the user out everywhere");
    let (_, _, audit) = send(&app, get("/admin/ui/realms/demo/audit", Some(&cookie))).await;
    assert!(audit.contains("user.totp_reset"), "{audit}");

    // The JSON API exposes enrollment state without exposing the secret.
    let req = |method: Method, path: &str, body: Option<String>| {
        Request::builder()
            .method(method)
            .uri(path)
            .header(header::AUTHORIZATION, format!("Bearer {TOKEN}"))
            .body(Body::from(body.unwrap_or_default()))
            .unwrap()
    };
    let (s, _, users) = send(&app, req(Method::GET, "/admin/realms/demo/users", None)).await;
    assert_eq!(s, StatusCode::OK);
    assert!(users.contains("\"totp_enabled\":false") && !users.contains("TOTPSECRET"), "{users}");
    let (s, _, _) = send(&app, req(Method::DELETE, &format!("/admin/realms/demo/users/{}/totp", alice.id), None)).await;
    assert_eq!(s, StatusCode::NOT_FOUND, "a second reset reports that no enrollment exists");

    // Realm policy round-trips through the admin API and is shown in the console.
    let spec = "realm: demo\nrequire_totp: true\n";
    let (s, _, changes) = send(&app, req(Method::PUT, "/admin/realms/demo", Some(spec.into()))).await;
    assert_eq!(s, StatusCode::OK, "{changes}");
    assert!(changes.contains("require_totp"), "{changes}");
    let (s, _, realm) = send(&app, req(Method::GET, "/admin/realms/demo", None)).await;
    assert_eq!(s, StatusCode::OK);
    assert!(realm.contains("\"require_totp\":true"), "{realm}");
    let (_, _, page) = send(&app, get("/admin/ui/realms/demo", Some(&cookie))).await;
    assert!(page.contains("TOTP required for password logins"), "{page}");
}

#[tokio::test]
async fn spec_editor_previews_before_applying() {
    let (app, store) = setup();
    let (cookie, csrf) = sign_in(&app).await;

    let (_, _, b) = send(&app, get("/admin/ui/realms/demo/spec", Some(&cookie))).await;
    let yaml = between(&b, "aria-label=\"Realm spec\">", "</textarea>").replace("&quot;", "\"").replace("&#39;", "'");
    assert!(yaml.contains("client_id: svc") && yaml.contains("username: alice"));
    assert!(!yaml.contains("old-secret") && !yaml.contains("argon2"), "no secrets in the export");

    // the exported spec is a no-op when applied unchanged
    let (_, _, b) = send(&app, post("/admin/ui/realms/demo/spec", &[("csrf", &csrf), ("action", "plan"), ("yaml", &yaml)], Some(&cookie))).await;
    assert!(b.contains("0 to create, 0 to update"), "{b}");

    // add a client; preview must not write
    let edited =
        format!("{yaml}\n").replace("clients:\n", "clients:\n- client_id: newapp\n  public: true\n  redirect_uris: ['https://new.example.com/cb']\n");
    let (s, _, b) = send(&app, post("/admin/ui/realms/demo/spec", &[("csrf", &csrf), ("action", "plan"), ("yaml", &edited)], Some(&cookie))).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    assert!(b.contains("+ client newapp") && b.contains("Preview only"));
    assert!(store.get_client("demo", "newapp").unwrap().is_none(), "preview must not write");

    // apply writes, and the page shows stored state afterwards
    let (_, _, b) = send(&app, post("/admin/ui/realms/demo/spec", &[("csrf", &csrf), ("action", "apply"), ("yaml", &edited)], Some(&cookie))).await;
    assert!(b.contains("Applied.") && b.contains("1 to create"));
    assert!(store.get_client("demo", "newapp").unwrap().is_some());

    // dropping something from the file is reported as kept, never deleted
    let only_web = "realm: demo\nclients:\n- client_id: web\n  public: true\n  redirect_uris: ['http://localhost:3000/cb']\n";
    let (_, _, b) = send(&app, post("/admin/ui/realms/demo/spec", &[("csrf", &csrf), ("action", "apply"), ("yaml", only_web)], Some(&cookie))).await;
    assert!(b.contains("kept") && b.contains("client svc") && b.contains("user alice"));
    assert!(store.get_client("demo", "svc").unwrap().is_some());

    // errors: bad YAML, validation problems (all listed), wrong realm
    let (s, _, b) =
        send(&app, post("/admin/ui/realms/demo/spec", &[("csrf", &csrf), ("action", "plan"), ("yaml", "realm: demo\nclinets: []")], Some(&cookie)))
            .await;
    assert!(s == StatusCode::UNPROCESSABLE_ENTITY && b.contains("clinets"));
    let bad = "realm: demo\nclients:\n- client_id: a\n  public: true\n  redirect_uris: ['http://evil.com/cb', 'https://*.x.com/cb']\n";
    let (s, _, b) = send(&app, post("/admin/ui/realms/demo/spec", &[("csrf", &csrf), ("action", "apply"), ("yaml", bad)], Some(&cookie))).await;
    assert!(s == StatusCode::UNPROCESSABLE_ENTITY && b.contains("only allowed for localhost") && b.contains("wildcards"));
    assert!(store.get_client("demo", "a").unwrap().is_none());
    let (s, _, b) =
        send(&app, post("/admin/ui/realms/demo/spec", &[("csrf", &csrf), ("action", "apply"), ("yaml", "realm: other\n")], Some(&cookie))).await;
    assert!(s == StatusCode::UNPROCESSABLE_ENTITY && b.contains("editing &#39;demo&#39;"));
}

#[tokio::test]
async fn new_realm_and_secret_rotation_take_effect() {
    let (app, store) = setup();
    let (cookie, csrf) = sign_in(&app).await;

    let (_, h, _) = send(&app, post("/admin/ui/realms", &[("csrf", &csrf), ("name", "Bad Name"), ("display_name", "")], Some(&cookie))).await;
    assert!(h[header::LOCATION].to_str().unwrap().contains("err=bad-realm"));
    let (_, h, _) = send(&app, post("/admin/ui/realms", &[("csrf", &csrf), ("name", "demo"), ("display_name", "")], Some(&cookie))).await;
    assert!(h[header::LOCATION].to_str().unwrap().contains("err=exists"));
    let (_, h, _) = send(&app, post("/admin/ui/realms", &[("csrf", &csrf), ("name", "acme"), ("display_name", "Acme Corp")], Some(&cookie))).await;
    assert!(h[header::LOCATION].to_str().unwrap().contains("ok=realm-created"));
    assert_eq!(store.get_realm("acme").unwrap().unwrap().display_name, "Acme Corp");

    // rotate: old secret dies immediately, new one works against the real token endpoint
    let cc = |secret: &str| {
        Request::builder()
            .method(Method::POST)
            .uri("/realms/demo/protocol/openid-connect/token")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(header::AUTHORIZATION, format!("Basic {}", STANDARD.encode(format!("svc:{secret}"))))
            .body(Body::from("grant_type=client_credentials"))
            .unwrap()
    };
    let (s, _, _) = send(&app, cc("old-secret")).await;
    assert_eq!(s, StatusCode::OK);
    let (s, _, b) = send(&app, post("/admin/ui/realms/demo/clients/svc/rotate", &[("csrf", &csrf)], Some(&cookie))).await;
    assert!(s == StatusCode::OK && b.contains("shown only once"));
    let new_secret = between(&b, "<code class=\"secret\">", "</code>").to_string();
    assert!(new_secret.len() >= 24);
    assert_eq!(send(&app, cc("old-secret")).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(send(&app, cc(&new_secret)).await.0, StatusCode::OK);
    // the secret is not shown again anywhere
    let (_, _, b) = send(&app, get("/admin/ui/realms/demo", Some(&cookie))).await;
    assert!(!b.contains(&new_secret));
    // public clients cannot be rotated
    let (_, h, _) = send(&app, post("/admin/ui/realms/demo/clients/web/rotate", &[("csrf", &csrf)], Some(&cookie))).await;
    assert!(h[header::LOCATION].to_str().unwrap().contains("err=not-found"));
}

#[tokio::test]
async fn audit_trail_records_logins_and_admin_actions() {
    let (app, _) = setup();
    // realm login events come from the OIDC side
    assert_eq!(oidc_password_login(&app, "alice", "correct horse").await, StatusCode::SEE_OTHER);
    assert_eq!(oidc_password_login(&app, "alice\nforged line", "wrong").await, StatusCode::UNAUTHORIZED);

    let (cookie, csrf) = sign_in(&app).await;
    send(&app, post("/admin/ui/realms/demo/clients/svc/rotate", &[("csrf", &csrf)], Some(&cookie))).await;

    let (s, _, b) = send(&app, get("/admin/ui/realms/demo/audit", Some(&cookie))).await;
    assert_eq!(s, StatusCode::OK);
    for needle in ["login.success", "login.failure", "client.rotate_secret"] {
        assert!(b.contains(needle), "missing {needle}");
    }
    assert!(!b.contains("alice\nforged"), "control characters are stripped from user-controlled fields");
    let (_, _, b) = send(&app, get("/admin/ui/audit", Some(&cookie))).await;
    assert!(b.contains("admin.login"), "admin sign-ins are recorded without a realm");

    // same data through the bearer API
    let req =
        Request::builder().uri("/admin/realms/demo/audit").header(header::AUTHORIZATION, format!("Bearer {TOKEN}")).body(Body::empty()).unwrap();
    let (s, _, b) = send(&app, req).await;
    assert!(s == StatusCode::OK && b.contains("login.success"));
    let (s, _, _) = send(&app, get("/admin/realms/demo/audit", None)).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn deleting_a_user_removes_everything_they_own() {
    let (app, store) = setup();
    let (cookie, csrf) = sign_in(&app).await;
    let bob = store.get_user_by_username("demo", "bob").unwrap().unwrap();
    store
        .save_session(&Session { token_hash: "s".into(), realm: "demo".into(), user_id: bob.id.clone(), auth_time: 1, expires_at: i64::MAX })
        .unwrap();
    store
        .save_refresh(&RefreshToken {
            token_hash: "r".into(),
            realm: "demo".into(),
            client_id: "web".into(),
            user_id: bob.id.clone(),
            scope: "openid offline_access".into(),
            expires_at: i64::MAX,
            auth_time: 1,
            family: "f".into(),
            sid: None,
        })
        .unwrap();
    store
        .add_passkey(&rampart_core::model::PasskeyRecord {
            id: "pk1".into(),
            realm: "demo".into(),
            user_id: bob.id.clone(),
            name: "k".into(),
            data: "{}".into(),
            created_at: 1,
            last_used: None,
        })
        .unwrap();
    let url = format!("/admin/ui/realms/demo/users/{}/delete", bob.id);

    // the confirmation page changes nothing
    let (s, _, b) = send(&app, get(&url, Some(&cookie))).await;
    assert!(s == StatusCode::OK && b.contains("Delete bob?") && b.contains("1 passkey"));
    assert!(store.get_user_by_username("demo", "bob").unwrap().is_some());
    let (s, h, _) = send(&app, get(&url, None)).await;
    assert!(s == StatusCode::SEE_OTHER && h[header::LOCATION] == "/admin/ui", "needs a session");

    // refused without a valid CSRF token
    let (s, _, _) = send(&app, post(&url, &[("csrf", "wrong")], Some(&cookie))).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert!(store.get_user_by_username("demo", "bob").unwrap().is_some());

    let (_, h, _) = send(&app, post(&url, &[("csrf", &csrf)], Some(&cookie))).await;
    assert!(h[header::LOCATION].to_str().unwrap().contains("ok=user-deleted"));
    assert!(store.get_user_by_username("demo", "bob").unwrap().is_none());
    assert!(store.get_session("s").unwrap().is_none());
    assert!(matches!(store.take_refresh("r").unwrap(), RefreshTake::Unknown));
    assert!(store.list_passkeys("demo", &bob.id).unwrap().is_empty());
    assert!(store.get_user_by_username("demo", "alice").unwrap().is_some(), "other users are untouched");

    // second delete: gone
    let (_, h, _) = send(&app, post(&url, &[("csrf", &csrf)], Some(&cookie))).await;
    assert!(h[header::LOCATION].to_str().unwrap().contains("err=not-found"));
    // and the account can no longer sign in
    assert_eq!(oidc_password_login(&app, "bob", "bobs password").await, StatusCode::UNAUTHORIZED);

    let (_, _, b) = send(&app, get("/admin/ui/realms/demo/audit", Some(&cookie))).await;
    assert!(b.contains("user.delete"));
}

#[tokio::test]
async fn delete_user_via_api() {
    let (app, store) = setup();
    let alice = store.get_user_by_username("demo", "alice").unwrap().unwrap();
    let del = |id: &str, auth: Option<&str>| {
        let mut b = Request::builder().method(Method::DELETE).uri(format!("/admin/realms/demo/users/{id}"));
        if let Some(a) = auth {
            b = b.header(header::AUTHORIZATION, format!("Bearer {a}"));
        }
        b.body(Body::empty()).unwrap()
    };
    assert_eq!(send(&app, del(&alice.id, None)).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(send(&app, del(&alice.id, Some("wrong"))).await.0, StatusCode::UNAUTHORIZED);
    assert!(store.get_user_by_username("demo", "alice").unwrap().is_some());
    assert_eq!(send(&app, del("nope", Some(TOKEN))).await.0, StatusCode::NOT_FOUND);
    assert_eq!(send(&app, del(&alice.id, Some(TOKEN))).await.0, StatusCode::NO_CONTENT);
    assert!(store.get_user_by_username("demo", "alice").unwrap().is_none());
    assert_eq!(send(&app, del(&alice.id, Some(TOKEN))).await.0, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn signing_keys_can_be_rotated_from_the_console_and_the_api() {
    let (app, store) = setup();
    let (cookie, csrf) = sign_in(&app).await;

    // a first key appears when the realm first publishes its JWKS
    let (s, _, _) = send(&app, get("/realms/demo/protocol/openid-connect/certs", None)).await;
    assert_eq!(s, StatusCode::OK);
    let (_, _, b) = send(&app, get("/admin/ui/realms/demo", Some(&cookie))).await;
    assert!(b.contains("Signing keys") && b.contains("active (signs new tokens)") && b.contains("plaintext"));

    let (s, _, _) = send(&app, post("/admin/ui/realms/demo/keys/rotate", &[("csrf", "wrong")], Some(&cookie))).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert_eq!(store.list_keys("demo").unwrap().len(), 1, "refused request rotates nothing");
    let (_, h, _) = send(&app, post("/admin/ui/realms/demo/keys/rotate", &[("csrf", &csrf)], Some(&cookie))).await;
    assert!(h[header::LOCATION].to_str().unwrap().contains("ok=key-rotated"));
    let (_, _, b) = send(&app, get("/admin/ui/realms/demo", Some(&cookie))).await;
    assert!(b.contains("retired, still published until"));
    let jwks = send(&app, get("/realms/demo/protocol/openid-connect/certs", None)).await.2;
    assert_eq!(serde_json::from_str::<serde_json::Value>(&jwks).unwrap()["keys"].as_array().unwrap().len(), 2);

    // the API: auth required, unknown realm, rotate, list (no key material in the answer)
    let api = |m: Method, path: &str, tok: Option<&str>| {
        let mut b = Request::builder().method(m).uri(path);
        if let Some(t) = tok {
            b = b.header(header::AUTHORIZATION, format!("Bearer {t}"));
        }
        b.body(Body::empty()).unwrap()
    };
    assert_eq!(send(&app, api(Method::POST, "/admin/realms/demo/keys/rotate", None)).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(send(&app, api(Method::POST, "/admin/realms/nope/keys/rotate", Some(TOKEN))).await.0, StatusCode::NOT_FOUND);
    assert_eq!(send(&app, api(Method::POST, "/admin/realms/demo/keys/rotate", Some(TOKEN))).await.0, StatusCode::OK);
    let (s, _, b) = send(&app, api(Method::GET, "/admin/realms/demo/keys", Some(TOKEN))).await;
    assert_eq!(s, StatusCode::OK);
    assert!(!b.contains("PRIVATE") && !b.contains("pem"));
    let list: serde_json::Value = serde_json::from_str(&b).unwrap();
    assert_eq!(list.as_array().unwrap().len(), 3);
    assert_eq!(list.as_array().unwrap().iter().filter(|k| k["retired_at"].is_null()).count(), 1);

    let (_, _, b) = send(&app, get("/admin/ui/realms/demo/audit", Some(&cookie))).await;
    assert!(b.contains("key.rotate"));
}

// ---------------------------------------------------------------------------------------------
// social login administration
// ---------------------------------------------------------------------------------------------

fn setup_social(master: &rampart_core::keyring::MasterKey) -> (Router, Arc<rampart_store::SqliteStore>) {
    let store = Arc::new(rampart_store::SqliteStore::open(":memory:").unwrap());
    apply(store.as_ref(), &RealmSpec::from_yaml(SPEC).unwrap(), false).unwrap();
    let admin = rampart_admin::router(Arc::new(
        AdminState::new(store.clone(), TOKEN.into(), false, false)
            .with_master_key(Some(master.clone()))
            .with_issuer_base("https://id.example.com/".into()),
    ));
    (admin, store)
}

fn link(store: &rampart_store::SqliteStore, user: &str, alias: &str, subject: &str) -> String {
    let u = store.get_user_by_username("demo", user).unwrap().unwrap();
    assert!(store
        .link_identity(&rampart_core::model::FederatedIdentity {
            realm: "demo".into(),
            alias: alias.into(),
            subject: subject.into(),
            user_id: u.id.clone(),
            email: None,
            created_at: 1,
            last_login: None,
        })
        .unwrap());
    u.id
}

#[tokio::test]
async fn identity_providers_are_planned_sealed_listed_and_unlinkable() {
    let m = rampart_core::keyring::MasterKey::from_base64(&rampart_core::keyring::MasterKey::generate()).unwrap();
    let (app, store) = setup_social(&m);
    let (cookie, csrf) = sign_in(&app).await;

    let (_, _, b) = send(&app, get("/admin/ui/realms/demo/spec", Some(&cookie))).await;
    let yaml = between(&b, "aria-label=\"Realm spec\">", "</textarea>").replace("&quot;", "\"").replace("&#39;", "'");
    let edited = format!(
        "{yaml}\nidentity_providers:\n- alias: google\n  kind: google\n  client_id: g-client\n  client_secret: g-secret\n  auto_create: true\n"
    );

    // preview writes nothing
    let (s, _, b) = send(&app, post("/admin/ui/realms/demo/spec", &[("csrf", &csrf), ("action", "plan"), ("yaml", &edited)], Some(&cookie))).await;
    assert!(s == StatusCode::OK && b.contains("+ identity_provider google"), "{b}");
    assert!(store.get_idp("demo", "google").unwrap().is_none());

    // apply seals the secret with the master key and never shows it again
    let (_, _, b) = send(&app, post("/admin/ui/realms/demo/spec", &[("csrf", &csrf), ("action", "apply"), ("yaml", &edited)], Some(&cookie))).await;
    assert!(b.contains("Applied.") && !b.contains("g-secret"), "{b}");
    let stored = store.get_idp("demo", "google").unwrap().unwrap();
    assert!(stored.client_secret.starts_with("enc:v1:") && !stored.client_secret.contains("g-secret"));
    assert_eq!(rampart_core::keyring::open(Some(&m), &rampart_core::keyring::idp_aad("demo", "google"), &stored.client_secret).unwrap(), "g-secret");
    let (_, _, b) = send(&app, get("/admin/ui/realms/demo/spec", Some(&cookie))).await;
    assert!(b.contains("alias: google") && !b.contains("g-secret") && !b.contains("client_secret"), "export must omit the secret");

    // the realm page tells the admin which redirect URI to register at the provider
    let (_, _, b) = send(&app, get("/admin/ui/realms/demo", Some(&cookie))).await;
    assert!(b.contains("Social login") && b.contains("https://id.example.com/realms/demo/broker/google/callback") && b.contains("encrypted"), "{b}");

    // omitting the secret keeps it; changing it replaces it
    let keep = edited.replace("  client_secret: g-secret\n", "");
    let (_, _, b) = send(&app, post("/admin/ui/realms/demo/spec", &[("csrf", &csrf), ("action", "plan"), ("yaml", &keep)], Some(&cookie))).await;
    assert!(b.contains("= identity_provider google"), "{b}");
    let (_, _, b) = send(
        &app,
        post("/admin/ui/realms/demo/spec", &[("csrf", &csrf), ("action", "plan"), ("yaml", &edited.replace("g-secret", "rotated"))], Some(&cookie)),
    )
    .await;
    assert!(b.contains("~ identity_provider google") && b.contains("client_secret"), "{b}");

    // dropping the provider from the file keeps it (apply never deletes)
    let (_, _, b) = send(&app, post("/admin/ui/realms/demo/spec", &[("csrf", &csrf), ("action", "plan"), ("yaml", &yaml)], Some(&cookie))).await;
    assert!(b.contains("identity provider google") && b.contains("kept"), "{b}");

    // unlink from the console
    link(&store, "alice", "google", "g-1");
    let (_, _, b) = send(&app, get("/admin/ui/realms/demo", Some(&cookie))).await;
    assert!(b.contains("Linked sign-ins") && b.contains("unlink"));
    let alice = store.get_user_by_username("demo", "alice").unwrap().unwrap();
    let url = format!("/admin/ui/realms/demo/users/{}/unlink/google", alice.id);
    assert_eq!(send(&app, post(&url, &[("csrf", "wrong")], Some(&cookie))).await.0, StatusCode::FORBIDDEN);
    assert!(store.find_identity("demo", "google", "g-1").unwrap().is_some());
    let (_, h, _) = send(&app, post(&url, &[("csrf", &csrf)], Some(&cookie))).await;
    assert!(h[header::LOCATION].to_str().unwrap().contains("ok=identity-unlinked"));
    assert!(store.find_identity("demo", "google", "g-1").unwrap().is_none());
    let (_, h, _) = send(&app, post(&url, &[("csrf", &csrf)], Some(&cookie))).await;
    assert!(h[header::LOCATION].to_str().unwrap().contains("err=not-found"));
    let (_, _, b) = send(&app, get("/admin/ui/realms/demo/audit", Some(&cookie))).await;
    assert!(b.contains("user.unlink"));

    // deleting a user takes their links with them
    let bob_id = link(&store, "bob", "google", "g-2");
    let (_, h, _) = send(&app, post(&format!("/admin/ui/realms/demo/users/{bob_id}/delete"), &[("csrf", &csrf)], Some(&cookie))).await;
    assert!(h[header::LOCATION].to_str().unwrap().contains("ok=user-deleted"));
    assert!(store.find_identity("demo", "google", "g-2").unwrap().is_none());
    assert!(store.list_identities("demo", &bob_id).unwrap().is_empty());
}

#[tokio::test]
async fn identity_provider_validation_lists_every_problem() {
    let m = rampart_core::keyring::MasterKey::from_base64(&rampart_core::keyring::MasterKey::generate()).unwrap();
    let (app, store) = setup_social(&m);
    let (cookie, csrf) = sign_in(&app).await;
    let bad = "realm: demo
identity_providers:
- {alias: BAD ALIAS, kind: google, client_id: x, client_secret: s}
- {alias: a1, kind: github, client_id: x, client_secret: s}
- {alias: a2, kind: google, client_id: x, client_secret: s, issuer: 'https://x.test'}
- {alias: a3, kind: oidc, client_id: x, client_secret: s, issuer: 'http://insecure.test'}
- {alias: a4, kind: microsoft, client_id: x, client_secret: s, allowed_domains: [example.com]}
- {alias: a5, kind: microsoft, client_id: x, client_secret: s, tenant: not-a-guid}
- {alias: a7, kind: google, client_id: x, client_secret: s, allowed_domains: ['Example.COM']}
- {alias: a8, kind: google, client_id: '', client_secret: s}
- {alias: a9, kind: google, client_id: x, client_secret: s}
- {alias: a9, kind: google, client_id: x, client_secret: s}
";
    let (s, _, b) = send(&app, post("/admin/ui/realms/demo/spec", &[("csrf", &csrf), ("action", "apply"), ("yaml", bad)], Some(&cookie))).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
    for needle in [
        "alias must be",
        "is not supported (use google, microsoft or oidc)",
        "takes no issuer or tenant",
        "https issuer URL",
        "allowed_domains is not supported for microsoft",
        "tenant must be common",
        "must be a lowercase domain",
        "client_id is required",
        "defined twice",
    ] {
        assert!(b.contains(needle), "missing `{needle}` in:\n{b}");
    }
    assert!(store.list_idps("demo").unwrap().is_empty());

    // a new provider needs its secret
    let (s, _, b) = send(
        &app,
        post(
            "/admin/ui/realms/demo/spec",
            &[("csrf", &csrf), ("action", "apply"), ("yaml", "realm: demo\nidentity_providers:\n- {alias: g, kind: google, client_id: x}\n")],
            Some(&cookie),
        ),
    )
    .await;
    assert!(s == StatusCode::UNPROCESSABLE_ENTITY && b.contains("client_secret is required"), "{b}");
    assert!(store.list_idps("demo").unwrap().is_empty());
}
