//! Server-rendered admin console. No JavaScript: every action is a plain form POST protected by a
//! session cookie (HttpOnly, SameSite=Strict) *and* a per-session CSRF token.
use crate::{AdminState, ClientIp, Shared};
use axum::{
    extract::{Path, Query, State},
    http::{header, HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Extension, Form, Router,
};
use rampart_core::{
    audit, crypto, csrf as csrf_tokens, keyring,
    model::*,
    spec::{self, Action, Change, RealmSpec, SpecError},
};
use rampart_web::{esc, page, page_wide, ymdhms};
use serde::Deserialize;
use std::collections::HashSet;

const COOKIE: &str = "rampart_admin";
const TTL_SECS: i64 = 3600;
const LOGIN_MAX_FAILS: u32 = 10;
const PREAUTH_COOKIE: &str = "rampart_admin_preauth";
const MIN_PASSWORD: usize = 8;

pub(crate) struct UiSession {
    expires_at: i64,
    csrf: String,
}

impl AdminState {
    fn new_session(&self) -> (String, String) {
        let (sid, csrf) = (crypto::random_token(32), crypto::random_token(24));
        let now = crypto::now();
        let mut m = self.sessions.lock().unwrap_or_else(|p| p.into_inner());
        if m.len() > 1000 {
            m.retain(|_, s| s.expires_at > now);
        }
        m.insert(crypto::sha256_b64(&sid), UiSession { expires_at: now + TTL_SECS, csrf: csrf.clone() });
        (sid, csrf)
    }

    fn sid_of(h: &HeaderMap) -> Option<String> {
        h.get(header::COOKIE)?
            .to_str()
            .ok()?
            .split(';')
            .filter_map(|c| c.trim().split_once('='))
            .find(|(k, _)| *k == COOKIE)
            .map(|(_, v)| crypto::sha256_b64(v))
    }

    /// CSRF token of the live session behind this request, if any.
    fn session_csrf(&self, h: &HeaderMap) -> Option<String> {
        let key = Self::sid_of(h)?;
        let m = self.sessions.lock().unwrap_or_else(|p| p.into_inner());
        m.get(&key).filter(|s| s.expires_at > crypto::now()).map(|s| s.csrf.clone())
    }

    fn end_session(&self, h: &HeaderMap) {
        if let Some(key) = Self::sid_of(h) {
            self.sessions.lock().unwrap_or_else(|p| p.into_inner()).remove(&key);
        }
    }

    fn cookie(&self, value: &str, max_age: i64) -> String {
        format!("{COOKIE}={value}; Path=/admin; HttpOnly; SameSite=Strict; Max-Age={max_age}{}", if self.secure_cookies { "; Secure" } else { "" })
    }
}

pub(crate) fn routes() -> Router<Shared> {
    Router::new()
        .route("/admin/ui", get(index))
        .route("/admin/ui/login", post(login))
        .route("/admin/ui/logout", post(logout))
        .route("/admin/ui/audit", get(audit_all))
        .route("/admin/ui/realms", post(create_realm))
        .route("/admin/ui/realms/:realm", get(realm_page))
        .route("/admin/ui/realms/:realm/spec", get(spec_page).post(spec_post))
        .route("/admin/ui/realms/:realm/audit", get(audit_realm))
        .route("/admin/ui/realms/:realm/users", post(user_create))
        .route("/admin/ui/realms/:realm/users/:id/toggle", post(user_toggle))
        .route("/admin/ui/realms/:realm/users/:id/password", post(user_password))
        .route("/admin/ui/realms/:realm/users/:id/revoke", post(user_revoke))
        .route("/admin/ui/realms/:realm/users/:id/totp-reset", post(user_totp_reset))
        .route("/admin/ui/realms/:realm/users/:id/unlink/:alias", post(user_unlink))
        .route("/admin/ui/realms/:realm/users/:id/delete", get(user_delete_page).post(user_delete))
        .route("/admin/ui/realms/:realm/clients/:cid/rotate", post(client_rotate))
        .route("/admin/ui/realms/:realm/keys/rotate", post(key_rotate))
}

// ------------------------------------------------------------------ plumbing

fn html(status: StatusCode, body: String) -> Response {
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
    let csp = format!("default-src 'none'; style-src '{}'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'", rampart_web::STYLE_CSP_HASH);
    r.headers_mut().insert(header::CONTENT_SECURITY_POLICY, csp.parse().expect("valid CSP"));
    r
}

fn redirect(to: &str) -> Response {
    (StatusCode::SEE_OTHER, [(header::LOCATION, to.to_string()), (header::CACHE_CONTROL, "no-store".to_string())]).into_response()
}

fn internal<E: std::fmt::Display>(e: E) -> Response {
    tracing::error!("admin ui: {e}");
    html(StatusCode::INTERNAL_SERVER_ERROR, page("Error", "<h1>Something went wrong</h1><p class=\"sub\">See the server log.</p>"))
}

fn not_found(what: &str) -> Response {
    html(
        StatusCode::NOT_FOUND,
        page_wide("Not found", &format!("<h1>Not found</h1><p class=\"sub\">{}</p><p><a href=\"/admin/ui\">Back to realms</a></p>", esc(what))),
    )
}

/// Session gate for GET pages: unauthenticated visitors are sent to the sign-in page.
fn csrf_of(st: &AdminState, h: &HeaderMap) -> Result<String, Response> {
    st.session_csrf(h).ok_or_else(|| redirect("/admin/ui"))
}

/// Session + CSRF gate for every state-changing POST.
fn check(st: &AdminState, h: &HeaderMap, form_csrf: &str) -> Result<String, Response> {
    let csrf = csrf_of(st, h)?;
    if crypto::ct_eq(&csrf, form_csrf) {
        Ok(csrf)
    } else {
        Err(html(
            StatusCode::FORBIDDEN,
            page(
                "Refused",
                "<h1>Request refused</h1><p class=\"sub\">The form token is missing or stale. Go back, reload the page and try again.</p>",
            ),
        ))
    }
}

fn realm_or_404(st: &AdminState, name: &str) -> Result<Realm, Response> {
    match st.store.get_realm(name) {
        Ok(Some(r)) => Ok(r),
        Ok(None) => Err(not_found("This realm does not exist.")),
        Err(e) => Err(internal(e)),
    }
}

fn cookie_named<'a>(h: &'a HeaderMap, name: &str) -> Option<&'a str> {
    h.get(header::COOKIE)?.to_str().ok()?.split(';').filter_map(|c| c.trim().split_once('=')).find(|(k, _)| *k == name).map(|(_, v)| v)
}

fn issue_login_csrf(st: &AdminState, h: &HeaderMap) -> (String, Option<String>) {
    let i = csrf_tokens::issue(&st.csrf_secret, cookie_named(h, PREAUTH_COOKIE), "admin-login", "admin", "", TTL_SECS);
    let set = i.new_cookie.then(|| {
        format!(
            "{PREAUTH_COOKIE}={}; Path=/admin; HttpOnly; SameSite=Strict; Max-Age={TTL_SECS}{}",
            i.cookie,
            if st.secure_cookies { "; Secure" } else { "" }
        )
    });
    (i.token, set)
}

fn verify_login_csrf(st: &AdminState, h: &HeaderMap, token: Option<&str>) -> bool {
    let Some(token) = token else { return false };
    csrf_tokens::verify(&st.csrf_secret, cookie_named(h, PREAUTH_COOKIE), "admin-login", "admin", "", token)
}

fn attach_cookie(r: &mut Response, set: Option<&str>) {
    if let Some(c) = set {
        if let Ok(v) = c.parse() {
            r.headers_mut().append(header::SET_COOKIE, v);
        }
    }
}

fn preauth_refused() -> Response {
    html(
        StatusCode::FORBIDDEN,
        page(
            "Refused",
            r#"<h1>Request refused</h1><p class="sub">The sign-in form is missing, stale or expired. Reload the page and try again.</p>"#,
        ),
    )
}

fn layout(csrf: &str, title: &str, inner: &str) -> String {
    page_wide(
        title,
        &format!(
            "<header class=\"bar\"><strong>Rampart admin</strong><a href=\"/admin/ui\">Realms</a><a href=\"/admin/ui/audit\">Audit log</a>\
<form class=\"inline\" method=\"post\" action=\"/admin/ui/logout\"><input type=\"hidden\" name=\"csrf\" value=\"{}\"><button class=\"link\" type=\"submit\">Sign out</button></form></header>{inner}",
            esc(csrf)
        ),
    )
}

fn hidden(csrf: &str) -> String {
    format!("<input type=\"hidden\" name=\"csrf\" value=\"{}\">", esc(csrf))
}

#[derive(Deserialize, Default)]
struct Flash {
    ok: Option<String>,
    err: Option<String>,
}

fn flash(q: &Flash) -> String {
    let ok = match q.ok.as_deref() {
        Some("user-created") => Some("User created."),
        Some("user-enabled") => Some("User enabled."),
        Some("user-disabled") => Some("User disabled and signed out everywhere."),
        Some("password-set") => Some("Password changed; the user was signed out everywhere."),
        Some("grants-revoked") => Some("All sessions and tokens of the user were revoked."),
        Some("totp-reset") => Some("Authenticator and recovery codes reset; the user was signed out everywhere."),
        Some("user-deleted") => Some("User deleted."),
        Some("identity-unlinked") => Some("Social sign-in unlinked from the account."),
        Some("key-rotated") => Some("Signing key rotated. The previous key stays published until the tokens it signed have expired."),
        Some("realm-created") => Some("Realm created."),
        _ => None,
    };
    let err = match q.err.as_deref() {
        Some("exists") => Some("That name is already taken."),
        Some("bad-name") => Some("Use 1-64 characters without spaces."),
        Some("bad-realm") => Some("Realm names use only a-z, 0-9, '-' and '_' (max 64)."),
        Some("short-password") => Some("Passwords need at least 8 characters."),
        Some("not-found") => Some("That item no longer exists."),
        _ => None,
    };
    let mut s = String::new();
    if let Some(m) = ok {
        s.push_str(&format!("<div class=\"ok\" role=\"status\">{m}</div>"));
    }
    if let Some(m) = err {
        s.push_str(&format!("<div class=\"err\" role=\"alert\">{m}</div>"));
    }
    s
}

fn tabs(realm: &str, active: &str) -> String {
    let r = esc(realm);
    let t = |id: &str, label: &str, href: String| {
        if id == active {
            format!("<strong>{label}</strong>")
        } else {
            format!("<a href=\"{href}\">{label}</a>")
        }
    };
    format!(
        "<p>{} · {} · {}</p>",
        t("overview", "Overview", format!("/admin/ui/realms/{r}")),
        t("spec", "Spec (plan &amp; apply)", format!("/admin/ui/realms/{r}/spec")),
        t("audit", "Audit log", format!("/admin/ui/realms/{r}/audit"))
    )
}

// ------------------------------------------------------------------ sign-in

fn login_page(error: Option<&str>, csrf: &str) -> String {
    let e = error.map(|m| format!(r#"<div class="err" role="alert">{}</div>"#, esc(m))).unwrap_or_default();
    page(
        "Admin sign-in",
        &format!(
            r#"<h1>Rampart admin</h1><p class="sub">Sign in with the admin token.</p>{e}<form method="post" action="/admin/ui/login"><input type="hidden" name="csrf" value="{}"><label for="t">Admin token</label><input id="t" name="token" type="password" autocomplete="off" required autofocus><button type="submit">Sign in</button></form>"#,
            esc(csrf)
        ),
    )
}

fn login_response(st: &AdminState, h: &HeaderMap, error: Option<&str>, status: StatusCode) -> Response {
    let (csrf, set) = issue_login_csrf(st, h);
    let mut r = html(status, login_page(error, &csrf));
    attach_cookie(&mut r, set.as_deref());
    r
}

#[derive(Deserialize)]
struct LoginForm {
    token: String,
    csrf: Option<String>,
}

async fn login(State(st): State<Shared>, headers: HeaderMap, Extension(ip): Extension<ClientIp>, Form(f): Form<LoginForm>) -> Response {
    if !verify_login_csrf(&st, &headers, f.csrf.as_deref()) {
        return preauth_refused();
    }
    let now = crypto::now();
    let key = format!("admin:ip:{}", ip.0);
    if let Some(secs) = st.limiter.blocked(&key, LOGIN_MAX_FAILS, now) {
        let mins = (secs + 59) / 60;
        return login_response(
            &st,
            &headers,
            Some(&format!("Too many failed attempts. Try again in {mins} minute(s).")),
            StatusCode::TOO_MANY_REQUESTS,
        );
    }
    if !st.token.is_empty() && crypto::ct_eq(f.token.trim(), &st.token) {
        st.limiter.clear(&key);
        let (sid, _) = st.new_session();
        audit::log(st.store.as_ref(), None, "admin", "admin.login", &format!("ip={}", ip.0));
        let mut r = redirect("/admin/ui");
        if let Ok(hv) = st.cookie(&sid, TTL_SECS).parse() {
            r.headers_mut().append(header::SET_COOKIE, hv);
        }
        r
    } else {
        st.limiter.fail(&key, now);
        audit::log(st.store.as_ref(), None, "admin", "admin.login_failure", &format!("ip={}", ip.0));
        login_response(&st, &headers, Some("That token is not valid."), StatusCode::UNAUTHORIZED)
    }
}

#[derive(Deserialize)]
struct CsrfForm {
    csrf: String,
}

async fn logout(State(st): State<Shared>, headers: HeaderMap, Form(f): Form<CsrfForm>) -> Response {
    if let Err(r) = check(&st, &headers, &f.csrf) {
        return r;
    }
    st.end_session(&headers);
    let mut r = redirect("/admin/ui");
    if let Ok(hv) = st.cookie("", 0).parse() {
        r.headers_mut().append(header::SET_COOKIE, hv);
    }
    r
}

// ------------------------------------------------------------------ dashboard

async fn index(State(st): State<Shared>, headers: HeaderMap, Query(q): Query<Flash>) -> Response {
    let Some(csrf) = st.session_csrf(&headers) else {
        return login_response(&st, &headers, None, StatusCode::OK);
    };
    let realms = match st.store.list_realms() {
        Ok(r) => r,
        Err(e) => return internal(e),
    };
    let mut rows = String::new();
    for r in &realms {
        let (nc, nu) = (st.store.list_clients(&r.name).map(|v| v.len()).unwrap_or(0), st.store.list_users(&r.name).map(|v| v.len()).unwrap_or(0));
        rows.push_str(&format!(
            "<tr><td><a href=\"/admin/ui/realms/{n}\">{n}</a></td><td>{}</td><td>{nc}</td><td>{nu}</td></tr>",
            esc(&r.display_name),
            n = esc(&r.name)
        ));
    }
    let table = if realms.is_empty() {
        "<p class=\"sub\">No realms yet. Create the first one below, or run <code>rampart apply</code>.</p>".to_string()
    } else {
        format!("<table><tr><th>Realm</th><th>Display name</th><th>Clients</th><th>Users</th></tr>{rows}</table>")
    };
    html(
        StatusCode::OK,
        layout(
            &csrf,
            "Realms",
            &format!(
                "<h1>Realms</h1>{}{table}<h2>New realm</h2><form method=\"post\" action=\"/admin/ui/realms\">{}<div class=\"row\">\
<div><label for=\"rn\">Name</label><input id=\"rn\" name=\"name\" placeholder=\"acme\" required></div>\
<div><label for=\"rd\">Display name</label><input id=\"rd\" name=\"display_name\" placeholder=\"Acme Corp\"></div>\
<button type=\"submit\">Create</button></div></form>",
                flash(&q),
                hidden(&csrf)
            ),
        ),
    )
}

#[derive(Deserialize)]
struct NewRealm {
    csrf: String,
    name: String,
    #[serde(default)]
    display_name: String,
}

async fn create_realm(State(st): State<Shared>, headers: HeaderMap, Form(f): Form<NewRealm>) -> Response {
    if let Err(r) = check(&st, &headers, &f.csrf) {
        return r;
    }
    let name = f.name.trim().to_string();
    let disp = Some(f.display_name.trim().to_string()).filter(|d| !d.is_empty());
    let spec = RealmSpec::new(&name, disp);
    if spec.validate().is_err() {
        return redirect("/admin/ui?err=bad-realm");
    }
    match st.store.get_realm(&name) {
        Ok(Some(_)) => return redirect("/admin/ui?err=exists"),
        Ok(None) => {}
        Err(e) => return internal(e),
    }
    if let Err(e) = spec::apply(st.store.as_ref(), &spec, false) {
        return internal(e);
    }
    audit::log(st.store.as_ref(), Some(&name), "admin", "realm.create", "");
    redirect(&format!("/admin/ui/realms/{name}?ok=realm-created"))
}

// ------------------------------------------------------------------ realm overview

async fn realm_page(State(st): State<Shared>, Path(realm): Path<String>, headers: HeaderMap, Query(q): Query<Flash>) -> Response {
    let csrf = match csrf_of(&st, &headers) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let rl = match realm_or_404(&st, &realm) {
        Ok(r) => r,
        Err(r) => return r,
    };
    let (clients, users) = match (st.store.list_clients(&realm), st.store.list_users(&realm)) {
        (Ok(c), Ok(u)) => (c, u),
        (Err(e), _) | (_, Err(e)) => return internal(e),
    };
    let r = esc(&realm);
    let mut crow = String::new();
    for c in &clients {
        let uris = if c.redirect_uris.is_empty() {
            "<small>none</small>".to_string()
        } else {
            c.redirect_uris.iter().map(|u| esc(u)).collect::<Vec<_>>().join("<br>")
        };
        let action = if c.public {
            "<small>no secret</small>".to_string()
        } else {
            format!(
                "<form class=\"inline\" method=\"post\" action=\"/admin/ui/realms/{r}/clients/{}/rotate\">{}<button class=\"sm secondary\" type=\"submit\">Rotate secret</button></form>",
                esc(&c.client_id),
                hidden(&csrf)
            )
        };
        crow.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td>{uris}</td><td>{action}</td></tr>",
            esc(&c.client_id),
            if c.public { "public" } else { "confidential" }
        ));
    }
    let ctable = if clients.is_empty() {
        "<p class=\"sub\">No clients. Add them in the Spec tab.</p>".to_string()
    } else {
        format!("<table><tr><th>Client</th><th>Type</th><th>Redirect URIs</th><th></th></tr>{crow}</table>")
    };
    let mut urow = String::new();
    for u in users.iter().take(200) {
        let keys = st.store.list_passkeys(&realm, &u.id).map(|k| k.len()).unwrap_or(0);
        let totp = st.store.get_totp(&realm, &u.id).unwrap_or(None);
        let base = format!("/admin/ui/realms/{r}/users/{}", esc(&u.id));
        let linked: String = st
            .store
            .list_identities(&realm, &u.id)
            .unwrap_or_default()
            .iter()
            .map(|f| {
                format!(
                    "<form class=\"inline\" method=\"post\" action=\"{base}/unlink/{a}\">{}{a} <button class=\"link\" type=\"submit\" title=\"Unlink\">unlink</button></form>",
                    hidden(&csrf),
                    a = esc(&f.alias)
                )
            })
            .collect::<Vec<_>>()
            .join("<br>");
        let totp_cell = match &totp {
            Some(t) => format!(
                "<span class=\"pill on\">enabled</span><br><small>{} recovery code{}</small><form class=\"inline\" method=\"post\" action=\"{base}/totp-reset\">{}<button class=\"link\" type=\"submit\">reset</button></form>",
                t.recovery_count,
                if t.recovery_count == 1 { "" } else { "s" },
                hidden(&csrf)
            ),
            None => "<small>not enrolled</small>".to_string(),
        };
        urow.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td><span class=\"pill {}\">{}</span></td><td>{keys}</td><td>{totp_cell}</td><td>{linked}</td><td>\
<form class=\"inline\" method=\"post\" action=\"{base}/toggle\">{c}<button class=\"sm secondary\" type=\"submit\">{}</button></form> \
<form class=\"inline\" method=\"post\" action=\"{base}/revoke\">{c}<button class=\"sm secondary\" type=\"submit\">Sign out everywhere</button></form> \
<a href=\"{base}/delete\">Delete…</a>\
<form method=\"post\" action=\"{base}/password\" class=\"mt04\">{c}<div class=\"row\"><input name=\"password\" type=\"password\" placeholder=\"New password\" autocomplete=\"new-password\" minlength=\"8\" required><button class=\"sm\" type=\"submit\">Set</button></div></form></td></tr>",
            esc(&u.username),
            esc(u.email.as_deref().unwrap_or("")),
            if u.enabled { "on" } else { "off" },
            if u.enabled { "enabled" } else { "disabled" },
            if u.enabled { "Disable" } else { "Enable" },
            c = hidden(&csrf)
        ));
    }
    let utable = if users.is_empty() {
        "<p class=\"sub\">No users yet.</p>".to_string()
    } else {
        format!(
            "<table><tr><th>User</th><th>Email</th><th>Status</th><th>Passkeys</th><th>TOTP</th><th>Linked sign-ins</th><th>Actions</th></tr>{urow}</table>{}",
            if users.len() > 200 { format!("<p class=\"sub\">Showing 200 of {} users.</p>", users.len()) } else { String::new() }
        )
    };
    let inner = format!(
        "<h1>{}</h1><p class=\"sub\">{r} · <a href=\"/realms/{r}/.well-known/openid-configuration\">OIDC discovery</a> · access token {}s · refresh token {}s{}</p>{}{}\
<h2>Clients</h2>{ctable}<h2>Users</h2>{utable}<h2>Add user</h2>\
<form method=\"post\" action=\"/admin/ui/realms/{r}/users\">{}<div class=\"row\">\
<div><label for=\"nu\">Username</label><input id=\"nu\" name=\"username\" required autocapitalize=\"none\"></div>\
<div><label for=\"ne\">Email</label><input id=\"ne\" name=\"email\" type=\"email\"></div>\
<div><label for=\"np\">Password (optional)</label><input id=\"np\" name=\"password\" type=\"password\" autocomplete=\"new-password\"></div>\
<button type=\"submit\">Add</button></div></form>",
        esc(&rl.display_name),
        rl.access_token_ttl_secs,
        rl.refresh_token_ttl_secs,
        if rl.require_totp { " · TOTP required for password logins" } else { "" },
        tabs(&realm, "overview"),
        flash(&q),
        hidden(&csrf)
    );
    let inner = format!("{inner}{}{}", idp_section(&st, &rl, &realm), keys_section(&st, &rl, &csrf));
    html(StatusCode::OK, layout(&csrf, &rl.display_name, &inner))
}

fn idp_section(st: &AdminState, rl: &Realm, realm: &str) -> String {
    let idps = st.store.list_idps(realm).unwrap_or_default();
    if idps.is_empty() {
        return "<h2>Social login</h2><p class=\"sub\">No identity providers. Add Google or Microsoft under <code>identity_providers</code> in the Spec tab.</p>".to_string();
    }
    let _ = rl;
    let mut rows = String::new();
    for i in &idps {
        let what = match i.kind.as_str() {
            "microsoft" => format!("microsoft ({})", esc(i.tenant.as_deref().unwrap_or("common"))),
            "oidc" => format!("oidc ({})", esc(i.issuer.as_deref().unwrap_or(""))),
            k => esc(k),
        };
        rows.push_str(&format!(
            "<tr><td>{}</td><td>{what}</td><td>{}</td><td>{}</td><td>{}</td><td><code>{}/realms/{}/broker/{}/callback</code></td></tr>",
            esc(&i.alias),
            esc(&i.client_id),
            if i.auto_create { "creates accounts" } else { "existing accounts only" },
            if keyring::is_sealed(&i.client_secret) { "encrypted" } else { "<span class=\"pill off\">plaintext</span>" },
            esc(st.issuer_base.trim_end_matches('/')),
            esc(realm),
            esc(&i.alias)
        ));
    }
    format!("<h2>Social login</h2><table><tr><th>Alias</th><th>Provider</th><th>Client ID</th><th>On first sign-in</th><th>Secret at rest</th><th>Redirect URI to register at the provider</th></tr>{rows}</table>")
}

fn keys_section(st: &AdminState, rl: &Realm, csrf: &str) -> String {
    let keys = st.store.list_keys(&rl.name).unwrap_or_default();
    let (now, grace) = (crypto::now(), rl.access_token_ttl_secs + 300);
    let mut rows = String::new();
    for k in &keys {
        let status = match k.retired_at {
            None => "active (signs new tokens)".to_string(),
            Some(t) if now < t + grace => {
                format!("retired, still published until {} UTC", ymdhms(t + grace))
            }
            Some(_) => "retired, no longer published".to_string(),
        };
        rows.push_str(&format!(
            "<tr><td>#{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            k.id,
            ymdhms(k.created_at),
            esc(&status),
            if keyring::is_sealed(&k.pem) { "encrypted" } else { "<span class=\"pill off\">plaintext</span>" }
        ));
    }
    let table = if keys.is_empty() {
        "<p class=\"sub\">No key yet: one is created the first time the realm signs a token.</p>".to_string()
    } else {
        format!("<table><tr><th>Key</th><th>Created (UTC)</th><th>Status</th><th>At rest</th></tr>{rows}</table>")
    };
    format!(
        "<h2>Signing keys</h2>{table}<form method=\"post\" action=\"/admin/ui/realms/{}/keys/rotate\" class=\"mt075\">{}<button class=\"sm secondary\" type=\"submit\">Rotate signing key</button></form>",
        esc(&rl.name),
        hidden(csrf)
    )
}

// ------------------------------------------------------------------ user actions

fn back(realm: &str, flag: &str) -> Response {
    redirect(&format!("/admin/ui/realms/{realm}?{flag}"))
}

#[derive(Deserialize)]
struct NewUser {
    csrf: String,
    username: String,
    #[serde(default)]
    email: String,
    #[serde(default)]
    password: String,
}

async fn user_create(State(st): State<Shared>, Path(realm): Path<String>, headers: HeaderMap, Form(f): Form<NewUser>) -> Response {
    if let Err(r) = check(&st, &headers, &f.csrf) {
        return r;
    }
    if let Err(r) = realm_or_404(&st, &realm) {
        return r;
    }
    let username = f.username.trim().to_string();
    if username.is_empty() || username.chars().count() > 64 || username.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return back(&realm, "err=bad-name");
    }
    if !f.password.is_empty() && f.password.chars().count() < MIN_PASSWORD {
        return back(&realm, "err=short-password");
    }
    match st.store.get_user_by_username(&realm, &username) {
        Ok(Some(_)) => return back(&realm, "err=exists"),
        Ok(None) => {}
        Err(e) => return internal(e),
    }
    let password_hash = if f.password.is_empty() {
        None
    } else {
        let p = f.password.clone();
        match tokio::task::spawn_blocking(move || crypto::hash_password(&p)).await {
            Ok(h) => Some(h),
            Err(e) => return internal(e),
        }
    };
    let u = User {
        id: crypto::random_token(16),
        realm: realm.clone(),
        username: username.clone(),
        email: Some(f.email.trim().to_string()).filter(|e| !e.is_empty()),
        password_hash,
        enabled: true,
    };
    if let Err(e) = st.store.upsert_user(&u) {
        return internal(e);
    }
    audit::log(st.store.as_ref(), Some(&realm), "admin", "user.create", &username);
    back(&realm, "ok=user-created")
}

fn load_user(st: &AdminState, realm: &str, id: &str) -> Result<User, Response> {
    match st.store.get_user_by_id(realm, id) {
        Ok(Some(u)) => Ok(u),
        Ok(None) => Err(back(realm, "err=not-found")),
        Err(e) => Err(internal(e)),
    }
}

async fn user_toggle(State(st): State<Shared>, Path((realm, id)): Path<(String, String)>, headers: HeaderMap, Form(f): Form<CsrfForm>) -> Response {
    if let Err(r) = check(&st, &headers, &f.csrf) {
        return r;
    }
    let mut u = match load_user(&st, &realm, &id) {
        Ok(u) => u,
        Err(r) => return r,
    };
    u.enabled = !u.enabled;
    if let Err(e) = st.store.upsert_user(&u) {
        return internal(e);
    }
    if !u.enabled {
        if let Err(e) = st.store.revoke_user_grants(&realm, &u.id) {
            return internal(e);
        }
    }
    audit::log(st.store.as_ref(), Some(&realm), "admin", if u.enabled { "user.enable" } else { "user.disable" }, &u.username);
    back(&realm, if u.enabled { "ok=user-enabled" } else { "ok=user-disabled" })
}

#[derive(Deserialize)]
struct PasswordForm {
    csrf: String,
    password: String,
}

async fn user_password(
    State(st): State<Shared>,
    Path((realm, id)): Path<(String, String)>,
    headers: HeaderMap,
    Form(f): Form<PasswordForm>,
) -> Response {
    if let Err(r) = check(&st, &headers, &f.csrf) {
        return r;
    }
    let mut u = match load_user(&st, &realm, &id) {
        Ok(u) => u,
        Err(r) => return r,
    };
    if f.password.chars().count() < MIN_PASSWORD {
        return back(&realm, "err=short-password");
    }
    let p = f.password.clone();
    u.password_hash = match tokio::task::spawn_blocking(move || crypto::hash_password(&p)).await {
        Ok(h) => Some(h),
        Err(e) => return internal(e),
    };
    if let Err(e) = st.store.upsert_user(&u).and_then(|_| st.store.revoke_user_grants(&realm, &u.id)) {
        return internal(e);
    }
    audit::log(st.store.as_ref(), Some(&realm), "admin", "user.password_reset", &u.username);
    back(&realm, "ok=password-set")
}

async fn user_unlink(
    State(st): State<Shared>,
    Path((realm, id, alias)): Path<(String, String, String)>,
    headers: HeaderMap,
    Form(f): Form<CsrfForm>,
) -> Response {
    if let Err(r) = check(&st, &headers, &f.csrf) {
        return r;
    }
    let u = match load_user(&st, &realm, &id) {
        Ok(u) => u,
        Err(r) => return r,
    };
    match st.store.unlink_identity(&realm, &u.id, &alias) {
        Ok(true) => {
            audit::log(st.store.as_ref(), Some(&realm), "admin", "user.unlink", &format!("{}: {alias}", u.username));
            back(&realm, "ok=identity-unlinked")
        }
        Ok(false) => back(&realm, "err=not-found"),
        Err(e) => internal(e),
    }
}

async fn user_totp_reset(
    State(st): State<Shared>,
    Path((realm, id)): Path<(String, String)>,
    headers: HeaderMap,
    Form(f): Form<CsrfForm>,
) -> Response {
    if let Err(r) = check(&st, &headers, &f.csrf) {
        return r;
    }
    let u = match load_user(&st, &realm, &id) {
        Ok(u) => u,
        Err(r) => return r,
    };
    match st.store.delete_totp(&realm, &u.id) {
        Ok(true) => {}
        Ok(false) => return back(&realm, "err=not-found"),
        Err(e) => return internal(e),
    }
    if let Err(e) = st.store.revoke_user_grants(&realm, &u.id) {
        return internal(e);
    }
    audit::log(st.store.as_ref(), Some(&realm), "admin", "user.totp_reset", &u.username);
    back(&realm, "ok=totp-reset")
}

async fn user_revoke(State(st): State<Shared>, Path((realm, id)): Path<(String, String)>, headers: HeaderMap, Form(f): Form<CsrfForm>) -> Response {
    if let Err(r) = check(&st, &headers, &f.csrf) {
        return r;
    }
    let u = match load_user(&st, &realm, &id) {
        Ok(u) => u,
        Err(r) => return r,
    };
    if let Err(e) = st.store.revoke_user_grants(&realm, &u.id) {
        return internal(e);
    }
    audit::log(st.store.as_ref(), Some(&realm), "admin", "user.revoke_grants", &u.username);
    back(&realm, "ok=grants-revoked")
}

async fn user_delete_page(State(st): State<Shared>, Path((realm, id)): Path<(String, String)>, headers: HeaderMap) -> Response {
    let csrf = match csrf_of(&st, &headers) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let u = match load_user(&st, &realm, &id) {
        Ok(u) => u,
        Err(r) => return r,
    };
    let keys = st.store.list_passkeys(&realm, &u.id).map(|k| k.len()).unwrap_or(0);
    let r = esc(&realm);
    html(
        StatusCode::OK,
        layout(
            &csrf,
            "Delete user",
            &format!(
                "<h1>Delete {}?</h1><div class=\"warn\">This permanently removes the account, {keys} passkey(s), and every session and refresh token. \
Access tokens already issued stop working at userinfo and introspection immediately, and expire on their own. This cannot be undone. \
To keep the account but block it, disable it instead.</div>\
<form method=\"post\" action=\"/admin/ui/realms/{r}/users/{}/delete\">{}<div class=\"row\"><button type=\"submit\">Delete permanently</button>\
<a href=\"/admin/ui/realms/{r}\">Cancel</a></div></form>",
                esc(&u.username),
                esc(&u.id),
                hidden(&csrf)
            ),
        ),
    )
}

async fn user_delete(State(st): State<Shared>, Path((realm, id)): Path<(String, String)>, headers: HeaderMap, Form(f): Form<CsrfForm>) -> Response {
    if let Err(r) = check(&st, &headers, &f.csrf) {
        return r;
    }
    let u = match load_user(&st, &realm, &id) {
        Ok(u) => u,
        Err(r) => return r,
    };
    if let Err(e) = st.store.delete_user(&realm, &u.id) {
        return internal(e);
    }
    audit::log(st.store.as_ref(), Some(&realm), "admin", "user.delete", &u.username);
    back(&realm, "ok=user-deleted")
}

async fn key_rotate(State(st): State<Shared>, Path(realm): Path<String>, headers: HeaderMap, Form(f): Form<CsrfForm>) -> Response {
    if let Err(r) = check(&st, &headers, &f.csrf) {
        return r;
    }
    if let Err(r) = realm_or_404(&st, &realm) {
        return r;
    }
    if let Err(e) = keyring::rotate(st.store.as_ref(), st.master_key.as_ref(), &realm, crypto::now()) {
        return internal(e);
    }
    audit::log(st.store.as_ref(), Some(&realm), "admin", "key.rotate", "manual");
    back(&realm, "ok=key-rotated")
}

async fn client_rotate(
    State(st): State<Shared>,
    Path((realm, cid)): Path<(String, String)>,
    headers: HeaderMap,
    Form(f): Form<CsrfForm>,
) -> Response {
    let csrf = match check(&st, &headers, &f.csrf) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let mut c = match st.store.get_client(&realm, &cid) {
        Ok(Some(c)) if !c.public => c,
        Ok(_) => return back(&realm, "err=not-found"),
        Err(e) => return internal(e),
    };
    let secret = crypto::random_token(24);
    let s2 = secret.clone();
    c.secret_hash = match tokio::task::spawn_blocking(move || crypto::hash_password(&s2)).await {
        Ok(h) => Some(h),
        Err(e) => return internal(e),
    };
    if let Err(e) = st.store.upsert_client(&c) {
        return internal(e);
    }
    audit::log(st.store.as_ref(), Some(&realm), "admin", "client.rotate_secret", &cid);
    html(
        StatusCode::OK,
        layout(
            &csrf,
            "New client secret",
            &format!(
                "<h1>New secret for {}</h1><div class=\"warn\">Copy it now: it is shown only once. The previous secret stopped working immediately.</div>\
<code class=\"secret\">{}</code><p><a href=\"/admin/ui/realms/{}\">Back to the realm</a></p>",
                esc(&cid),
                esc(&secret),
                esc(&realm)
            ),
        ),
    )
}

// ------------------------------------------------------------------ spec editor (plan / apply)

fn plan_html(changes: &[Change], orphans: &[String], applied: bool) -> String {
    let n = |a: Action| changes.iter().filter(|c| c.action == a).count();
    let mut s = format!(
        "<div class=\"{}\" role=\"status\">{}</div><ul class=\"plan\">",
        if applied { "ok" } else { "warn" },
        if applied { "Applied." } else { "Preview only: nothing has been written yet." }
    );
    for c in changes {
        let sym = match c.action {
            Action::Create => "+",
            Action::Update => "~",
            Action::Unchanged => "=",
        };
        s.push_str(&format!(
            "<li>{sym} {}{}</li>",
            esc(&c.resource),
            if c.detail.is_empty() { String::new() } else { format!("  ({})", esc(&c.detail)) }
        ));
    }
    s.push_str(&format!("</ul><p>{} to create, {} to update, {} unchanged.</p>", n(Action::Create), n(Action::Update), n(Action::Unchanged)));
    if !orphans.is_empty() {
        s.push_str(&format!(
            "<div class=\"warn\">In the realm but not in this file, so <strong>kept</strong> (apply never deletes): {}</div>",
            orphans.iter().map(|o| esc(o)).collect::<Vec<_>>().join(", ")
        ));
    }
    s
}

fn spec_view(csrf: &str, realm: &str, yaml: &str, banner: &str) -> String {
    let r = esc(realm);
    format!(
        "<h1>{r}</h1>{}<p class=\"sub\">The realm as a spec. Secrets and password hashes are not shown: leave them out to keep what is stored, \
add <code>secret:</code> / <code>password:</code> to set them. Preview first, then apply.</p>{banner}\
<form method=\"post\" action=\"/admin/ui/realms/{r}/spec\">{}<textarea name=\"yaml\" spellcheck=\"false\" aria-label=\"Realm spec\">{}</textarea>\
<div class=\"row mt075\"><button class=\"secondary\" type=\"submit\" name=\"action\" value=\"plan\">Preview changes</button>\
<button type=\"submit\" name=\"action\" value=\"apply\">Apply</button></div></form>",
        tabs(realm, "spec"),
        hidden(csrf),
        esc(yaml)
    )
}

async fn spec_page(State(st): State<Shared>, Path(realm): Path<String>, headers: HeaderMap) -> Response {
    let csrf = match csrf_of(&st, &headers) {
        Ok(c) => c,
        Err(r) => return r,
    };
    match spec::export(st.store.as_ref(), &realm) {
        Ok(Some(s)) => html(StatusCode::OK, layout(&csrf, "Spec", &spec_view(&csrf, &realm, &s.to_yaml(), ""))),
        Ok(None) => not_found("This realm does not exist."),
        Err(e) => internal(e),
    }
}

#[derive(Deserialize)]
struct SpecForm {
    csrf: String,
    yaml: String,
    action: String,
}

async fn spec_post(State(st): State<Shared>, Path(realm): Path<String>, headers: HeaderMap, Form(f): Form<SpecForm>) -> Response {
    let csrf = match check(&st, &headers, &f.csrf) {
        Ok(c) => c,
        Err(r) => return r,
    };
    if let Err(r) = realm_or_404(&st, &realm) {
        return r;
    }
    let err_box = |msg: &str| {
        html(
            StatusCode::UNPROCESSABLE_ENTITY,
            layout(
                &csrf,
                "Spec",
                &spec_view(&csrf, &realm, &f.yaml, &format!("<div class=\"err\" role=\"alert\"><pre class=\"prewrap\">{}</pre></div>", esc(msg))),
            ),
        )
    };
    let spec = match RealmSpec::from_yaml(&f.yaml) {
        Ok(s) => s,
        Err(e) => return err_box(&e),
    };
    if spec.realm != realm {
        return err_box(&format!("The file describes realm '{}' but you are editing '{realm}'.", spec.realm));
    }
    let dry = f.action != "apply";
    let (store, sp, master) = (st.store.clone(), spec.clone(), st.master_key.clone());
    let changes = match tokio::task::spawn_blocking(move || spec::apply_with(store.as_ref(), &sp, dry, master.as_ref())).await {
        Ok(Ok(c)) => c,
        Ok(Err(e @ SpecError::Invalid(_))) => return err_box(&e.to_string()),
        Ok(Err(e)) => return internal(e),
        Err(e) => return internal(e),
    };
    let current = match spec::export(st.store.as_ref(), &realm) {
        Ok(Some(c)) => c,
        Ok(None) => return not_found("This realm does not exist."),
        Err(e) => return internal(e),
    };
    // things present in the realm that the file does not mention
    let (fc, fu): (HashSet<_>, HashSet<_>) =
        (spec.clients.iter().map(|c| c.client_id.clone()).collect(), spec.users.iter().map(|u| u.username.clone()).collect());
    let mut orphans: Vec<String> = current.clients.iter().filter(|c| !fc.contains(&c.client_id)).map(|c| format!("client {}", c.client_id)).collect();
    let fi: HashSet<_> = spec.identity_providers.iter().map(|p| p.alias.clone()).collect();
    orphans.extend(current.identity_providers.iter().filter(|p| !fi.contains(&p.alias)).map(|p| format!("identity provider {}", p.alias)));
    orphans.extend(current.users.iter().filter(|u| !fu.contains(&u.username)).map(|u| format!("user {}", u.username)));
    if !dry {
        let n = |a: Action| changes.iter().filter(|c| c.action == a).count();
        audit::log(st.store.as_ref(), Some(&realm), "admin", "realm.apply", &format!("create={} update={}", n(Action::Create), n(Action::Update)));
    }
    // after an apply show the stored state (no plaintext secrets left in the page); after a preview keep the edits
    let shown = if dry { f.yaml.clone() } else { current.to_yaml() };
    html(StatusCode::OK, layout(&csrf, "Spec", &spec_view(&csrf, &realm, &shown, &plan_html(&changes, &orphans, !dry))))
}

// ------------------------------------------------------------------ audit

fn audit_table(events: &[AuditEvent], show_realm: bool) -> String {
    if events.is_empty() {
        return "<p class=\"sub\">Nothing recorded yet.</p>".into();
    }
    let mut s =
        format!("<table><tr><th>Time (UTC)</th>{}<th>Actor</th><th>Event</th><th>Detail</th></tr>", if show_realm { "<th>Realm</th>" } else { "" });
    for e in events {
        s.push_str(&format!(
            "<tr><td>{}</td>{}<td>{}</td><td>{}</td><td>{}</td></tr>",
            ymdhms(e.ts),
            if show_realm { format!("<td>{}</td>", esc(e.realm.as_deref().unwrap_or("-"))) } else { String::new() },
            esc(&e.actor),
            esc(&e.action),
            esc(&e.detail)
        ));
    }
    s.push_str("</table><p class=\"sub\">Newest first, last 200 events, kept for 180 days.</p>");
    s
}

async fn audit_realm(State(st): State<Shared>, Path(realm): Path<String>, headers: HeaderMap) -> Response {
    let csrf = match csrf_of(&st, &headers) {
        Ok(c) => c,
        Err(r) => return r,
    };
    if let Err(r) = realm_or_404(&st, &realm) {
        return r;
    }
    match st.store.list_audit(Some(&realm), 200) {
        Ok(ev) => {
            html(StatusCode::OK, layout(&csrf, "Audit log", &format!("<h1>{}</h1>{}{}", esc(&realm), tabs(&realm, "audit"), audit_table(&ev, false))))
        }
        Err(e) => internal(e),
    }
}

async fn audit_all(State(st): State<Shared>, headers: HeaderMap) -> Response {
    let csrf = match csrf_of(&st, &headers) {
        Ok(c) => c,
        Err(r) => return r,
    };
    match st.store.list_audit(None, 200) {
        Ok(ev) => html(StatusCode::OK, layout(&csrf, "Audit log", &format!("<h1>Audit log</h1>{}", audit_table(&ev, true)))),
        Err(e) => internal(e),
    }
}
