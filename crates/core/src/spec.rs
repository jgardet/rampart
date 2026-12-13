//! Declarative realm specs and the plan/apply engine shared by the CLI and the admin API.
use crate::crypto::{hash_password, random_token, verify_password};
use crate::keyring::{self, MasterKey};
use crate::model::*;
use crate::store::{Store, StoreError};
use serde::{Deserialize, Serialize};
use std::fmt;

fn d_access() -> i64 {
    300
}
fn d_refresh() -> i64 {
    30 * 24 * 3600
}
fn d_true() -> bool {
    true
}
fn is_true(b: &bool) -> bool {
    *b
}
fn is_false(b: &bool) -> bool {
    !*b
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RealmSpec {
    pub realm: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(default = "d_access")]
    pub access_token_ttl_secs: i64,
    #[serde(default = "d_refresh")]
    pub refresh_token_ttl_secs: i64,
    /// Require an authenticator-app code (or recovery code) after every password login.
    /// Passkeys and federated sign-ins are already strong authentication and are exempt.
    #[serde(default, skip_serializing_if = "is_false")]
    pub require_totp: bool,
    /// Realm role names (Keycloak-compatible `realm_access.roles` in tokens).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub roles: Vec<String>,
    /// Group names; members carry them in the `groups` claim.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub clients: Vec<ClientSpec>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub users: Vec<UserSpec>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub identity_providers: Vec<IdpSpec>,
}

/// An upstream identity provider users can sign in with.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct IdpSpec {
    pub alias: String,
    /// `google`, `microsoft` or `oidc`.
    pub kind: String,
    pub client_id: String,
    /// Omit to keep the stored secret. Sealed with the master key when one is configured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_secret: Option<String>,
    /// `oidc` only: the issuer URL (discovery is read from `<issuer>/.well-known/openid-configuration`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    /// `microsoft` only: `common` (default), `organizations`, `consumers` or a tenant id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
    /// Only accounts from these domains may sign in (Google: the Workspace domain `hd`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_domains: Vec<String>,
    /// Create a local account on first sign-in when no existing account matches.
    #[serde(default, skip_serializing_if = "is_false")]
    pub auto_create: bool,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ClientSpec {
    pub client_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub public: bool,
    #[serde(default)]
    pub redirect_uris: Vec<String>,
    /// Browser origins (e.g. `https://wiki.example`, no path) allowed to call the token endpoint
    /// cross-origin. Empty: no CORS. Not copied to the response verbatim: the request's `Origin`
    /// must match one of these exactly.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub web_origins: Vec<String>,
    /// Realm roles of the service account behind `client_credentials` (agent/machine clients).
    /// Each must be declared in the realm's `roles`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub roles: Vec<String>,
    /// Audience of the access tokens this client gets: the resource server they are meant for
    /// (e.g. `wikid`). Omit: tokens are audience-less, meaning the client id itself.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audience: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct UserSpec {
    pub username: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    /// Plaintext; hashed with argon2id on apply and never stored.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    /// Pre-hashed alternative to `password`, safe to commit to git: an argon2 PHC string, or a
    /// `$kc-pbkdf2$...` hash imported from Keycloak (upgraded to argon2id on first login).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_hash: Option<String>,
    #[serde(default = "d_true", skip_serializing_if = "is_true")]
    pub enabled: bool,
    /// Realm roles; each must be declared in the realm's `roles`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub roles: Vec<String>,
    /// Groups; each must be declared in the realm's `groups`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Create,
    Update,
    Unchanged,
}

#[derive(Debug, Clone, Serialize)]
pub struct Change {
    pub action: Action,
    pub resource: String,
    pub detail: String,
}

#[derive(Debug)]
pub enum SpecError {
    Invalid(Vec<String>),
    Store(StoreError),
}
impl fmt::Display for SpecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SpecError::Invalid(v) => {
                writeln!(f, "invalid realm spec ({} problem{}):", v.len(), if v.len() == 1 { "" } else { "s" })?;
                for p in v {
                    writeln!(f, "  - {p}")?;
                }
                Ok(())
            }
            SpecError::Store(e) => write!(f, "{e}"),
        }
    }
}
impl std::error::Error for SpecError {}
impl From<StoreError> for SpecError {
    fn from(e: StoreError) -> Self {
        SpecError::Store(e)
    }
}

pub(crate) fn redirect_uri_problem(u: &str) -> Option<String> {
    let parsed = match url::Url::parse(u) {
        Ok(p) => p,
        Err(e) => return Some(format!("'{u}' is not a valid URL ({e})")),
    };
    if u.contains('*') {
        return Some(format!("'{u}': wildcards are not allowed in redirect URIs"));
    }
    if parsed.fragment().is_some() {
        return Some(format!("'{u}': redirect URIs must not contain a fragment"));
    }
    match parsed.scheme() {
        "https" => None,
        "http" => match parsed.host_str() {
            Some("localhost") | Some("127.0.0.1") | Some("[::1]") => None,
            _ => Some(format!("'{u}': plain http is only allowed for localhost")),
        },
        "javascript" | "data" | "vbscript" | "file" => Some(format!("'{u}': scheme not allowed")),
        _ => None, // custom schemes for native apps
    }
}

pub(crate) fn web_origin_problem(o: &str) -> Option<String> {
    let parsed = match url::Url::parse(o) {
        Ok(p) => p,
        Err(e) => return Some(format!("web origin '{o}' is not a valid URL ({e})")),
    };
    if parsed.path() != "/" || parsed.query().is_some() || parsed.fragment().is_some() || parsed.username() != "" || parsed.password().is_some() {
        return Some(format!("web origin '{o}': scheme + host + port only, no path, query or credentials"));
    }
    match parsed.scheme() {
        "https" => None,
        "http" => match parsed.host_str() {
            Some("localhost") | Some("127.0.0.1") | Some("[::1]") => None,
            _ => Some(format!("web origin '{o}': plain http is only allowed for localhost")),
        },
        other => Some(format!("web origin '{o}': scheme '{other}' is not allowed")),
    }
}

impl RealmSpec {
    /// An empty realm with default token lifetimes.
    pub fn new(realm: &str, display_name: Option<String>) -> Self {
        RealmSpec {
            realm: realm.to_string(),
            display_name,
            access_token_ttl_secs: d_access(),
            refresh_token_ttl_secs: d_refresh(),
            require_totp: false,
            roles: vec![],
            groups: vec![],
            clients: vec![],
            users: vec![],
            identity_providers: vec![],
        }
    }

    /// Parses YAML (and therefore JSON, which is a YAML subset).
    pub fn from_yaml(s: &str) -> Result<Self, String> {
        serde_yaml::from_str(s).map_err(|e| e.to_string())
    }

    pub fn to_yaml(&self) -> String {
        serde_yaml::to_string(self).unwrap_or_default()
    }

    /// Collects *all* problems instead of stopping at the first one.
    pub fn validate(&self) -> Result<(), SpecError> {
        let mut p = Vec::new();
        let ok_name = |s: &str| {
            !s.is_empty()
                && s.len() <= 64
                && s.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-' || c == b'_')
        };
        if !ok_name(&self.realm) {
            p.push(format!("realm '{}': use 1-64 chars of a-z, 0-9, '-' or '_'", self.realm));
        }
        if self.access_token_ttl_secs < 30 {
            p.push("access_token_ttl_secs must be >= 30".into());
        }
        if self.refresh_token_ttl_secs < self.access_token_ttl_secs {
            p.push("refresh_token_ttl_secs must be >= access_token_ttl_secs".into());
        }
        let ok_label = |s: &str| !s.is_empty() && s.len() <= 128 && !s.chars().any(|c| c.is_control() || c.is_whitespace());
        for r in &self.roles {
            if !ok_label(r) {
                p.push(format!("role '{r}': use 1-128 chars without whitespace or control characters"));
            }
        }
        if self.roles.iter().collect::<std::collections::HashSet<_>>().len() != self.roles.len() {
            p.push("a role is defined twice".into());
        }
        for g in &self.groups {
            if g.is_empty() || g.len() > 128 || g.chars().any(|c| c.is_control()) {
                p.push(format!("group '{g}': use 1-128 chars without control characters"));
            }
        }
        if self.groups.iter().collect::<std::collections::HashSet<_>>().len() != self.groups.len() {
            p.push("a group is defined twice".into());
        }
        let mut seen = std::collections::HashSet::new();
        for c in &self.clients {
            if c.client_id.trim().is_empty() {
                p.push("client with empty client_id".into());
                continue;
            }
            if !seen.insert(c.client_id.clone()) {
                p.push(format!("client '{}' is defined twice", c.client_id));
            }
            if c.public && c.secret.is_some() {
                p.push(format!("client '{}': public clients cannot have a secret", c.client_id));
            }
            if c.public && c.redirect_uris.is_empty() {
                p.push(format!("client '{}': public clients need at least one redirect URI", c.client_id));
            }
            for u in &c.redirect_uris {
                if let Some(msg) = redirect_uri_problem(u) {
                    p.push(format!("client '{}': {msg}", c.client_id));
                }
            }
            for o in &c.web_origins {
                if let Some(msg) = web_origin_problem(o) {
                    p.push(format!("client '{}': {msg}", c.client_id));
                }
            }
            for r in &c.roles {
                if !self.roles.contains(r) {
                    p.push(format!("client '{}': role '{r}' is not declared in the realm's roles", c.client_id));
                }
            }
        }
        let mut seen = std::collections::HashSet::new();
        for u in &self.users {
            if u.username.is_empty() || u.username.chars().any(char::is_whitespace) {
                p.push(format!("user '{}': username must be non-empty without whitespace", u.username));
            }
            if !seen.insert(u.username.clone()) {
                p.push(format!("user '{}' is defined twice", u.username));
            }
            if let Some(h) = &u.password_hash {
                if !(h.starts_with("$argon2") || h.starts_with("$kc-pbkdf2$")) {
                    p.push(format!("user '{}': password_hash must be an argon2 PHC string or a $kc-pbkdf2$ hash", u.username));
                }
            }
            if u.password.is_some() && u.password_hash.is_some() {
                p.push(format!("user '{}': set either password or password_hash, not both", u.username));
            }
            for r in &u.roles {
                if !self.roles.contains(r) {
                    p.push(format!("user '{}': role '{r}' is not declared in the realm's roles", u.username));
                }
            }
            for g in &u.groups {
                if !self.groups.contains(g) {
                    p.push(format!("user '{}': group '{g}' is not declared in the realm's groups", u.username));
                }
            }
        }
        let mut seen = std::collections::HashSet::new();
        for i in &self.identity_providers {
            let a = &i.alias;
            if a.is_empty() || a.len() > 32 || !a.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-' || c == b'_') {
                p.push(format!("identity provider '{a}': alias must be 1-32 chars of a-z, 0-9, '-' or '_'"));
            }
            if !seen.insert(a.clone()) {
                p.push(format!("identity provider '{a}' is defined twice"));
            }
            if i.client_id.trim().is_empty() {
                p.push(format!("identity provider '{a}': client_id is required"));
            }
            if i.client_secret.as_deref() == Some("") {
                p.push(format!("identity provider '{a}': client_secret must not be empty (omit it to keep the stored one)"));
            }
            match i.kind.as_str() {
                "google" => {
                    if i.issuer.is_some() || i.tenant.is_some() {
                        p.push(format!("identity provider '{a}': google takes no issuer or tenant"));
                    }
                }
                "microsoft" => {
                    if i.issuer.is_some() {
                        p.push(format!("identity provider '{a}': microsoft takes a tenant, not an issuer"));
                    }
                    if !i.allowed_domains.is_empty() {
                        p.push(format!("identity provider '{a}': allowed_domains is not supported for microsoft (e-mail is not verified there); restrict with a tenant id"));
                    }
                    if let Some(t) = &i.tenant {
                        if !valid_ms_tenant(t) {
                            p.push(format!("identity provider '{a}': tenant must be common, organizations, consumers or a tenant GUID"));
                        }
                    }
                }
                "oidc" => match i.issuer.as_deref().map(url::Url::parse) {
                    Some(Ok(u)) if u.scheme() == "https" && u.query().is_none() && u.fragment().is_none() => {}
                    _ => p.push(format!("identity provider '{a}': oidc needs an https issuer URL without query or fragment")),
                },
                other => p.push(format!("identity provider '{a}': kind '{other}' is not supported (use google, microsoft or oidc)")),
            }
            if i.kind != "microsoft" && i.tenant.is_some() && i.kind != "google" {
                p.push(format!("identity provider '{a}': tenant is only for microsoft"));
            }
            for d in &i.allowed_domains {
                let ok = d.contains('.') && !d.starts_with('.') && !d.ends_with('.') && d.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-' || c == b'.');
                if !ok {
                    p.push(format!("identity provider '{a}': allowed domain '{d}' must be a lowercase domain like example.com"));
                }
            }
        }
        if p.is_empty() {
            Ok(())
        } else {
            Err(SpecError::Invalid(p))
        }
    }
}

fn valid_ms_tenant(t: &str) -> bool {
    matches!(t, "common" | "organizations" | "consumers") || (t.len() == 36 && t.bytes().enumerate().all(|(i, c)| if matches!(i, 8 | 13 | 18 | 23) { c == b'-' } else { c.is_ascii_hexdigit() }))
}

/// Current state of a realm as a spec. Secrets and password hashes are left out on purpose: omitting
/// them in a spec means "keep what is stored", so the export can be edited and re-applied safely.
pub fn export(store: &dyn Store, realm: &str) -> Result<Option<RealmSpec>, StoreError> {
    let Some(r) = store.get_realm(realm)? else { return Ok(None) };
    Ok(Some(RealmSpec {
        realm: r.name.clone(),
        display_name: if r.display_name != r.name { Some(r.display_name.clone()) } else { None },
        access_token_ttl_secs: r.access_token_ttl_secs,
        refresh_token_ttl_secs: r.refresh_token_ttl_secs,
        require_totp: r.require_totp,
        roles: store.list_roles(realm)?,
        groups: store.list_groups(realm)?,
        clients: store
            .list_clients(realm)?
            .into_iter()
            .map(|c| {
                let roles = store.client_roles(realm, &c.client_id).unwrap_or_default();
                ClientSpec { client_id: c.client_id, secret: None, public: c.public, redirect_uris: c.redirect_uris, web_origins: c.web_origins, roles, audience: c.audience }
            })
            .collect(),
        users: store
            .list_users(realm)?
            .into_iter()
            .map(|u| {
                let roles = store.user_roles(realm, &u.id).unwrap_or_default();
                let groups = store.user_groups(realm, &u.id).unwrap_or_default();
                UserSpec { username: u.username, email: u.email, password: None, password_hash: None, enabled: u.enabled, roles, groups }
            })
            .collect(),
        identity_providers: store
            .list_idps(realm)?
            .into_iter()
            .map(|p| IdpSpec {
                alias: p.alias,
                kind: p.kind,
                client_id: p.client_id,
                client_secret: None,
                issuer: p.issuer,
                tenant: p.tenant,
                allowed_domains: p.allowed_domains,
                auto_create: p.auto_create,
            })
            .collect(),
    }))
}

fn sorted(v: &[String]) -> Vec<String> {
    let mut v = v.to_vec();
    v.sort();
    v
}

fn change(action: Action, resource: String, fields: Vec<&str>) -> Change {
    Change { action, resource, detail: fields.join(", ") }
}

/// Computes what would change and (unless `dry_run`) writes it. Additive: resources missing from
/// the spec are left alone.
pub fn apply(store: &dyn Store, spec: &RealmSpec, dry_run: bool) -> Result<Vec<Change>, SpecError> {
    apply_with(store, spec, dry_run, None)
}

/// Like [`apply`], sealing identity-provider secrets with `master` when given.
pub fn apply_with(store: &dyn Store, spec: &RealmSpec, dry_run: bool, master: Option<&MasterKey>) -> Result<Vec<Change>, SpecError> {
    spec.validate()?;
    let mut out = Vec::new();
    let mut problems = Vec::new();

    // realm
    let desired = Realm {
        name: spec.realm.clone(),
        display_name: spec.display_name.clone().unwrap_or_else(|| spec.realm.clone()),
        access_token_ttl_secs: spec.access_token_ttl_secs,
        refresh_token_ttl_secs: spec.refresh_token_ttl_secs,
        require_totp: spec.require_totp,
    };
    let res = format!("realm {}", spec.realm);
    match store.get_realm(&spec.realm)? {
        None => out.push(change(Action::Create, res, vec![])),
        Some(e) if e == desired => out.push(change(Action::Unchanged, res, vec![])),
        Some(e) => {
            let mut f = vec![];
            if e.display_name != desired.display_name {
                f.push("display_name");
            }
            if e.access_token_ttl_secs != desired.access_token_ttl_secs {
                f.push("access_token_ttl_secs");
            }
            if e.refresh_token_ttl_secs != desired.refresh_token_ttl_secs {
                f.push("refresh_token_ttl_secs");
            }
            if e.require_totp != desired.require_totp {
                f.push("require_totp");
            }
            out.push(change(Action::Update, res, f));
        }
    }
    let realm_to_write = out.last().map(|c| c.action != Action::Unchanged).unwrap_or(false);

    // roles and groups (additive: names missing from the spec are left alone)
    let mut roles_to_write = Vec::new();
    for r in &spec.roles {
        let existing = store.list_roles(&spec.realm)?;
        let res = format!("role {r}");
        out.push(change(if existing.contains(r) { Action::Unchanged } else { Action::Create }, res, vec![]));
        if out.last().unwrap().action != Action::Unchanged {
            roles_to_write.push(r.clone());
        }
    }
    let mut groups_to_write = Vec::new();
    for g in &spec.groups {
        let existing = store.list_groups(&spec.realm)?;
        let res = format!("group {g}");
        out.push(change(if existing.contains(g) { Action::Unchanged } else { Action::Create }, res, vec![]));
        if out.last().unwrap().action != Action::Unchanged {
            groups_to_write.push(g.clone());
        }
    }

    // clients
    let mut clients_to_write = Vec::new();
    let mut client_roles_to_write: Vec<(String, Vec<String>)> = Vec::new();
    for c in &spec.clients {
        let existing = store.get_client(&spec.realm, &c.client_id)?;
        let secret_hash = if c.public {
            None
        } else {
            match (&c.secret, &existing) {
                (Some(s), Some(e)) if e.secret_hash.as_deref().map_or(false, |h| verify_password(s, h)) => {
                    e.secret_hash.clone()
                }
                (Some(s), _) => Some(hash_password(s)),
                (None, Some(e)) => e.secret_hash.clone(),
                (None, None) => None,
            }
        };
        if !c.public && secret_hash.is_none() {
            problems.push(format!("client '{}': confidential clients need a secret", c.client_id));
            continue;
        }
        let want = Client {
            realm: spec.realm.clone(),
            client_id: c.client_id.clone(),
            secret_hash,
            redirect_uris: c.redirect_uris.clone(),
            public: c.public,
            web_origins: c.web_origins.clone(),
            audience: c.audience.clone(),
        };
        let existing_roles = match &existing {
            Some(_) => store.client_roles(&spec.realm, &c.client_id)?,
            None => vec![],
        };
        let roles_changed = sorted(&existing_roles) != sorted(&c.roles);
        let res = format!("client {}", c.client_id);
        match &existing {
            None => out.push(change(Action::Create, res, vec![])),
            Some(e) => {
                let mut f = vec![];
                if sorted(&e.redirect_uris) != sorted(&want.redirect_uris) {
                    f.push("redirect_uris");
                }
                if sorted(&e.web_origins) != sorted(&want.web_origins) {
                    f.push("web_origins");
                }
                if e.audience != want.audience {
                    f.push("audience");
                }
                if e.public != want.public {
                    f.push("public");
                }
                if e.secret_hash != want.secret_hash {
                    f.push("secret");
                }
                if roles_changed {
                    f.push("roles");
                }
                if f.is_empty() {
                    out.push(change(Action::Unchanged, res, f));
                } else {
                    out.push(change(Action::Update, res, f));
                }
            }
        }
        if out.last().unwrap().action != Action::Unchanged {
            clients_to_write.push(want);
        }
        if roles_changed {
            client_roles_to_write.push((c.client_id.clone(), c.roles.clone()));
        }
    }

    // users
    let mut users_to_write = Vec::new();
    let mut user_roles_to_write: Vec<(String, Vec<String>)> = Vec::new();
    let mut user_groups_to_write: Vec<(String, Vec<String>)> = Vec::new();
    for u in &spec.users {
        let existing = store.get_user_by_username(&spec.realm, &u.username)?;
        let password_hash = match (&u.password, &u.password_hash, &existing) {
            (Some(p), _, Some(e)) if e.password_hash.as_deref().map_or(false, |h| verify_password(p, h)) => {
                e.password_hash.clone()
            }
            (Some(p), _, _) => Some(hash_password(p)),
            (None, Some(h), _) => Some(h.clone()),
            (None, None, Some(e)) => e.password_hash.clone(),
            (None, None, None) => None,
        };
        let want = User {
            id: existing.as_ref().map(|e| e.id.clone()).unwrap_or_else(|| random_token(16)),
            realm: spec.realm.clone(),
            username: u.username.clone(),
            email: u.email.clone(),
            password_hash,
            enabled: u.enabled,
        };
        let (existing_roles, existing_groups) = match &existing {
            Some(e) => (store.user_roles(&spec.realm, &e.id)?, store.user_groups(&spec.realm, &e.id)?),
            None => (vec![], vec![]),
        };
        let roles_changed = sorted(&existing_roles) != sorted(&u.roles);
        let groups_changed = sorted(&existing_groups) != sorted(&u.groups);
        let res = format!("user {}", u.username);
        match &existing {
            None => out.push(change(Action::Create, res, vec![])),
            Some(e) => {
                let mut f = vec![];
                if e.email != want.email {
                    f.push("email");
                }
                if e.enabled != want.enabled {
                    f.push("enabled");
                }
                if e.password_hash != want.password_hash {
                    f.push("password");
                }
                if roles_changed {
                    f.push("roles");
                }
                if groups_changed {
                    f.push("groups");
                }
                if f.is_empty() {
                    out.push(change(Action::Unchanged, res, f));
                } else {
                    out.push(change(Action::Update, res, f));
                }
            }
        }
        if out.last().unwrap().action != Action::Unchanged {
            users_to_write.push(want.clone());
        }
        if roles_changed {
            user_roles_to_write.push((want.id.clone(), u.roles.clone()));
        }
        if groups_changed {
            user_groups_to_write.push((want.id.clone(), u.groups.clone()));
        }
    }

    // identity providers
    let mut idps_to_write = Vec::new();
    for p in &spec.identity_providers {
        let existing = store.get_idp(&spec.realm, &p.alias)?;
        let aad = keyring::idp_aad(&spec.realm, &p.alias);
        let stored_secret = match (&p.client_secret, &existing) {
            (Some(s), Some(e)) if keyring::open(master, &aad, &e.client_secret).map_or(false, |cur| &cur == s) => e.client_secret.clone(),
            // a sealed secret cannot be compared without the key; refuse rather than silently unseal it
            (Some(_), Some(e)) if master.is_none() && keyring::is_sealed(&e.client_secret) => {
                problems.push(format!(
                    "identity provider '{}': stored client_secret is sealed; pass RAMPART_MASTER_KEY to change or confirm it",
                    p.alias
                ));
                continue;
            }
            (Some(s), _) => match master {
                Some(m) => keyring::seal(m, &aad, s),
                None => s.clone(),
            },
            (None, Some(e)) => e.client_secret.clone(),
            (None, None) => {
                problems.push(format!("identity provider '{}': client_secret is required", p.alias));
                continue;
            }
        };
        let mut domains = p.allowed_domains.clone();
        domains.sort();
        let want = IdentityProvider {
            realm: spec.realm.clone(),
            alias: p.alias.clone(),
            kind: p.kind.clone(),
            client_id: p.client_id.clone(),
            client_secret: stored_secret,
            issuer: p.issuer.clone(),
            tenant: if p.kind == "microsoft" { Some(p.tenant.clone().unwrap_or_else(|| "common".into())) } else { None },
            allowed_domains: domains,
            auto_create: p.auto_create,
        };
        let res = format!("identity_provider {}", p.alias);
        match &existing {
            None => out.push(change(Action::Create, res, vec![])),
            Some(e) => {
                let mut f = vec![];
                if e.kind != want.kind {
                    f.push("kind");
                }
                if e.client_id != want.client_id {
                    f.push("client_id");
                }
                if e.client_secret != want.client_secret {
                    f.push("client_secret");
                }
                if e.issuer != want.issuer {
                    f.push("issuer");
                }
                if e.tenant != want.tenant {
                    f.push("tenant");
                }
                let mut ed = e.allowed_domains.clone();
                ed.sort();
                if ed != want.allowed_domains {
                    f.push("allowed_domains");
                }
                if e.auto_create != want.auto_create {
                    f.push("auto_create");
                }
                out.push(change(if f.is_empty() { Action::Unchanged } else { Action::Update }, res, f));
            }
        }
        if out.last().unwrap().action != Action::Unchanged {
            idps_to_write.push(want);
        }
    }

    if !problems.is_empty() {
        return Err(SpecError::Invalid(problems));
    }
    if !dry_run {
        if realm_to_write {
            store.upsert_realm(&desired)?;
        }
        for r in &roles_to_write {
            store.upsert_role(&spec.realm, r)?;
        }
        for g in &groups_to_write {
            store.upsert_group(&spec.realm, g)?;
        }
        for c in &clients_to_write {
            store.upsert_client(c)?;
        }
        for (cid, roles) in &client_roles_to_write {
            store.set_client_roles(&spec.realm, cid, roles)?;
        }
        for u in &users_to_write {
            store.upsert_user(u)?;
        }
        for (uid, roles) in &user_roles_to_write {
            store.set_user_roles(&spec.realm, uid, roles)?;
        }
        for (uid, groups) in &user_groups_to_write {
            store.set_user_groups(&spec.realm, uid, groups)?;
        }
        for p in &idps_to_write {
            store.upsert_idp(p)?;
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validation_reports_all_problems() {
        let spec = RealmSpec::from_yaml(
            r#"
realm: Bad Name
clients:
  - client_id: web
    redirect_uris: ["http://example.com/cb", "https://ok.example/cb#frag", "https://*.example/cb"]
users:
  - username: a b
"#,
        )
        .unwrap();
        match spec.validate() {
            Err(SpecError::Invalid(p)) => assert!(p.len() >= 5, "{p:?}"),
            _ => panic!("expected problems"),
        }
    }

    #[test]
    fn typos_are_rejected() {
        assert!(RealmSpec::from_yaml("realm: demo\nclinets: []\n").is_err());
    }

    #[test]
    fn undeclared_roles_and_groups_are_rejected() {
        let spec = RealmSpec::from_yaml(
            r#"
realm: demo
roles: [editor]
groups: [staff]
clients:
  - client_id: svc
    secret: x
    roles: [ghost]
users:
  - username: alice
    roles: [editor, missing]
    groups: [staff, nowhere]
"#,
        )
        .unwrap();
        match spec.validate() {
            Err(SpecError::Invalid(p)) => {
                assert!(p.iter().any(|m| m.contains("role 'ghost' is not declared")), "{p:?}");
                assert!(p.iter().any(|m| m.contains("role 'missing' is not declared")), "{p:?}");
                assert!(p.iter().any(|m| m.contains("group 'nowhere' is not declared")), "{p:?}");
                assert!(!p.iter().any(|m| m.contains("'staff'")), "{p:?}");
            }
            _ => panic!("expected problems"),
        }
    }

    #[test]
    fn bad_web_origins_are_rejected() {
        let spec = RealmSpec::from_yaml(
            r#"
realm: demo
clients:
  - client_id: web
    public: true
    redirect_uris: ["https://app.example/cb"]
    web_origins: ["https://app.example/path", "http://insecure.example", "https://ok.example"]
"#,
        )
        .unwrap();
        match spec.validate() {
            Err(SpecError::Invalid(p)) => {
                assert_eq!(p.len(), 2, "{p:?}");
                assert!(p.iter().any(|m| m.contains("no path")), "{p:?}");
                assert!(p.iter().any(|m| m.contains("plain http")), "{p:?}");
            }
            _ => panic!("expected problems"),
        }
    }
}
