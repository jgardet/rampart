//! Converts Keycloak realm exports (`kc.sh export`) into a reviewable Rampart `RealmSpec`.
//!
//! Field names and the password-hash format were taken from Keycloak's own sources:
//! `RealmRepresentation`, `ClientRepresentation`, `UserRepresentation`, `CredentialRepresentation`,
//! `PasswordCredentialData`/`PasswordSecretData` and `Pbkdf2PasswordHashProvider`.
//! A full export produces `<realm>-realm.json` plus `<realm>-users-<N>.json`; pass all of them.
use crate::crypto;
use crate::spec::{redirect_uri_problem, ClientSpec, RealmSpec, UserSpec};
use serde_json::Value;

/// Keycloak masks secrets with this value in partial exports (`ComponentRepresentation.SECRET_VALUE`).
const MASKED: &str = "**********";
const BUILTIN_CLIENTS: [&str; 6] =
    ["account", "account-console", "admin-cli", "broker", "realm-management", "security-admin-console"];
const IGNORED_REALM_KEYS: [&str; 9] = [
    "roles", "groups", "clientScopes", "identityProviders", "identityProviderMappers", "components",
    "authenticationFlows", "requiredActions", "userFederationProviders",
];

pub struct Import {
    pub spec: RealmSpec,
    /// Everything that could not be carried over, so nothing is lost silently.
    pub warnings: Vec<String>,
}

fn s<'a>(v: &'a Value, k: &str) -> Option<&'a str> {
    v.get(k).and_then(Value::as_str)
}
fn b(v: &Value, k: &str) -> Option<bool> {
    v.get(k).and_then(Value::as_bool)
}
fn arr<'a>(v: &'a Value, k: &str) -> &'a [Value] {
    v.get(k).and_then(Value::as_array).map(Vec::as_slice).unwrap_or(&[])
}
/// Keycloak serialises `secretData` / `credentialData` as JSON *strings*; accept objects too.
fn embedded(v: &Value, k: &str) -> Option<Value> {
    match v.get(k)? {
        Value::String(t) => serde_json::from_str(t).ok(),
        o @ Value::Object(_) => Some(o.clone()),
        _ => None,
    }
}

pub fn from_keycloak(docs: &[Value], realm_override: Option<&str>) -> Result<Import, String> {
    let realm_doc = docs
        .iter()
        .find(|d| s(d, "realm").is_some() && (d.get("clients").is_some() || d.get("accessTokenLifespan").is_some()))
        .or_else(|| docs.iter().find(|d| s(d, "realm").is_some()))
        .ok_or("no realm export found (expected a JSON document with a 'realm' field, e.g. <realm>-realm.json)")?;
    let mut w: Vec<String> = Vec::new();

    let kc_name = s(realm_doc, "realm").unwrap_or_default();
    let realm = realm_override.unwrap_or(kc_name).to_string();
    let access = realm_doc.get("accessTokenLifespan").and_then(Value::as_i64).unwrap_or(300).max(30);
    // SSO session max is the closest Keycloak concept to a bounded refresh-token lifetime.
    let refresh = realm_doc.get("ssoSessionMaxLifespan").and_then(Value::as_i64).unwrap_or(36000).max(access);
    if b(realm_doc, "enabled") == Some(false) {
        w.push("realm is disabled in Keycloak; Rampart has no realm-level disable yet, so it will be active".into());
    }
    for k in IGNORED_REALM_KEYS {
        let n = match realm_doc.get(k) {
            Some(Value::Array(a)) => a.len(),
            Some(Value::Object(o)) => o.len(),
            _ => 0,
        };
        if n > 0 {
            w.push(format!("ignored {n} entr{} under '{k}' (not supported yet)", if n == 1 { "y" } else { "ies" }));
        }
    }

    // ---- clients ----
    let mut clients = Vec::new();
    let mut builtin = 0;
    for c in arr(realm_doc, "clients") {
        let Some(id) = s(c, "clientId") else { continue };
        if BUILTIN_CLIENTS.contains(&id) {
            builtin += 1;
            continue;
        }
        if s(c, "protocol").map_or(false, |p| p != "openid-connect") {
            w.push(format!("client '{id}': protocol '{}' is not supported, skipped", s(c, "protocol").unwrap_or("")));
            continue;
        }
        if b(c, "enabled") == Some(false) {
            w.push(format!("client '{id}': disabled in Keycloak; Rampart has no client disable flag yet, skipped"));
            continue;
        }
        if b(c, "bearerOnly") == Some(true) {
            w.push(format!("client '{id}': bearer-only (no login flow), skipped"));
            continue;
        }
        if b(c, "implicitFlowEnabled") == Some(true) || b(c, "directAccessGrantsEnabled") == Some(true) {
            w.push(format!("client '{id}': implicit / direct-access (password) grants are not supported and will not work"));
        }
        let public = b(c, "publicClient").unwrap_or(false);
        let mut uris = Vec::new();
        for u in arr(c, "redirectUris").iter().filter_map(Value::as_str) {
            if u.starts_with('/') {
                w.push(format!("client '{id}': relative redirect URI '{u}' dropped (list full URLs)"));
            } else if let Some(problem) = redirect_uri_problem(u) {
                w.push(format!("client '{id}': redirect URI dropped: {problem}"));
            } else {
                uris.push(u.to_string());
            }
        }
        if public && uris.is_empty() {
            w.push(format!("client '{id}': public client without a usable redirect URI, skipped"));
            continue;
        }
        let secret = if public {
            None
        } else {
            match s(c, "secret") {
                Some(sec) if sec != MASKED && !sec.is_empty() => Some(sec.to_string()),
                _ => {
                    let g = crypto::random_token(24);
                    w.push(format!("client '{id}': secret missing or masked in the export; generated a new one, update the application"));
                    Some(g)
                }
            }
        };
        clients.push(ClientSpec { client_id: id.to_string(), secret, public, redirect_uris: uris, web_origins: vec![], roles: vec![], audience: None });
    }
    if builtin > 0 {
        w.push(format!("skipped {builtin} Keycloak built-in client(s) (account, admin-cli, ...)"));
    }

    // ---- users (from every document: split exports keep them in <realm>-users-N.json) ----
    let mut users = Vec::new();
    let (mut no_pw, mut totp, mut fed, mut svc) = (0, 0, 0, 0);
    for doc in docs {
        for u in arr(doc, "users") {
            if u.get("serviceAccountClientId").is_some() || s(u, "username").map_or(false, |n| n.starts_with("service-account-")) {
                svc += 1;
                continue;
            }
            let Some(name) = s(u, "username") else {
                w.push("a user entry without 'username' was skipped".into());
                continue;
            };
            let mut password_hash: Option<String> = None;
            for cred in arr(u, "credentials") {
                match s(cred, "type") {
                    Some("password") => {
                        if let Some(plain) = s(cred, "value") {
                            password_hash = Some(crypto::hash_password(plain));
                            continue;
                        }
                        let (sec, data) = (embedded(cred, "secretData"), embedded(cred, "credentialData"));
                        // current exports use secretData/credentialData; older ones the deprecated top-level fields
                        let value = sec.as_ref().and_then(|x| s(x, "value")).or_else(|| s(cred, "hashedSaltedValue"));
                        let salt = sec.as_ref().and_then(|x| s(x, "salt")).or_else(|| s(cred, "salt"));
                        let iters = data
                            .as_ref()
                            .and_then(|x| x.get("hashIterations").and_then(Value::as_u64))
                            .or_else(|| cred.get("hashIterations").and_then(Value::as_u64));
                        let alg = data.as_ref().and_then(|x| s(x, "algorithm")).or_else(|| s(cred, "algorithm"));
                        match (value, salt, iters, alg) {
                            (Some(v), Some(sa), Some(i), Some(a)) => {
                                match crypto::kc_pbkdf2_from_keycloak(a, i.min(u32::MAX as u64) as u32, sa, v) {
                                    Ok(h) => password_hash = Some(h),
                                    Err(e) => w.push(format!("user '{name}': password not imported ({e}); a reset is needed")),
                                }
                            }
                            _ => w.push(format!("user '{name}': password credential is incomplete; a reset is needed")),
                        }
                    }
                    Some("otp") | Some("totp") | Some("hotp") => totp += 1,
                    _ => {}
                }
            }
            if password_hash.is_none() {
                no_pw += 1;
            }
            if !arr(u, "federatedIdentities").is_empty() {
                fed += 1;
            }
            users.push(UserSpec {
                username: name.to_string(),
                email: s(u, "email").filter(|e| !e.is_empty()).map(String::from),
                password: None,
                password_hash,
                enabled: b(u, "enabled").unwrap_or(true),
                roles: vec![],
                groups: vec![],
            });
        }
    }
    if svc > 0 {
        w.push(format!("skipped {svc} service-account user(s); clients with a secret can use client_credentials directly"));
    }
    if no_pw > 0 {
        w.push(format!("{no_pw} user(s) have no importable password and cannot sign in until a password is set"));
    }
    if totp > 0 {
        w.push(format!("{totp} OTP credential(s) ignored; those users will need to enrol again once TOTP lands"));
    }
    if fed > 0 {
        w.push(format!("{fed} user(s) have federated identities (social/broker logins), which were ignored"));
    }
    if clients.iter().any(|c| c.secret.is_some()) {
        w.push("the generated YAML contains client secrets: keep it out of version control or move them to a secret store".into());
    }

    let spec = RealmSpec {
        realm,
        display_name: s(realm_doc, "displayName").filter(|d| !d.is_empty()).map(String::from),
        access_token_ttl_secs: access,
        refresh_token_ttl_secs: refresh,
        require_totp: false,
        roles: vec![],
        groups: vec![],
        clients,
        users,
        identity_providers: vec![],
    };
    Ok(Import { spec, warnings: w })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn export() -> Vec<Value> {
        let cred = |alg: &str, val: &str| {
            json!([{
                "type": "password",
                "secretData": format!("{{\"value\":\"{val}\",\"salt\":\"AAECAwQFBgcICQoLDA0ODw==\",\"additionalParameters\":{{}}}}"),
                "credentialData": format!("{{\"hashIterations\":1000,\"algorithm\":\"{alg}\",\"additionalParameters\":{{}}}}")
            }])
        };
        vec![
            json!({
                "realm": "acme", "displayName": "Acme", "enabled": true,
                "accessTokenLifespan": 600, "ssoSessionMaxLifespan": 36000,
                "roles": {"realm": [{"name": "admin"}]}, "groups": [{"name": "staff"}],
                "clients": [
                    {"clientId": "account", "enabled": true},
                    {"clientId": "spa", "publicClient": true, "enabled": true,
                     "redirectUris": ["https://app.acme.test/*", "https://app.acme.test/cb", "/relative"]},
                    {"clientId": "api", "publicClient": false, "secret": "**********", "serviceAccountsEnabled": true, "redirectUris": []},
                    {"clientId": "old", "enabled": false, "publicClient": true, "redirectUris": ["https://x.test/cb"]}
                ]
            }),
            json!({"realm": "acme", "users": [
                {"username": "alice", "email": "alice@acme.test", "enabled": true,
                 "credentials": cred("pbkdf2-sha256", "yRTMTwbMbo9G0VfjobWqerzuuxe7BETNTErBbKKumGQ=")},
                {"username": "bob", "credentials": [
                    {"type": "password", "hashedSaltedValue": "yRTMTwbMbo9G0VfjobWqerzuuxe7BETNTErBbKKumGQ=",
                     "salt": "AAECAwQFBgcICQoLDA0ODw==", "hashIterations": 1000, "algorithm": "pbkdf2-sha256"},
                    {"type": "otp"}]},
                {"username": "carol", "credentials": cred("argon2", "AAAA")},
                {"username": "service-account-api"}
            ]}),
        ]
    }

    #[test]
    fn imports_realm_clients_and_users() {
        let imp = from_keycloak(&export(), None).unwrap();
        let spec = &imp.spec;
        spec.validate().unwrap_or_else(|e| panic!("{e}"));
        assert_eq!((spec.access_token_ttl_secs, spec.refresh_token_ttl_secs), (600, 36000));
        let ids: Vec<_> = spec.clients.iter().map(|c| c.client_id.as_str()).collect();
        assert_eq!(ids, ["spa", "api"], "built-in and disabled clients are skipped");
        assert_eq!(spec.clients[0].redirect_uris, ["https://app.acme.test/cb"], "wildcard and relative URIs dropped");
        assert!(spec.clients[1].secret.as_deref().map_or(false, |x| x.len() > 20), "masked secret replaced");
        let names: Vec<_> = spec.users.iter().map(|u| u.username.as_str()).collect();
        assert_eq!(names, ["alice", "bob", "carol"], "service accounts are skipped");

        for u in &spec.users[..2] {
            let h = u.password_hash.as_deref().expect("hash imported");
            assert!(crypto::verify_password("correct horse", h));
            assert!(!crypto::verify_password("nope", h));
        }
        assert!(spec.users[2].password_hash.is_none(), "argon2 hashes are reported, not guessed");

        let all = imp.warnings.join("\n");
        for needle in ["wildcard", "relative redirect URI", "masked", "disabled in Keycloak", "OTP", "argon2", "'roles'", "'groups'", "built-in", "service-account"] {
            assert!(all.contains(needle), "missing warning about {needle}:\n{all}");
        }
    }

    #[test]
    fn output_roundtrips_through_yaml() {
        let imp = from_keycloak(&export(), None).unwrap();
        let back = RealmSpec::from_yaml(&imp.spec.to_yaml()).unwrap();
        back.validate().unwrap();
        assert_eq!(back.users.len(), 3);
    }

    #[test]
    fn needs_a_realm() {
        assert!(from_keycloak(&[json!({"users": []})], None).is_err());
    }
}
