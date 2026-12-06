//! Stateless pre-login CSRF tokens.
//!
//! The token is an HMAC over a browser cookie, purpose, audience (usually the realm), expiry and
//! optional context such as the authorization request. Because the HMAC key never leaves the server,
//! even an attacker who can plant a cookie cannot mint the matching form token.
use crate::crypto;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use hmac::{Hmac, Mac};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

pub struct Issued {
    pub cookie: String,
    pub token: String,
    /// False when the browser already supplied the cookie that was reused.
    pub new_cookie: bool,
}

fn mac(secret: &str, parts: &[&str]) -> String {
    let mut h = HmacSha256::new_from_slice(secret.as_bytes()).expect("HMAC accepts keys of any length");
    for p in parts {
        h.update(p.len().to_string().as_bytes());
        h.update(b":");
        h.update(p.as_bytes());
        h.update(b";");
    }
    URL_SAFE_NO_PAD.encode(h.finalize().into_bytes())
}

fn sign(secret: &str, purpose: &str, audience: &str, cookie: &str, expires: i64, context: &str) -> String {
    let exp = expires.to_string();
    format!("{expires}.{}", mac(secret, &["rampart-csrf-v1", purpose, audience, cookie, &exp, context]))
}

pub fn issue_at(secret: &str, existing_cookie: Option<&str>, purpose: &str, audience: &str, context: &str, ttl_secs: i64, now: i64) -> Issued {
    let (cookie, new_cookie) = match existing_cookie.filter(|c| !c.is_empty()) {
        Some(c) => (c.to_string(), false),
        None => (crypto::random_token(32), true),
    };
    let expires = now + ttl_secs;
    let token = sign(secret, purpose, audience, &cookie, expires, context);
    Issued { cookie, token, new_cookie }
}

pub fn issue(secret: &str, existing_cookie: Option<&str>, purpose: &str, audience: &str, context: &str, ttl_secs: i64) -> Issued {
    issue_at(secret, existing_cookie, purpose, audience, context, ttl_secs, crypto::now())
}

pub fn verify_at(secret: &str, cookie: Option<&str>, purpose: &str, audience: &str, context: &str, token: &str, now: i64) -> bool {
    let Some(cookie) = cookie.filter(|c| !c.is_empty()) else { return false };
    let Some((exp, _)) = token.split_once('.') else { return false };
    let Ok(expires) = exp.parse::<i64>() else { return false };
    if expires < now {
        return false;
    }
    crypto::ct_eq(token, &sign(secret, purpose, audience, cookie, expires, context))
}

pub fn verify(secret: &str, cookie: Option<&str>, purpose: &str, audience: &str, context: &str, token: &str) -> bool {
    verify_at(secret, cookie, purpose, audience, context, token, crypto::now())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn issue_verify_and_tamper_cases() {
        let i = issue_at("secret", None, "login", "demo", "ctx", 60, 1000);
        assert!(i.new_cookie);
        assert!(verify_at("secret", Some(&i.cookie), "login", "demo", "ctx", &i.token, 1001));
        assert!(!verify_at("secret", None, "login", "demo", "ctx", &i.token, 1001), "cookie required");
        assert!(!verify_at("secret", Some("other"), "login", "demo", "ctx", &i.token, 1001), "bound to cookie");
        assert!(!verify_at("secret", Some(&i.cookie), "admin", "demo", "ctx", &i.token, 1001), "bound to purpose");
        assert!(!verify_at("secret", Some(&i.cookie), "login", "other", "ctx", &i.token, 1001), "bound to audience");
        assert!(!verify_at("secret", Some(&i.cookie), "login", "demo", "other", &i.token, 1001), "bound to context");
        assert!(!verify_at("secret", Some(&i.cookie), "login", "demo", "ctx", &i.token, 1061), "expired");
        assert!(!verify_at("wrong", Some(&i.cookie), "login", "demo", "ctx", &i.token, 1001), "keyed");
    }

    #[test]
    fn existing_cookie_is_reused() {
        let i = issue_at("secret", Some("known"), "login", "demo", "", 60, 1000);
        assert!(!i.new_cookie && i.cookie == "known");
    }
}
