//! Pre-login CSRF protection for password forms.
//!
//! A random host-only cookie is paired with an HMAC-signed hidden form value. The value is bound to
//! the form purpose, realm and serialized authorization request, so a token minted for one flow cannot
//! authorise another one.
use crate::Shared;
use axum::http::HeaderMap;
use rampart_core::csrf;

pub const COOKIE: &str = "rampart_preauth";
pub const OIDC_LOGIN: &str = "oidc-login";
pub const ACCOUNT_LOGIN: &str = "account-login";
const TTL_SECS: i64 = 3600;

pub fn cookie_value<'a>(h: &'a HeaderMap) -> Option<&'a str> {
    h.get(axum::http::header::COOKIE)?.to_str().ok()?.split(';').filter_map(|c| c.trim().split_once('=')).find(|(k, _)| *k == COOKIE).map(|(_, v)| v)
}

pub struct Issued {
    pub token: String,
    pub set_cookie: Option<String>,
}

pub fn issue(st: &Shared, h: &HeaderMap, realm: &str, purpose: &str, context: &str) -> Issued {
    let i = csrf::issue(&st.csrf_secret, cookie_value(h), purpose, realm, context, TTL_SECS);
    let set_cookie = i.new_cookie.then(|| {
        format!(
            "{COOKIE}={}; Path=/realms/{realm}; HttpOnly; SameSite=Strict; Max-Age={TTL_SECS}{}",
            i.cookie,
            if st.secure_cookies() { "; Secure" } else { "" }
        )
    });
    Issued { token: i.token, set_cookie }
}

pub fn verify(st: &Shared, h: &HeaderMap, realm: &str, purpose: &str, context: &str, token: Option<&str>) -> bool {
    let Some(token) = token else { return false };
    csrf::verify(&st.csrf_secret, cookie_value(h), purpose, realm, context, token)
}

pub fn attach_cookie(resp: &mut axum::response::Response, issued: &Issued) {
    if let Some(c) = &issued.set_cookie {
        if let Ok(v) = c.parse() {
            resp.headers_mut().append(axum::http::header::SET_COOKIE, v);
        }
    }
}
