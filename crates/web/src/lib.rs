//! Server-rendered pages. No JS framework, no build step; themeable through CSS variables.

pub struct LoginView<'a> {
    pub realm_name: &'a str,
    /// Realm path segment; enables the passkey button when set.
    pub realm_slug: Option<&'a str>,
    pub error: Option<&'a str>,
    pub username: &'a str,
    pub hidden: &'a [(&'static str, String)],
    /// Social sign-in options as (label, href).
    pub social: &'a [(String, String)],
}

pub fn esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&#39;"),
            _ => o.push(c),
        }
    }
    o
}

/// Base64-encoded SHA-256 of [`CSS`], for use as a CSP hash-source. Recompute this whenever the
/// stylesheet changes: `sha256(CSS)`, base64 encoded.
pub const STYLE_CSP_HASH: &str = "sha256-qVnqEcHxSTE2/+tptcfesbUQg70gugKQ0m6kAIATeTQ=";

const CSS: &str = r#":root{--accent:#2f5bea;--accent-fg:#fff;--bg:#f4f6fb;--card:#fff;--fg:#14171f;--muted:#5b6475;--border:#d7dbe4;--err:#b3261e;--radius:12px}
@media(prefers-color-scheme:dark){:root{--bg:#0f1115;--card:#181b22;--fg:#eceff5;--muted:#9aa3b5;--border:#2b303b;--err:#ff8a80}}
*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;background:var(--bg);color:var(--fg);font:16px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
main{width:min(26rem,calc(100vw - 2rem));background:var(--card);border:1px solid var(--border);border-radius:var(--radius);padding:2rem}
h1{font-size:1.35rem;margin:0 0 .25rem}p.sub{margin:0 0 1.5rem;color:var(--muted)}
label{display:block;font-weight:600;margin:1rem 0 .25rem}
input{width:100%;padding:.7rem .8rem;border:1px solid var(--border);border-radius:8px;background:transparent;color:inherit;font:inherit}
input:focus-visible,button:focus-visible{outline:3px solid color-mix(in srgb,var(--accent) 45%,transparent);outline-offset:1px}
button{width:100%;margin-top:1.5rem;padding:.8rem;border:0;border-radius:8px;background:var(--accent);color:var(--accent-fg);font:inherit;font-weight:600;cursor:pointer}
a.btn{display:block;text-align:center;text-decoration:none;margin-top:.75rem;padding:.8rem;border-radius:8px;font-weight:600;border:1px solid var(--border);color:var(--accent)}
p.or{text-align:center;color:var(--muted);margin:1.25rem 0 0}
.secondary{background:transparent;color:var(--accent);border:1px solid var(--border);margin-top:.75rem}
h2{font-size:1.05rem;margin:1.5rem 0 .5rem}ul.keys{list-style:none;padding:0;margin:0}
ul.keys li{display:flex;justify-content:space-between;align-items:center;gap:1rem;padding:.6rem 0;border-top:1px solid var(--border)}
ul.keys button{width:auto;margin:0;padding:.4rem .8rem}small{color:var(--muted)}a{color:var(--accent)}
[hidden]{display:none!important}
main.wide{width:min(68rem,calc(100vw - 2rem))}body.top{place-items:start center;padding:1.5rem 0}
table{width:100%;border-collapse:collapse;font-size:.92rem}th,td{text-align:left;padding:.5rem .5rem;border-top:1px solid var(--border);vertical-align:top}
th{color:var(--muted);font-weight:600;border-top:0}
.pill{display:inline-block;padding:.05rem .5rem;border-radius:99px;font-size:.78rem;border:1px solid var(--border)}
.pill.off{color:var(--err)}.pill.on{color:#1a7f37}
header.bar{display:flex;gap:1rem;align-items:center;flex-wrap:wrap;margin:-.5rem 0 1rem;padding-bottom:.75rem;border-bottom:1px solid var(--border)}
header.bar strong{margin-right:auto}form.inline{display:inline;margin:0}
button.link{all:unset;color:var(--accent);cursor:pointer;text-decoration:underline}
button.sm{width:auto;margin:0;padding:.3rem .7rem;font-size:.85rem}
textarea{width:100%;min-height:22rem;padding:.7rem;border:1px solid var(--border);border-radius:8px;background:transparent;color:inherit;font:13px/1.5 ui-monospace,SFMono-Regular,Menlo,monospace}
.plan li{list-style:none;font-family:ui-monospace,monospace;font-size:.88rem}.plan{padding:0}
.ok{background:color-mix(in srgb,#1a7f37 14%,transparent);border-radius:8px;padding:.6rem .8rem;margin:.5rem 0}
.warn{background:color-mix(in srgb,#b08800 14%,transparent);border-radius:8px;padding:.6rem .8rem;margin:.5rem 0}
code.secret{display:block;padding:.7rem;border:1px dashed var(--border);border-radius:8px;word-break:break-all;margin:.5rem 0}
.row{display:flex;gap:.5rem;flex-wrap:wrap;align-items:end}.row>*{flex:1;min-width:9rem}.row button{flex:0 0 auto}.mt04{margin-top:.4rem}.mt075{margin-top:.75rem}.prewrap{margin:0;white-space:pre-wrap}
.qr{display:inline-block;background:#fff;padding:.7rem;border-radius:8px;border:1px solid var(--border);line-height:0}.qr svg{width:11rem;height:11rem}
.err{background:color-mix(in srgb,var(--err) 12%,transparent);color:var(--err);border-radius:8px;padding:.6rem .8rem;margin-bottom:.5rem}"#;

pub fn page(title: &str, body: &str) -> String {
    shell(title, body)
}

/// Wide layout for the admin console.
pub fn page_wide(title: &str, body: &str) -> String {
    shell(title, body).replace("<body><main>", "<body class=\"top\"><main class=\"wide\">")
}

fn shell(title: &str, body: &str) -> String {
    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
<meta name=\"referrer\" content=\"no-referrer\"><title>{}</title><style>{}</style></head><body><main>{}</main></body></html>",
        esc(title),
        CSS,
        body
    )
}

pub fn login_page(v: &LoginView) -> String {
    let mut b = format!("<h1>Sign in</h1><p class=\"sub\">{}</p>", esc(v.realm_name));
    if let Some(err) = v.error {
        b.push_str(&format!("<div class=\"err\" role=\"alert\">{}</div>", esc(err)));
    }
    b.push_str("<div class=\"err\" id=\"pk-err\" role=\"alert\" hidden></div><form method=\"post\" action=\"\">");
    for (k, val) in v.hidden {
        b.push_str(&format!("<input type=\"hidden\" name=\"{}\" value=\"{}\">", k, esc(val)));
    }
    b.push_str(&format!(
        "<label for=\"u\">Username</label><input id=\"u\" name=\"username\" value=\"{}\" autocomplete=\"username\" autocapitalize=\"none\" spellcheck=\"false\" required {}>\
<label for=\"p\">Password</label><input id=\"p\" name=\"password\" type=\"password\" autocomplete=\"current-password\" required {}>\
<button type=\"submit\">Sign in</button>{}</form>",
        esc(v.username),
        if v.username.is_empty() { "autofocus" } else { "" },
        if v.username.is_empty() { "" } else { "autofocus" },
        passkey_button(v.realm_slug),
    ));
    b.push_str(&social_html(v.social));
    if let Some(slug) = v.realm_slug {
        b.push_str(&format!("<script src=\"/realms/{}/static/passkey.js\" defer></script>", esc(slug)));
    }
    shell("Sign in", &b)
}

fn social_html(links: &[(String, String)]) -> String {
    if links.is_empty() {
        return String::new();
    }
    let mut s = String::from("<p class=\"or\">or</p>");
    for (label, href) in links {
        s.push_str(&format!("<a class=\"btn\" href=\"{}\">{}</a>", esc(href), esc(label)));
    }
    s
}

/// Asks the person to prove they own the local account an external identity matches.
pub fn link_page(realm_name: &str, provider: &str, email: &str, username: &str, ticket: &str, action: &str, error: Option<&str>) -> String {
    let e = error.map(|m| format!("<div class=\"err\" role=\"alert\">{}</div>", esc(m))).unwrap_or_default();
    shell(
        "Link your account",
        &format!(
            "<h1>Link your {p} account</h1><p class=\"sub\">{r}</p>{e}\
<p>The {p} account <strong>{em}</strong> matches the existing account <strong>{u}</strong>. Enter that account's password once to link them; afterwards {p} signs you in directly.</p>\
<form method=\"post\" action=\"{a}\"><input type=\"hidden\" name=\"ticket\" value=\"{t}\">\
<label for=\"u\">Username</label><input id=\"u\" name=\"username\" value=\"{u}\" autocomplete=\"username\" autocapitalize=\"none\" required>\
<label for=\"p\">Password</label><input id=\"p\" name=\"password\" type=\"password\" autocomplete=\"current-password\" required autofocus>\
<button type=\"submit\">Link and sign in</button></form>",
            p = esc(provider),
            r = esc(realm_name),
            em = esc(email),
            u = esc(username),
            a = esc(action),
            t = esc(ticket),
        ),
    )
}

fn passkey_button(slug: Option<&str>) -> String {
    match slug {
        Some(s) => {
            let base = format!("/realms/{}/protocol/openid-connect/passkey", esc(s));
            format!(
                "<button type=\"button\" id=\"pk-login\" class=\"secondary\" hidden data-start=\"{base}/start\" data-finish=\"{base}/finish\">Sign in with a passkey</button>"
            )
        }
        None => String::new(),
    }
}

pub struct PasskeyRow {
    pub id: String,
    pub name: String,
    pub created: String,
}

pub struct TotpSummary {
    pub enabled: bool,
    pub recovery_count: usize,
}

/// `YYYY-MM-DD` from unix seconds (UTC).
pub fn ymd(secs: i64) -> String {
    let z = secs.div_euclid(86400) + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    format!("{y:04}-{m:02}-{d:02}")
}

/// `YYYY-MM-DD HH:MM:SS` (UTC) from unix seconds.
pub fn ymdhms(secs: i64) -> String {
    let t = secs.rem_euclid(86400);
    format!("{} {:02}:{:02}:{:02}", ymd(secs), t / 3600, (t % 3600) / 60, t % 60)
}

pub fn account_login_page(realm_name: &str, slug: &str, error: Option<&str>, username: &str, csrf: &str) -> String {
    let mut b = format!("<h1>Your account</h1><p class=\"sub\">{}</p>", esc(realm_name));
    if let Some(e) = error {
        b.push_str(&format!("<div class=\"err\" role=\"alert\">{}</div>", esc(e)));
    }
    let _ = slug;
    b.push_str(&format!(
        "<form method=\"post\" action=\"\"><input type=\"hidden\" name=\"csrf\" value=\"{}\"><label for=\"u\">Username</label><input id=\"u\" name=\"username\" value=\"{}\" autocomplete=\"username\" autocapitalize=\"none\" spellcheck=\"false\" required autofocus>\
<label for=\"p\">Password</label><input id=\"p\" name=\"password\" type=\"password\" autocomplete=\"current-password\" required><button type=\"submit\">Sign in</button></form>",
        esc(csrf),
        esc(username)
    ));
    shell("Your account", &b)
}

pub fn account_page(realm_name: &str, slug: &str, username: &str, keys: &[PasskeyRow], totp: &TotpSummary, csrf: &str) -> String {
    let slug = esc(slug);
    let csrf = esc(csrf);
    let mut b =
        format!("<h1>Your account</h1><p class=\"sub\">{} · signed in as <strong>{}</strong></p><h2>Passkeys</h2>", esc(realm_name), esc(username));
    if keys.is_empty() {
        b.push_str("<p class=\"sub\">No passkeys yet. Add one to sign in with your fingerprint, face or security key.</p>");
    } else {
        b.push_str("<ul class=\"keys\">");
        for k in keys {
            b.push_str(&format!(
                "<li><span>{} <small>added {}</small></span><button type=\"button\" class=\"secondary\" data-delete=\"{}\" data-url=\"/realms/{slug}/account/passkeys/delete\">Remove</button></li>",
                esc(&k.name),
                esc(&k.created),
                esc(&k.id)
            ));
        }
        b.push_str("</ul>");
    }
    b.push_str(&format!(
        "<div id=\"pk-add\" hidden><label for=\"pk-name\">Name this passkey</label><input id=\"pk-name\" maxlength=\"64\" placeholder=\"e.g. Work laptop\"><button type=\"button\" id=\"add-passkey\" data-start=\"/realms/{slug}/account/passkeys/register/start\" data-finish=\"/realms/{slug}/account/passkeys/register/finish\">Add a passkey</button></div><p class=\"sub\" id=\"pk-unsupported\" hidden>This browser does not support passkeys.</p><div class=\"err\" id=\"pk-err\" role=\"alert\" hidden></div>"
    ));
    b.push_str("<h2>Authenticator app</h2>");
    if totp.enabled {
        b.push_str(&format!(
            "<p class=\"sub\">Enabled · {} recovery code{} remaining.</p><form method=\"post\" action=\"/realms/{slug}/account/totp/recovery\"><input type=\"hidden\" name=\"csrf\" value=\"{csrf}\"><label for=\"rc\">Current authenticator code</label><input id=\"rc\" name=\"code\" inputmode=\"numeric\" autocomplete=\"one-time-code\" required><button class=\"secondary\" type=\"submit\">Generate new recovery codes</button></form><form method=\"post\" action=\"/realms/{slug}/account/totp/disable\" class=\"mt075\"><input type=\"hidden\" name=\"csrf\" value=\"{csrf}\"><label for=\"dc\">Current authenticator or recovery code</label><input id=\"dc\" name=\"code\" autocomplete=\"one-time-code\" required><button class=\"secondary\" type=\"submit\">Disable authenticator sign-in</button></form>",
            totp.recovery_count,
            if totp.recovery_count == 1 { "" } else { "s" }
        ));
    } else {
        b.push_str(&format!(
            "<p class=\"sub\">Add a one-time code from an authenticator app as a second factor after your password.</p><form method=\"post\" action=\"/realms/{slug}/account/totp/start\"><input type=\"hidden\" name=\"csrf\" value=\"{csrf}\"><button class=\"secondary\" type=\"submit\">Set up an authenticator app</button></form>"
        ));
    }
    b.push_str(&format!(
        "<p><a href=\"/realms/{slug}/protocol/openid-connect/logout\">Sign out</a></p><script src=\"/realms/{slug}/static/passkey.js\" defer></script>"
    ));
    shell("Your account", &b)
}

/// SVG QR code for an otpauth URL, rendered locally without a network service.
pub fn qr_svg(data: &str) -> String {
    qrcode::QrCode::new(data.as_bytes()).map(|q| q.render::<qrcode::render::svg::Color>().min_dimensions(220, 220).build()).unwrap_or_default()
}

/// Second-factor form shown after a correct password. The ticket is the single-use pending-login id.
pub fn totp_challenge_page(realm_name: &str, slug: &str, ticket: &str, error: Option<&str>) -> String {
    let e = error.map(|m| format!("<div class=\"err\" role=\"alert\">{}</div>", esc(m))).unwrap_or_default();
    shell(
        "Enter your security code",
        &format!(
            "<h1>Two-factor sign-in</h1><p class=\"sub\">{}</p>{e}<p>Enter the current code from your authenticator app. If you cannot access it, use a recovery code.</p>\
<form method=\"post\" action=\"/realms/{}/mfa/verify\"><input type=\"hidden\" name=\"ticket\" value=\"{}\">\
<label for=\"c\">Authenticator or recovery code</label><input id=\"c\" name=\"code\" autocomplete=\"one-time-code\" autocapitalize=\"none\" spellcheck=\"false\" required autofocus>\
<button type=\"submit\">Continue</button></form>",
            esc(realm_name),
            esc(slug),
            esc(ticket)
        ),
    )
}

/// Authenticator enrollment. `qr_svg` is generated locally by the qrcode crate and is not user HTML.
pub fn totp_enroll_page(realm_name: &str, slug: &str, ticket: &str, secret: &str, otpauth_url: &str, qr_svg: &str, error: Option<&str>) -> String {
    let e = error.map(|m| format!("<div class=\"err\" role=\"alert\">{}</div>", esc(m))).unwrap_or_default();
    let grouped = secret.chars().collect::<Vec<_>>().chunks(4).map(|c| c.iter().collect::<String>()).collect::<Vec<_>>().join(" ");
    shell(
        "Set up your authenticator",
        &format!(
            "<h1>Set up two-factor sign-in</h1><p class=\"sub\">{}</p>{e}<p>Scan this code with your authenticator app, or enter the setup key manually.</p>\
<p class=\"qr\">{}</p><code class=\"secret\">{}</code><p><small><a href=\"{}\">Open in an authenticator app on this device</a></small></p>\
<form method=\"post\" action=\"/realms/{}/mfa/enroll\"><input type=\"hidden\" name=\"ticket\" value=\"{}\">\
<label for=\"c\">Enter the code shown by the app</label><input id=\"c\" name=\"code\" inputmode=\"numeric\" autocomplete=\"one-time-code\" required autofocus>\
<button type=\"submit\">Enable and continue</button></form>",
            esc(realm_name),
            qr_svg,
            esc(&grouped),
            esc(otpauth_url),
            esc(slug),
            esc(ticket)
        ),
    )
}

/// One-time display of recovery codes. Continuing consumes the pending enrollment/challenge ticket.
pub fn recovery_codes_page(realm_name: &str, slug: &str, ticket: &str, codes: &[String]) -> String {
    let list = codes.iter().map(|c| format!("<li><code>{}</code></li>", esc(c))).collect::<Vec<_>>().join("");
    shell(
        "Save your recovery codes",
        &format!(
            "<h1>Save your recovery codes</h1><p class=\"sub\">{}</p><div class=\"warn\">These codes are shown only once. Each works once. Store them somewhere safe; they are the way in if your authenticator is lost.</div>\
<ul class=\"keys\">{list}</ul><form method=\"post\" action=\"/realms/{}/mfa/continue\"><input type=\"hidden\" name=\"ticket\" value=\"{}\"><button type=\"submit\">I saved them — continue</button></form>",
            esc(realm_name),
            esc(slug),
            esc(ticket)
        ),
    )
}

pub const PASSKEY_JS: &str = include_str!("passkey.js");

pub fn error_page(title: &str, detail: &str) -> String {
    shell(title, &format!("<h1>{}</h1><p class=\"sub\">{}</p>", esc(title), esc(detail)))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ymd_known_dates() {
        assert_eq!(ymd(0), "1970-01-01");
        assert_eq!(ymd(1_795_000_000), "2026-11-18");
    }

    #[test]
    fn escapes_user_input() {
        let hidden = [("state", "\"><script>x</script>".to_string())];
        let html = login_page(&LoginView {
            realm_name: "<b>",
            realm_slug: None,
            error: Some("<i>"),
            username: "\"",
            hidden: &hidden,
            social: &[("<b>".into(), "/x?a=1&b=2".into())],
        });
        assert!(!html.contains("<script>x"));
        assert!(!html.contains("<b>"));
    }
}
