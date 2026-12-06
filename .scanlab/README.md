# Security scanlab

Evidence and small probes for the internal security review run on **2026-12-06** after the login-CSRF,
`jsonwebtoken`, browser hardening, and TOTP second-factor implementation.

This is a scan artifact, not a production deployment example. The realm, users, passwords, client secret, and
admin token are disposable test values.

## Scope

Covered:

- unauthenticated OIDC authorization/login pages and protocol validation;
- a browser-shaped password login, authorization-code replay, refresh rotation, and refresh-token reuse;
- unauthenticated admin login/API behavior;
- cross-origin passkey JSON requests;
- reflected input escaping and security response headers;
- ZAP passive and active scan rules reachable from the scan targets;
- a real Chromium browser end-to-end passkey run: rendered pages, password login, `navigator.credentials.create`,
  sign-out, `navigator.credentials.get`, and arrival at the registered OIDC client redirect;
- a browser-shaped TOTP run: voluntary enrollment, QR/manual-secret rendering, activation, one-time recovery display,
  authenticator login, replay rejection, and recovery-code replay rejection.

Not covered:

- an independent security audit or OpenID Connect conformance certification;
- real Google/Microsoft sign-in, hardware passkeys/platform biometrics, non-Chromium browsers, or interactive browser UX;
- authenticated admin-console scanning beyond the login/session boundary;
- DOM XSS scanning with a browser harness and OAST-only vulnerability classes;
- load, soak, multi-instance, or production TLS/proxy behavior.

## Files

- `realm.yaml` — disposable scan realm imported into the test server.
- `probe.sh` / `manual-probe.txt` — curl probes for headers, CSRF refusal, redirect validation, auth gates,
  cross-origin passkey refusal, and reflected-input escaping.
- `flowprobe.py` / `flowprobe.out` — browser-shaped OIDC flow. It first proves that a CSRF-less password POST is
  refused, then reads the real form/cookie, signs in, redeems the code, checks replay rejection, userinfo,
  refresh rotation, and family revocation after refresh-token reuse.
- `totpprobe.py` / `totpprobe.out` � browser-shaped TOTP probe. It signs in, extracts the enrollment CSRF token,
  activates an authenticator against the live session, captures the one-time recovery-code page, verifies that
  password login stops at the second-factor challenge, rejects wrong and replayed authenticator codes, accepts a
  fresh code, accepts a recovery code once, and rejects its replay.
- `browser/browserprobe.mjs` plus `browser/package*.json` — Playwright-core browser probe. It uses Chrome's CDP
  WebAuthn virtual authenticator, so the real browser WebAuthn implementation is exercised without a human touch.
- `browserprobe.json` — structured passing Chrome 158 browser evidence; the terminal output is not duplicated.
- `zap-auth.md` — canonical ZAP report seeded at the OIDC authorization URL.
- `zap-admin.md` — canonical ZAP report seeded at the admin sign-in page.
- `zap-full.md` — canonical ZAP report seeded at the server root.
- `run-zap.sh` — exact ZAP invocations, for use against a fresh disposable scan container.

The ZAP scans used `ghcr.io/zaproxy/zaproxy:stable` (ZAP 2.17.1) with the active scanner limited to two threads
per host and four minutes per scan. The Markdown reports are the canonical committed artifacts; duplicate HTML/JSON
renderings, repetitive scanner stdout, and one-file-per-scan exit codes are intentionally not committed. The scans
were run with `-I`, so warning findings do not fail the command and the reports remain the source of truth. The
recorded runs all exited 0:

- OIDC authorization seed: 9 URLs, `PASS: 141`, `WARN-NEW: 2`, `FAIL-NEW: 0`.
- Admin sign-in seed: 6 URLs, `PASS: 142`, `WARN-NEW: 1`, `FAIL-NEW: 0`.
- Server-root seed: 4 URLs, `PASS: 143`, `WARN-NEW: 0`, `FAIL-NEW: 0`.

## Result summary

Manual probes:

- OIDC password POST without the pre-authentication CSRF token: **403**, no authorization redirect.
- Admin login POST without the pre-authentication CSRF token: **403**.
- Missing bearer token on userinfo/admin API: **401**.
- Unregistered redirect URI: **400**, no redirect to the attacker URI.
- Cross-origin passkey JSON POST: **403**.
- Reflected `state` payload remained HTML-escaped; no raw script appeared in the response.
- HTML/API responses carried `X-Content-Type-Options`, COOP/COEP/CORP, and a restrictive Permissions Policy.

Browser-shaped TOTP probe:

- Enrollment/activation and one-time recovery display succeeded.
- Wrong and replayed authenticator codes: **401**; fresh authenticator code: **303**.
- Recovery code accepted once; replayed recovery code: **401**.

Browser-shaped flow probe:

- CSRF-less login: **403**.
- Real form/cookie login: **303** with an authorization code.
- Code redemption/userinfo/first refresh: **200**.
- Authorization-code replay: **400**.
- Refresh-token reuse: **400**, and the replacement token was revoked with the family.

Real-browser probe (headless Chrome 158.0.8127.37):

- The OIDC login page rendered, the CSP-approved inline stylesheet applied, and `passkey.js` revealed the passkey button.
- Password login to the account page succeeded with the CSRF-bound browser form.
- `navigator.credentials.create` registered a passkey in Chrome's virtual authenticator; the account page listed it after reload.
- Logout cleared the session.
- `navigator.credentials.get` completed passkey sign-in and reached the registered client callback with a fresh authorization
  code and matching state.
- Chrome reported **0 console errors** and Rampart returned **0 unexpected HTTP >=400 responses** during the run.

ZAP:

- No high-severity alerts and no active-scan exploit alerts.
- `Absence of Anti-CSRF Tokens` no longer appears on the OIDC or admin login forms.
- `CSP: style-src unsafe-inline` no longer appears; the stylesheet is allowed by SHA-256 hash.
- The previous missing-header alerts (`X-Content-Type-Options`, Permissions Policy, COOP/COEP/CORP) no longer appear.
- One deliberate medium remains on the OIDC login page: `form-action` is not defined. `form-action` has no
  `default-src` fallback, but browsers are inconsistent about applying it to the redirect after a form submission,
  and an OIDC provider must be able to redirect to registered client origins after login. The admin console, which
  has no such redirect requirement, does set `form-action 'self'`.
- The remaining low/informational items were reviewed as scan noise or non-sensitive disclosure: the Unix timestamp
  is the visible expiry inside the HMAC-signed pre-login CSRF token; cacheability findings concern non-sensitive
  404/robots/sitemap-style responses; reflected user-controlled attributes are HTML-escaped and were manually probed.

## Reproducing

The exact container plumbing is machine-specific, but the scan procedure is:

1. Build a Linux `rampart` binary and run it on an isolated Docker network with `realm.yaml`:

   ```sh
   rampart serve --db /tmp/scan.db --listen 0.0.0.0:8080 \
     --issuer-base http://rampart-scan-target:8080 \
     --admin-token scan-admin-token-not-real --apply /realm.yaml
   ```

2. Run `probe.sh` in a curl-capable container attached to the same network.
3. Run `flowprobe.py` and `totpprobe.py` in a Python container attached to the same network.
4. Run `SCANLAB_HOST_PATH=/absolute/path/to/.scanlab ./run-zap.sh` (on Windows/MSYS, use the `/c/...` form).
5. For the browser probe, run a disposable server with the issuer visible to the browser as localhost
   (`--issuer-base http://localhost:8080`, with the port published if the server is in Docker), then:

   ```sh
   cd .scanlab/browser
   npm ci --ignore-scripts
   npm run probe
   ```

   `playwright-core` does not download a browser. Install Chrome/Edge/Chromium or set `CHROME_PATH`.
   Set `BROWSERPROBE_HEADED=1` to watch the run; the recorded evidence used the default headless mode.

Do not scan a production realm or reuse these credentials.
