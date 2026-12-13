# Rampart

**One binary, one database file: an OpenID Connect provider small enough to hold in your head.**

[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue)](LICENSE-MIT)
[![Rust: stable](https://img.shields.io/badge/rust-stable-orange)](https://www.rust-lang.org)

Rampart is an identity provider written in Rust. `cargo build --release` produces a single self-contained
executable: OpenID Connect with mandatory PKCE, TOTP two-factor sign-in, passkeys, social login, secrets sealed
at rest, realms described in YAML with a plan/apply workflow, and a server-rendered admin console that needs no JavaScript.

<p align="center">
  <img src="docs/login.png" alt="Sign-in page: password, passkey, Continue with Google and Microsoft" width="420">
</p>

> **Status: pre-1.0; internally security-tested, not independently reviewed.** It passes its own test suite and
> the documented internal security scanlab in [.scanlab](.scanlab/) (see [Verification](#verification)), but has had
> no external audit and no OpenID conformance run. Before production use, finish the remaining
> items marked *Security* in the [backlog](BACKLOG.md) and get an independent review.

## Highlights

| | |
|---|---|
| **OIDC done right** | Auth-code + PKCE S256 mandatory, refresh rotation, reuse revokes the whole token family, discovery, JWKS, introspection, RP-initiated logout |
| **Passwords, TOTP + passkeys** | argon2id, authenticator-app codes with one-use recovery codes, username-first WebAuthn with required user verification, throttling before hashing |
| **Social login** | Google, Microsoft, any OIDC issuer; links are keyed by provider subject, unverified e-mails are never trusted, linking needs a password proof |
| **Keys that stay sealed** | ES256 signing, scheduled rotation with a grace period; signing keys, provider secrets and TOTP secrets encrypted at rest under a master key |
| **Config as code** | YAML realm specs; `rampart apply --dry-run` prints a `+ ~ =` plan before anything writes |
| **Zero-JS admin** | Server-rendered console, CSRF-protected forms, audit log. No build step, no SPA |
| **Single binary** | SQLite inside, OpenSSL vendored: nothing to deploy but one file |
| **Keycloak escape hatch** | `rampart import-keycloak` converts realm exports, PBKDF2 password hashes included |

## Contents

[What works today](#what-works-today) | [Quickstart](#quickstart) | [Migrating from Keycloak](#migrating-from-keycloak) |
[Admin console and API](#admin-console-and-api) | [Social login](#social-login-google-microsoft-any-oidc-issuer) |
[Passkeys](#passkeys) | [Signing keys](#signing-keys) | [Configuration](#configuration) |
[HTTP endpoints](#http-endpoints) | [Defaults and limits](#defaults-and-limits) | [Deployment notes](#deployment-notes) |
[Architecture](#architecture) | [Verification](#verification) | [Known limitations](#known-limitations) |
[Backlog](BACKLOG.md) | [License](#license)

## What works today

**Protocol (OpenID Connect, Keycloak URL layout)**
- Authorization code flow with **mandatory PKCE (S256)**; refresh token and client-credentials grants.
- **RFC 8693 token exchange** (delegation only): a confidential client trades a user's access token for a
  short-lived one acting as that user, itself recorded in the `act` claim - how agents act "on behalf of".
- Realm **roles** and **groups** on users (and roles on client-credential service accounts), carried in tokens
  as Keycloak-compatible `realm_access.roles` and `groups` claims, and exposed on userinfo.
- **CORS on the token endpoint**, per client: browser apps whose origin is in the client's `web_origins` can
  call it directly. Off by default, exact-match, preflight included.
- Discovery, JWKS, userinfo, token introspection, RFC 7009 revocation, RP-initiated logout.
- `prompt=none` / `prompt=login`, SSO session cookie (8 h), silent re-authentication.
- ES256 signed tokens. **Signing keys rotate** (automatically every 90 days, or on demand): the old key stays in the
  JWKS until the tokens it signed have expired, so rotation never breaks a live session.
- **Signing keys can be encrypted at rest** with a master key (ChaCha20-Poly1305); the server refuses to start if the
  keys cannot be read.
- Refresh tokens rotate; **replaying a used one revokes the whole token family**. Tokens issued under an SSO session
  die with it on logout; `offline_access` tokens do not.

**Authentication**
- Passwords with argon2id; unknown users cost the same CPU as known ones.
- **TOTP two-factor authentication** (RFC 6238 authenticator apps) with one-use recovery codes. Users can enroll voluntarily;
  a realm can require it for password logins, with guided enrollment before the first login completes.
- Passkeys (WebAuthn), username-first, user verification required. Account page to add and remove them.
- Login throttling per account and per IP, checked before any password hashing; second-factor failures have their own account counter.
- **Social login: Google and Microsoft** (plus any standards-compliant OIDC issuer). See [Social login](#social-login-google-microsoft-any-oidc-issuer).
- Failed client-secret checks (`/token`, `/introspect`, `/revoke`) are throttled per client and source IP, and per source IP.

**Administration**
- Realms, clients and users described in YAML; `rampart apply [--dry-run]` prints a `+ ~ =` plan.
- Admin console (`/admin/ui`): realms, clients, users, spec editor with preview, audit log.
- User management: create, enable/disable, set password, reset TOTP, sign out everywhere, **delete** (with confirmation page).
- Client secret rotation (new secret shown once) and signing-key rotation.
- REST API with bearer token, same spec format and the same plan.
- Audit log of sign-ins, admin actions, passkey changes and token-reuse alarms (180 days).

**Migration**
- `rampart import-keycloak` converts a Keycloak realm export (`pbkdf2`, `pbkdf2-sha256`, `pbkdf2-sha512` hashes
  included) into a reviewable spec. Hashes are upgraded to argon2id at each user's first login.

## Quickstart

Requirements to build: Rust (developed on 1.91), a C compiler, `perl` and `make` (OpenSSL is compiled into the
binary, so no `libssl` is needed at runtime).

```sh
cargo build --release          # ./target/release/rampart

cat > realm.yaml <<'YAML'
realm: demo
display_name: Demo
clients:
  - client_id: web
    public: true
    redirect_uris: ["http://localhost:3000/cb"]
users:
  - username: alice
    email: alice@example.com
    password: change-me          # hashed on apply; use password_hash to commit safely
YAML

rampart apply realm.yaml --dry-run                # plan only
export RAMPART_ADMIN_TOKEN=$(openssl rand -hex 24)
rampart serve --apply realm.yaml                  # http://127.0.0.1:8080
```

Then open `http://localhost:8080/admin/ui` and sign in with the admin token. Point an OIDC client at
`http://localhost:8080/realms/demo/.well-known/openid-configuration`.

Passkeys need a domain name as issuer (`localhost` works, an IP address does not). See [Deployment notes](#deployment-notes).

### Spec file reference

```yaml
realm: demo                      # a-z 0-9 - _ (max 64)
display_name: Demo
access_token_ttl_secs: 300       # default 300, minimum 30
refresh_token_ttl_secs: 2592000  # default 30 days, must be >= access
require_totp: false              # true: password logins need an authenticator/recovery code
roles: [viewer, editor]          # realm roles, carried as realm_access.roles in tokens
groups: [staff]                  # groups, carried as the groups claim
clients:
  - client_id: web
    public: true                 # public clients: no secret, at least one redirect URI
    redirect_uris: ["https://app.example.com/cb"]
    web_origins: ["https://app.example.com"]   # browser origins allowed to call /token cross-origin
  - client_id: backend
    secret: s3cr3t               # confidential client; omit to keep the stored secret
    redirect_uris: []            # may be empty if it only uses client_credentials
    roles: []                    # service-account roles for its client_credentials tokens
    # audience: wikid            # resource server this client's access tokens are meant for
                               # (default: the client id itself; id tokens always keep the client id)
users:
  - username: alice
    email: alice@example.com
    password: plaintext          # OR password_hash (argon2 PHC or $kc-pbkdf2$...), not both
    enabled: true
    roles: [editor]              # must be declared in the realm's roles
    groups: [staff]              # must be declared in the realm's groups
identity_providers:              # optional, see "Social login"
  - alias: google
    kind: google                 # google | microsoft | oidc
    client_id: 1234.apps.googleusercontent.com
    client_secret: "..."         # omit to keep the stored one; sealed with the master key when set
    auto_create: true            # create a local account on first sign-in when nothing matches
    allowed_domains: [example.com]   # google: Workspace domain (hd); oidc: verified e-mail domain
```

Validation reports **all** problems at once and rejects unknown keys (typos). Redirect URIs must be exact,
`https` (or `http` on localhost), no wildcards, no fragments. `apply` is **additive**: anything missing from the
file is kept, never deleted.

## Migrating from Keycloak

```sh
kc.sh export --dir out                       # <realm>-realm.json + <realm>-users-N.json
rampart import-keycloak out/acme-realm.json out/acme-users-*.json -o acme.yaml
rampart apply acme.yaml --dry-run
rampart apply acme.yaml
```

The importer is based on Keycloak's own source (`RealmRepresentation`, `ClientRepresentation`,
`UserRepresentation`, `CredentialRepresentation`, `Pbkdf2PasswordHashProvider`). It prints a warning for everything it
could not carry over, so nothing disappears silently:

| Carried over | Reported and skipped |
|---|---|
| Realm name, display name, token lifetimes (`accessTokenLifespan`, `ssoSessionMaxLifespan`) | Roles, groups, client scopes, protocol mappers |
| Public and confidential clients, exact redirect URIs, secrets | Built-in clients, disabled and bearer-only clients, SAML clients |
| Users, emails, enabled flag | Wildcard and relative redirect URIs, implicit and direct-access grants |
| PBKDF2 password hashes (all three variants, old and new export layouts) | Argon2 hashes, non-default password padding, OTP credentials |
| Plaintext `value` credentials (hashed immediately) | Identity providers, federated identities, user federation |

Review the generated YAML before applying: it contains client secrets (masked secrets in an export are replaced
by newly generated ones, and you are told which). **Rampart is not a drop-in replacement for every Keycloak client**:
token claims differ (no `realm_access` roles), signing is ES256, PKCE is mandatory and the implicit and password
grants do not exist. Test each application against it.

## Admin console and API

The console is server-rendered HTML: no JavaScript, no build step. Every action is a plain form POST protected
by an HttpOnly `SameSite=Strict` session cookie **and** a per-session CSRF token. Sign-in is rate limited.

<p align="center">
  <img src="docs/admin.png" alt="Admin console: realm page with clients, users and signing keys" width="720">
</p>

| Page | Purpose |
|---|---|
| `/admin/ui` | Realms, create a realm |
| `/admin/ui/realms/{realm}` | Clients (rotate secret), users (enable/disable, password, TOTP reset, sign out everywhere, delete), add user, signing keys (status, rotate) |
| `/admin/ui/realms/{realm}/spec` | The realm as YAML; **Preview changes** shows the plan without writing, **Apply** writes |
| `/admin/ui/realms/{realm}/audit`, `/admin/ui/audit` | Audit log (per realm / all, including admin sign-ins) |

The spec editor never shows secrets or password hashes. Leaving them out of the file means "keep what is stored";
add `secret:` or `password:` to change them. After an apply it shows the stored state, not what you typed.

REST API (header `Authorization: Bearer <admin token>`):

```sh
curl -X PUT   -H "Authorization: Bearer $T" --data-binary @realm.yaml "$H/admin/realms/demo?dry_run=true"  # plan
curl -X PUT   -H "Authorization: Bearer $T" --data-binary @realm.yaml "$H/admin/realms/demo"               # apply
curl          -H "Authorization: Bearer $T" "$H/admin/realms/demo/users"      # also /clients, /audit, and GET /admin/realms/demo
curl -X DELETE -H "Authorization: Bearer $T" "$H/admin/realms/demo/users/{id}"       # 204, or 404
curl -X DELETE -H "Authorization: Bearer $T" "$H/admin/realms/demo/users/{id}/totp"  # reset authenticator/recovery codes
curl -X POST  -H "Authorization: Bearer $T" "$H/admin/realms/demo/keys/rotate"       # new signing key; GET .../keys lists them (no key material)
```

There is **one shared admin token** for now; audit entries from the console and API are attributed to `admin` /
`admin-api`, not to a person.

## Social login (Google, Microsoft, any OIDC issuer)

Rampart acts as an OpenID Connect **client** of the provider, then signs the person in locally and continues the
original authorization request, so your applications still only talk to Rampart. Providers are declared in the
spec (`identity_providers`) and shown on the login page as **Continue with Google** buttons.

**Setting one up**

1. Open the realm in the admin console: the *Social login* table shows the **redirect URI to register** at the
   provider, of the form `https://id.example.com/realms/{realm}/broker/{alias}/callback`
   (it uses `--issuer-base`, so set that to your public URL first).
2. *Google:* create an OAuth client of type "Web application" in the Google Cloud console and add that redirect URI.
   *Microsoft:* register an application in the Entra admin center, add the redirect URI as type "Web" and create a
   client secret. (Menu names change; the redirect URI and the client id/secret are what matter.)
3. Add the provider to the spec and apply it (console *Spec* tab, `rampart apply`, or the API):

```yaml
identity_providers:
  - alias: google
    kind: google
    client_id: 1234.apps.googleusercontent.com
    client_secret: "..."
    auto_create: true
  - alias: microsoft
    kind: microsoft
    tenant: organizations        # common (default) | organizations | consumers | <tenant GUID>
    client_id: 00000000-0000-0000-0000-000000000000
    client_secret: "..."
  - alias: corp                  # any OIDC issuer with discovery
    kind: oidc
    issuer: https://idp.example.com
    client_id: rampart
    client_secret: "..."
    allowed_domains: [example.com]
```

**Rules Rampart enforces**

- Every upstream request uses `state`, `nonce` and PKCE (S256). The state is single use and bound to the browser by a
  cookie; any failed attempt consumes it.
- The `id_token` must verify (RS256 or ES256 only; `none` and HMAC are refused): signature against the provider's JWKS,
  issuer, audience, expiry, `nbf`, nonce. Discovery must name the expected issuer.
- **An external account is identified by the provider's stable id, never by e-mail:** Google and generic OIDC use `sub`;
  Microsoft uses **`tid` + `oid`** (its `sub` differs per application).
- **Linking to an existing local account** happens only when the provider vouches for the e-mail (`email_verified`) and
  exactly one local account has it, and only after the person enters that account's password once (plus its TOTP
  second factor when enrolled). Microsoft e-mail
  addresses are never trusted (they are mutable and unverified: the "nOAuth" attack), so a Microsoft sign-in never links
  by e-mail and an account it creates gets no e-mail address.
- With `auto_create: false` (the default), an identity with no link and no matching account is refused.
- `allowed_domains` for Google checks the `hd` (Workspace domain) claim, since a consumer Google account can carry
  any domain; for generic OIDC it needs a verified e-mail in that domain. It is not available for Microsoft: restrict
  with a tenant id instead (for `tenant: <GUID>` a token from any other tenant is refused).
- Provider secrets are sealed with the master key at rest, like signing keys. Only `https` URLs (or `http` to localhost)
  are ever contacted or redirected to.
- Sign-ins, links, account creations and refusals are in the audit log. Admins can unlink an identity from the user list.

## Passkeys

- Users register passkeys at `/realms/{realm}/account` (sign in with the password first, plus TOTP when enrolled), up to 10 each.
- The login page shows **Sign in with a passkey** when the browser supports WebAuthn. The flow is
  *username first*, then the passkey. A passkey login always requires user verification (biometric or PIN).
- Why not usernameless: `webauthn-rs` documents that its standard passkey registration does not require resident keys,
  so discoverable login cannot be guaranteed for every authenticator. Username-first works with all of them.
- The relying-party ID is the host of the issuer URL. **Changing the domain invalidates every registered passkey.**
- Unknown users, disabled users and users without a passkey get the same answer from the passkey endpoint.
  A user who does have one gets a challenge, so passkey ownership is not secret.
- The browser script (`/realms/{realm}/static/passkey.js`) is served from our own origin; pages carry
  `script-src 'self'` and no inline scripts.

## Authenticator apps (TOTP)

- Users enroll at `/realms/{realm}/account` by scanning a locally rendered QR code or copying the base32 setup key.
  Rampart uses the interoperable RFC 6238 baseline: HMAC-SHA1, 30-second steps, six digits and a one-step clock-skew
  allowance. No external QR or secret-provisioning service is contacted.
- Enrollment produces eight one-use recovery codes, shown once. Only their SHA-256 digests are stored. Users can
  regenerate them with a current authenticator code; regenerating invalidates the previous set atomically.
- Accepted authenticator time steps are recorded monotonically, so the same six-digit code cannot be replayed in a
  later login. Pending second-factor tickets are random, single-use capabilities and expire after 10 minutes.
- `require_totp: true` applies to **password logins** (OIDC, the account page and social-account linking). Users without
  an authenticator are required to enroll before the first password login completes. Passkeys and federated sign-ins are
  independent authentication methods and are not forced through TOTP; if a realm must require MFA there too, enforce it
  at the upstream provider or passkey policy instead.
- With `RAMPART_MASTER_KEY` set, TOTP secrets are sealed like signing keys, with associated data bound to the exact user
  so a ciphertext cannot be copied to another account. Without a master key they are plaintext in the database and the
  startup warning applies. Recovery codes are digests either way.
- Administrators can reset a user's authenticator from the console or API. Reset deletes the secret and recovery codes
  and signs the user out everywhere; in a realm with `require_totp` the user enrolls again at the next password login.

## Signing keys

- Each realm signs with one active ES256 (P-256) key. A key is created the first time the realm needs one.
- **Rotation** (scheduled after `--key-rotation-days`, or from the console, the API, or `rampart rotate-keys`) starts a new
  key and retires the old one. A retired key keeps verifying and stays in the JWKS for the realm's access-token lifetime
  plus five minutes, then disappears (and is deleted from the database after 90 days). Tokens are matched to their key by `kid`.
- **Encryption at rest:** with `RAMPART_MASTER_KEY` set, private keys, identity-provider secrets and TOTP secrets are stored
  as `enc:v1:...` (ChaCha20-Poly1305, fresh nonces, realm/provider/user binding as associated data).
  Plaintext secrets from earlier versions are sealed at the next start. Without a master key the server starts but warns.
- Startup checks every stored secret: a wrong or missing master key stops the server with an explicit message instead of
  failing later at the first login.
- **Keep the master key apart from the database backup.** It protects a stolen database file or backup; it does not protect
  against someone who controls the running server (the key is in its environment and memory). If the master key is lost the
  encrypted secrets are unrecoverable: realms need new keys, users need new authenticators, and every issued token stops verifying.
- Databases from earlier versions are migrated on open (the old single key becomes the active key; its age is unknown, so the
  rotation clock starts at the upgrade).

## Configuration

| Flag | Environment | Default | Meaning |
|---|---|---|---|
| `--db` | `RAMPART_DB` | `rampart.db` | SQLite file (WAL mode) |
| `--listen` | `RAMPART_LISTEN` | `127.0.0.1:8080` | Bind address |
| `--issuer-base` | `RAMPART_ISSUER_BASE` | `http://<listen>` | Public base URL; becomes the token issuer and the WebAuthn origin |
| `--admin-token` | `RAMPART_ADMIN_TOKEN` | generated, printed once | Admin console and API secret |
| `--apply FILE` (repeatable) | | | Apply realm file(s) at startup |
| `--trust-proxy` | `RAMPART_TRUST_PROXY` | off | Take the client IP from the right-most `X-Forwarded-For` entry |
| `--master-key` | `RAMPART_MASTER_KEY` | none | Base64, 32 bytes. Seals signing keys, provider secrets and TOTP secrets at rest. Create one with `rampart generate-master-key` |
| `--key-rotation-days` | `RAMPART_KEY_ROTATION_DAYS` | `90` | Rotate a realm's signing key when it is this old (`0` = never) |

Other commands: `rampart apply FILE [--db] [--dry-run]`, `rampart import-keycloak FILES... [--realm-name N] [-o FILE]`,
`rampart generate-master-key`, `rampart rotate-keys [--realm R] [--db FILE]` (works while the server runs).
Logging uses `RUST_LOG` (default `info`).

## HTTP endpoints

Under `/realms/{realm}/protocol/openid-connect/`: `auth` (GET, POST), `token`, `userinfo`, `certs`,
`token/introspect`, `revoke`, `logout`, `passkey/start`, `passkey/finish`.
Social login: `/realms/{realm}/broker/{alias}/login`, `.../callback`, `.../link`.
Also `/realms/{realm}/.well-known/openid-configuration`, `/realms/{realm}/account` (+ `account/passkeys/...` and
`account/totp/...`), `/realms/{realm}/mfa/verify`, `/realms/{realm}/mfa/enroll`, `/realms/{realm}/mfa/continue`,
`/realms/{realm}/static/passkey.js`, `/admin/...`, `/admin/ui/...`, `/healthz`.

## Defaults and limits

| Item | Value |
|---|---|
| Authorization code | 60 s, single use |
| Access token | 300 s (per realm) |
| Refresh token | 30 days (per realm), rotated on every use |
| SSO session | 8 h fixed |
| Login throttle | 8 failures per account, 40 per IP, per 15 min; second-factor failures use a separate per-account counter |
| Client-secret throttle | 10 failures per (client, IP) and 40 per IP, per 15 min; a success resets the client counter |
| Signing key rotation | every 90 days (configurable); retired key published for access-token TTL + 5 min, deleted after 90 days |
| Admin console session / sign-in throttle | 1 h / 10 failures per IP per 15 min |
| WebAuthn challenge | 5 min, single use |
| TOTP parameters | SHA-1, 6 digits, 30 s steps, one-step clock-skew allowance; accepted steps cannot be replayed |
| TOTP recovery codes | 8 codes, one use each, 60 bits of entropy, only SHA-256 digests stored |
| Pending second-factor ticket | 10 min, single use at completion |
| Passkeys per user | 10 |
| Social sign-in in flight (state / link ticket) | 10 min, single use |
| Client-secret failures (token, introspect, revoke) | 10 per client and IP, 40 per IP, per 15 min |
| Discovery and provider key caches | 1 h (keys refetched at most every 5 min when an unknown key id appears) |
| Audit retention | 180 days (entries include client IPs: mind your data-protection obligations) |
| Users shown per realm in the console | 200 |

## Deployment notes

- **Run it behind a TLS-terminating reverse proxy** and set `--issuer-base https://id.example.com`. Cookies get the
  `Secure` flag only when the issuer URL is `https`.
- Use `--trust-proxy` only when a proxy you control sets `X-Forwarded-For`; otherwise anyone can pick their own IP
  and dodge the per-IP throttle. Without it, behind a proxy, **every client shares the proxy's IP, so one source of failed
  logins or bad client secrets can exhaust the shared budget (40 per 15 minutes) and lock everyone out of login and `/token`.**
  Behind a proxy, set `--trust-proxy` and make sure the proxy overwrites `X-Forwarded-For`.
- Back up the SQLite file with `sqlite3 rampart.db ".backup out.db"` (it holds users, password hashes, passkeys, TOTP state, signing keys, provider secrets and the audit log). Store the master key separately.
- **Rebuild to patch the vendored TLS/OpenSSL stack.** Rampart compiles OpenSSL into the binary because `webauthn-rs`
  and upstream-provider HTTPS use it. That keeps deployments self-contained, but it also means operating-system OpenSSL
  updates do not patch a running Rampart binary. Before a release, check the locked `openssl-src` version
  (`cargo tree -i openssl-src`), compare it with current OpenSSL security advisories, and update/rebuild/redeploy promptly
  (for example `cargo update -p openssl-src` where the `openssl-sys` chain allows it). Rampart does not terminate TLS or
  expose QUIC/DTLS itself; its main OpenSSL exposure is outbound social-login HTTPS and certificate/key parsing. If your
  patch process requires distribution-managed OpenSSL instead, make that a deliberate build change and test WebAuthn and
  social login against the resulting binary.
- Single instance only for now: login throttling, passkey challenges, pending TOTP tickets and console sessions live in memory.
  A restart signs admin users out and resets throttles; SSO sessions and tokens survive (they are in the database).
- Behind a proxy, WebAuthn requires the browser-visible origin to equal `--issuer-base`.

## Architecture

| Crate | Role |
|---|---|
| `core` | Domain model, `Store` trait, crypto, spec validation and plan/apply, Keycloak importer, audit helper, rate limiter |
| `store` | SQLite implementation (`rusqlite`, bundled); additive schema migration |
| `web` | Server-rendered pages and the passkey script |
| `oidc` | Protocol endpoints, SSO sessions, TOTP second factor, passkeys (`webauthn-rs`), social login (upstream OIDC client, `reqwest`) |
| `admin` | REST API and console |
| `cli` | The `rampart` binary |

The `Store` trait is synchronous and backend-agnostic; a Postgres backend would implement it without touching the rest.

## Verification

`cargo test --workspace`: 78 tests, all passing at the time of writing.

- Core: PBKDF2 variants checked against vectors produced independently with Python's `hashlib`, PKCE RFC 7636 vector, spec validation, Keycloak importer.
- OIDC end to end, against the real router: full code + PKCE flow with JWKS-verified ID token, code replay, wrong verifier, refresh rotation and family revocation, logout semantics, SSO and `prompt`, throttling, Keycloak hash upgrade.
- Passkeys end to end with `webauthn-authenticator-rs`' software token: register, login, replay, forged client data, enumeration, cross-user deletion. **The software token simulates user verification** (it has no biometric); the server still requires the flag.
- TOTP end to end against the real router: voluntary and policy-forced enrollment, no session or client redirect before the second factor, authenticator-code replay, one-use and atomically replaced recovery codes, throttling that survives restarting password login, non-overwriting enrollment races, account management, and social-account linking.
- Admin: sign-in gate, CSRF, user actions and their effect on sessions and tokens, TOTP status/reset, spec preview vs apply, secret rotation checked against the live token endpoint, audit, deletion, signing-key rotation from console and API.
- Keys: rotation keeps old tokens valid until the grace period ends and rejects them afterwards; scheduled rotation only touches old keys; sealing, wrong-key, missing-key and tampering cases; sealing existing plaintext keys without changing them; migration from the old single-key table.
- Client authentication: lockout after repeated bad secrets (right secret refused while locked, other clients unaffected), counter reset on success, per-IP budget for unknown clients.
- Social login against a mock provider that checks the client secret, redirect URI and PKCE and can issue forged tokens: Google, Microsoft (tid+oid, unverified e-mail, tenant restriction) and generic OIDC; state binding and replay; forged audience, issuer, expiry, nonce, signature, HS256 and `alg: none`; linking only after password proof; domain restrictions; sealed provider secrets; admin console planning, validation, unlinking and cascade on user deletion.
- The running binary was exercised over HTTP (apply, serve, admin console, deletion, static assets), and `ldd` shows no `libssl`/`libcrypto`. Key handling was also run on the real binary: plaintext start with warning, sealing at startup, rotation while serving, and the refusals for a wrong, missing and malformed master key.
- Internal security scanlab: manual HTTP probes, browser-shaped OIDC and TOTP flow probes, a real Chromium passkey run using Chrome's virtual authenticator, and ZAP passive/active scans are preserved in [.scanlab](.scanlab/). The scan found no high-severity or active-scan exploit alerts; remaining findings and one deliberate OIDC `form-action` exception are explained there.

**Not verified:** real Google or Microsoft sign-ins (see Social login specifics), hardware security keys or platform biometrics, non-Chromium browsers and interactive browser UX, the OpenID
conformance suite, behaviour under load, and anything on non-Linux platforms.

## Known limitations

- Signing keys are read from the database (and decrypted, when sealed) on each token operation: fine for moderate load, not cached yet.
- A master key cannot be rotated yet (no re-sealing command), and sealing is not backed by a KMS or HSM.
- One shared admin token; no per-admin identity or roles.
- In-memory throttle, WebAuthn challenges, pending TOTP tickets and console sessions: per instance, lost on restart.
- Throttling can be turned against you: a known username can be locked for 15 minutes, and behind a proxy without `--trust-proxy` one address can exhaust the shared budget (see Deployment notes).
- Every failed login and failed client authentication is written to the audit log, so an attack grows it until the 180-day purge.
- `apply` never deletes; there is no realm or client deletion. User deletion exists (console and API).
- Tokens carry no custom claims (no mapper mechanism); only realm roles and groups are emitted.
- Token exchange is delegation-only: no pure impersonation, no re-delegation of an already delegated token.
- No email of any kind (no verification, no password reset), no self-service password change.
- Signing is ES256 only; some older clients expect RS256.
- Refresh-token reuse is always treated as theft; a client that races two refreshes will lose its session.
- Access tokens already issued stay valid until they expire (userinfo and introspection do check that the user still exists and is enabled).
- Schema migrations are ad hoc `ALTER TABLE`s, not a migration framework.

### Social login specifics

- **Never run against the real Google or Microsoft.** The sandbox it was built in cannot reach them. It is tested against a
  mock provider that checks the client secret, redirect URI and PKCE and that issues forged tokens; the real HTTP client
  was only seen failing gracefully when the provider is unreachable. Expect to debug the first real sign-in
  (redirect URI mismatches are the usual cause).
- Linking works from the sign-in page only: there is no "link another account" button on the account page yet.
- Accounts with no password (created by social login, or imported without one) cannot confirm a link; an admin must link them.
- Pending social sign-ins are kept in memory (per instance, lost on restart).
- Google and Microsoft are not asked for offline access; Rampart does not store provider tokens or call provider APIs.
- Sign-out is local: it does not sign the person out of Google or Microsoft.
- Keycloak `identityProviders` and `federatedIdentities` are still not imported.

## Backlog

Planned work lives in [BACKLOG.md](BACKLOG.md), grouped by theme, roughly in the order it should be tackled.

## License

Licensed under either of

- Apache License, Version 2.0: [LICENSE-APACHE](LICENSE-APACHE)
- MIT license: [LICENSE-MIT](LICENSE-MIT)

at your option.
