# Rampart

A friendlier identity provider written in Rust: one self-contained binary, configuration as code with a
plan/apply workflow, passkeys, an admin console that needs no JavaScript, and secure defaults.

> **Status: pre-1.0 and not security-reviewed.** It passes its own test suite (see [Verification](#verification))
> but has had no external audit, no OpenID conformance run and no real-browser test. Do not put it in front of
> real users before the items marked *Security* in the [backlog](#backlog-planned-not-implemented) are done
> and someone independent has reviewed it.

## Contents

[What works today](#what-works-today) · [Quickstart](#quickstart) · [Migrating from Keycloak](#migrating-from-keycloak) ·
[Admin console and API](#admin-console-and-api) · [Passkeys](#passkeys) · [Configuration](#configuration) ·
[HTTP endpoints](#http-endpoints) · [Defaults and limits](#defaults-and-limits) · [Deployment notes](#deployment-notes) ·
[Architecture](#architecture) · [Verification](#verification) · [Known limitations](#known-limitations) ·
[Backlog](#backlog-planned-not-implemented)

## What works today

**Protocol (OpenID Connect, Keycloak URL layout)**
- Authorization code flow with **mandatory PKCE (S256)**; refresh token and client-credentials grants.
- Discovery, JWKS, userinfo, token introspection, RFC 7009 revocation, RP-initiated logout.
- `prompt=none` / `prompt=login`, SSO session cookie (8 h), silent re-authentication.
- ES256 signed tokens, one key per realm, created on first use.
- Refresh tokens rotate; **replaying a used one revokes the whole token family**. Tokens issued under an SSO session
  die with it on logout; `offline_access` tokens do not.

**Authentication**
- Passwords with argon2id; unknown users cost the same CPU as known ones.
- Passkeys (WebAuthn), username-first, user verification required. Account page to add and remove them.
- Login throttling per account and per IP, checked before any password hashing.

**Administration**
- Realms, clients and users described in YAML; `rampart apply [--dry-run]` prints a `+ ~ =` plan.
- Admin console (`/admin/ui`): realms, clients, users, spec editor with preview, audit log.
- User management: create, enable/disable, set password, sign out everywhere, **delete** (with confirmation page).
- Client secret rotation (new secret shown once).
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
clients:
  - client_id: web
    public: true                 # public clients: no secret, at least one redirect URI
    redirect_uris: ["https://app.example.com/cb"]
  - client_id: backend
    secret: s3cr3t               # confidential client; omit to keep the stored secret
    redirect_uris: []            # may be empty if it only uses client_credentials
users:
  - username: alice
    email: alice@example.com
    password: plaintext          # OR password_hash (argon2 PHC or $kc-pbkdf2$...), not both
    enabled: true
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

| Page | Purpose |
|---|---|
| `/admin/ui` | Realms, create a realm |
| `/admin/ui/realms/{realm}` | Clients (rotate secret), users (enable/disable, password, sign out everywhere, delete), add user |
| `/admin/ui/realms/{realm}/spec` | The realm as YAML; **Preview changes** shows the plan without writing, **Apply** writes |
| `/admin/ui/realms/{realm}/audit`, `/admin/ui/audit` | Audit log (per realm / all, including admin sign-ins) |

The spec editor never shows secrets or password hashes. Leaving them out of the file means "keep what is stored";
add `secret:` or `password:` to change them. After an apply it shows the stored state, not what you typed.

REST API (header `Authorization: Bearer <admin token>`):

```sh
curl -X PUT   -H "Authorization: Bearer $T" --data-binary @realm.yaml "$H/admin/realms/demo?dry_run=true"  # plan
curl -X PUT   -H "Authorization: Bearer $T" --data-binary @realm.yaml "$H/admin/realms/demo"               # apply
curl          -H "Authorization: Bearer $T" "$H/admin/realms/demo/users"      # also /clients, /audit, and GET /admin/realms/demo
curl -X DELETE -H "Authorization: Bearer $T" "$H/admin/realms/demo/users/{id}"  # 204, or 404
```

There is **one shared admin token** for now; audit entries from the console and API are attributed to `admin` /
`admin-api`, not to a person.

## Passkeys

- Users register passkeys at `/realms/{realm}/account` (sign in with the password first), up to 10 each.
- The login page shows **Sign in with a passkey** when the browser supports WebAuthn. The flow is
  *username first*, then the passkey. A passkey login always requires user verification (biometric or PIN).
- Why not usernameless: `webauthn-rs` documents that its standard passkey registration does not require resident keys,
  so discoverable login cannot be guaranteed for every authenticator. Username-first works with all of them.
- The relying-party ID is the host of the issuer URL. **Changing the domain invalidates every registered passkey.**
- Unknown users, disabled users and users without a passkey get the same answer from the passkey endpoint.
  A user who does have one gets a challenge, so passkey ownership is not secret.
- The browser script (`/realms/{realm}/static/passkey.js`) is served from our own origin; pages carry
  `script-src 'self'` and no inline scripts.

## Configuration

| Flag | Environment | Default | Meaning |
|---|---|---|---|
| `--db` | `RAMPART_DB` | `rampart.db` | SQLite file (WAL mode) |
| `--listen` | `RAMPART_LISTEN` | `127.0.0.1:8080` | Bind address |
| `--issuer-base` | `RAMPART_ISSUER_BASE` | `http://<listen>` | Public base URL; becomes the token issuer and the WebAuthn origin |
| `--admin-token` | `RAMPART_ADMIN_TOKEN` | generated, printed once | Admin console and API secret |
| `--apply FILE` (repeatable) | | | Apply realm file(s) at startup |
| `--trust-proxy` | `RAMPART_TRUST_PROXY` | off | Take the client IP from the right-most `X-Forwarded-For` entry |

Other commands: `rampart apply FILE [--db] [--dry-run]`, `rampart import-keycloak FILES... [--realm-name N] [-o FILE]`.
Logging uses `RUST_LOG` (default `info`).

## HTTP endpoints

Under `/realms/{realm}/protocol/openid-connect/`: `auth` (GET, POST), `token`, `userinfo`, `certs`,
`token/introspect`, `revoke`, `logout`, `passkey/start`, `passkey/finish`.
Also `/realms/{realm}/.well-known/openid-configuration`, `/realms/{realm}/account` (+ `account/passkeys/...`),
`/realms/{realm}/static/passkey.js`, `/admin/...`, `/admin/ui/...`, `/healthz`.

## Defaults and limits

| Item | Value |
|---|---|
| Authorization code | 60 s, single use |
| Access token | 300 s (per realm) |
| Refresh token | 30 days (per realm), rotated on every use |
| SSO session | 8 h fixed |
| Login throttle | 8 failures per account, 40 per IP, per 15 min |
| Admin console session / sign-in throttle | 1 h / 10 failures per IP per 15 min |
| WebAuthn challenge | 5 min, single use |
| Passkeys per user | 10 |
| Audit retention | 180 days (entries include client IPs: mind your data-protection obligations) |
| Users shown per realm in the console | 200 |

## Deployment notes

- **Run it behind a TLS-terminating reverse proxy** and set `--issuer-base https://id.example.com`. Cookies get the
  `Secure` flag only when the issuer URL is `https`.
- Use `--trust-proxy` only when a proxy you control sets `X-Forwarded-For`; otherwise anyone can pick their own IP
  and dodge the per-IP throttle. Without it, behind a proxy, every client shares the proxy's IP.
- Back up the SQLite file with `sqlite3 rampart.db ".backup out.db"` (it holds users, hashes, **signing keys** and the audit log).
- Single instance only for now: login throttling, passkey challenges and console sessions live in memory.
  A restart signs admin users out and resets throttles; SSO sessions and tokens survive (they are in the database).
- Behind a proxy, WebAuthn requires the browser-visible origin to equal `--issuer-base`.

## Architecture

| Crate | Role |
|---|---|
| `core` | Domain model, `Store` trait, crypto, spec validation and plan/apply, Keycloak importer, audit helper, rate limiter |
| `store` | SQLite implementation (`rusqlite`, bundled); additive schema migration |
| `web` | Server-rendered pages and the passkey script |
| `oidc` | Protocol endpoints, SSO sessions, passkeys (`webauthn-rs`) |
| `admin` | REST API and console |
| `cli` | The `rampart` binary |

The `Store` trait is synchronous and backend-agnostic; a Postgres backend would implement it without touching the rest.

## Verification

`cargo test --workspace`: 30 tests, all passing at the time of writing.

- Core: PBKDF2 variants checked against vectors produced independently with Python's `hashlib`, PKCE RFC 7636 vector, spec validation, Keycloak importer.
- OIDC end to end, against the real router: full code + PKCE flow with JWKS-verified ID token, code replay, wrong verifier, refresh rotation and family revocation, logout semantics, SSO and `prompt`, throttling, Keycloak hash upgrade.
- Passkeys end to end with `webauthn-authenticator-rs`' software token: register, login, replay, forged client data, enumeration, cross-user deletion. **The software token simulates user verification** (it has no biometric); the server still requires the flag.
- Admin: sign-in gate, CSRF, user actions and their effect on sessions and tokens, spec preview vs apply, secret rotation checked against the live token endpoint, audit, deletion.
- The running binary was exercised over HTTP (apply, serve, admin console, deletion, static assets), and `ldd` shows no `libssl`/`libcrypto`.

**Not verified:** real browsers (the passkey script has never run in one), hardware security keys, the OpenID
conformance suite, behaviour under load, and anything on non-Linux platforms.

## Known limitations

- **One signing key per realm, never rotated**, stored as plain PEM in the database.
- Client authentication failures at `/token`, `/introspect` and `/revoke` are not throttled.
- One shared admin token; no per-admin identity or roles.
- In-memory throttle, WebAuthn challenges and console sessions: per instance, lost on restart.
- A known username can be locked for 15 minutes by an attacker (the per-IP limit bounds spraying).
- `apply` never deletes; there is no realm or client deletion. User deletion exists (console and API).
- Tokens carry no roles, groups or custom claims.
- No email of any kind (no verification, no password reset), no self-service password change.
- Signing is ES256 only; some older clients expect RS256.
- Refresh-token reuse is always treated as theft; a client that races two refreshes will lose its session.
- Access tokens already issued stay valid until they expire (userinfo and introspection do check that the user still exists and is enabled).
- Schema migrations are ad hoc `ALTER TABLE`s, not a migration framework.

## Backlog (planned, not implemented)

Nothing below exists yet. Items are grouped, roughly in the order they should be tackled.

### Security (before any production use)
1. **Signing-key rotation** with old keys kept in the JWKS until their tokens expire (today: one key, never rotated).
2. **Encrypt signing keys at rest** (master key from environment or a KMS).
3. **Throttle client authentication** failures on `/token`, `/introspect` and `/revoke`.
4. **TOTP** with recovery codes; policy to require a second factor for password logins.
5. **Shared state for multiple instances**: move throttle counters, WebAuthn challenges and console sessions into the database.
6. CSRF protection on the login forms; configurable password policy and breached-password check.
7. Independent security review, threat model document, fuzzing of the spec parser and importer.

### Identity and protocol
8. **Roles, groups and token claims/mappers** (`realm_access`, custom claims). Needed by most Keycloak migrations.
9. Passkey conditional UI (autofill) and usernameless login when the library supports it reliably; passkey rename; passkey-only accounts.
10. Scopes and a consent screen; per-client token lifetimes; client and realm enable/disable flags.
11. Email: address verification, password reset, invitations (needs SMTP). Self-service password and profile changes.
12. Device authorization flow, back-channel logout, dynamic client registration, token exchange.
13. Optional RS256 signing for legacy clients.
14. Identity brokering (social and upstream OIDC), LDAP/Active Directory federation, SAML.
15. User attributes and custom profile fields.

### Administration and operations
16. `apply --prune` and explicit deletion of clients and realms; bulk user import/export; search and pagination for users in the console.
17. **Multiple admins with roles**, optionally signing into the console through Rampart itself; audit entries attributed to a person.
18. Audit export (syslog, webhook) and configurable retention.
19. Prometheus metrics and OpenTelemetry tracing.
20. **Postgres backend**, a real migration framework, a backup/restore command.
21. Config file (instead of flags only), Docker image, systemd unit, Helm chart.
22. Importer extensions: roles and groups, OTP credentials, argon2 hashes, non-default password padding, client scopes and mappers.
23. Per-realm theming (CSS variables already exist), page translations.
24. WASM plugin interface as the alternative to Keycloak's Java SPIs.

### Quality
25. Run the OpenID conformance suite and fix what it finds.
26. Browser end-to-end tests of the passkey flow (for example Playwright with a virtual authenticator).
27. CI pipeline, load and soak tests, release builds for more platforms.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option.

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in Rampart by you, as defined in the Apache-2.0 license, shall be
dual licensed as above, without any additional terms or conditions.
