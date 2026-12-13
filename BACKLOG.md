# Backlog

Planned, not implemented. Items are grouped, roughly in the order they should be tackled.

## Security (before any production use)

1. ~~**TOTP** with recovery codes; policy to require a second factor for password logins~~ **done**
   - [x] TOTP secret generation, RFC 6238 verification, recovery-code generation/hashing
   - [x] SQLite storage, migrations, sealing at rest, deletion/reset behavior
   - [x] Account-page enrollment, disable flow, and one-time recovery-code display
   - [x] Password-login enforcement for OIDC, account, and social-account linking flows
   - [x] Realm policy in specs/exports/admin API and administrator reset
   - [x] Regression tests and documentation
   - [x] Scanlab alignment
2. **Shared state for multiple instances**: move throttle counters, WebAuthn challenges, pending TOTP tickets and console sessions into the database.
3. Configurable password policy and breached-password check.
4. Master-key rotation (re-seal under a new key), KMS/HSM-backed sealing, and an emergency rotation that unpublishes the old key at once.
5. Audit-flood protection (aggregate repeated failures instead of one row each) and configurable retention.
6. Cache loaded signing keys instead of reading and decrypting them per request.
7. Independent security review, threat model document, fuzzing of the spec parser and importer.

## Identity and protocol

8. ~~**Roles and groups**~~ **done** (realm roles and groups on users, service-account roles on clients, `realm_access.roles` + `groups` claims). Still open: custom claims/mappers, client scopes, role *composites*, and mapping roles/groups in the Keycloak importer.
9. Passkey conditional UI (autofill) and usernameless login when the library supports it reliably; passkey rename; passkey-only accounts.
10. Scopes and a consent screen; per-client token lifetimes; client and realm enable/disable flags.
11. Email: address verification, password reset, invitations (needs SMTP). Self-service password and profile changes.
12. Device authorization flow, back-channel logout, dynamic client registration. ~~Token exchange~~ **done** (RFC 8693 delegation with `act`; no impersonation, no re-delegation).
13. Optional RS256 signing for legacy clients.
14. **More providers:** GitHub (plain OAuth 2.0, no id_token, e-mail fetched separately), Apple (`form_post` callback, signed-JWT client secret that must be renewed, name delivered only once and unsigned), Facebook; LDAP/Active Directory federation; SAML.
15. Social login follow-ups: link and unlink from the account page, `login_hint`/`prompt` pass-through, shared state for multiple instances, optional provider single sign-out, mapping Keycloak `identityProviders` and `federatedIdentities` in the importer (so existing links carry over), per-provider claim-to-attribute mapping.
16. User attributes and custom profile fields.

## Administration and operations

17. `apply --prune` and explicit deletion of clients and realms; bulk user import/export; search and pagination for users in the console.
18. **Multiple admins with roles**, optionally signing into the console through Rampart itself; audit entries attributed to a person.
19. Audit export (syslog, webhook).
20. Prometheus metrics and OpenTelemetry tracing.
21. **Postgres backend**, a real migration framework, a backup/restore command.
22. Config file (instead of flags only), Docker image, systemd unit, Helm chart.
23. Importer extensions: roles and groups, OTP credentials, argon2 hashes, non-default password padding, client scopes and mappers.
24. Per-realm theming (CSS variables already exist), page translations.
25. WASM plugin interface as the alternative to Keycloak's Java SPIs.

## Quality

26. Run the OpenID conformance suite and fix what it finds.
27. ~~Browser end-to-end tests of the passkey flow~~ **done** (`.scanlab/browserprobe.json`).
28. CI pipeline, load and soak tests, release builds for more platforms.
