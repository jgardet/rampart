# Cryptographic inventory and maintenance policy

This inventory is the baseline for Rampart's post-quantum migration. Revisit it after dependency
updates, realm-signing changes, and before each release.

## Inventory

| Area | Current implementation | Data protected / lifetime | Migration notes |
| --- | --- | --- | --- |
| Realm token signing | P-256 ECDSA (`ES256`) in `crates/oidc/src/keys.rs`; private keys in SQLite `realm_keys` | Access and ID tokens are short-lived | Short-lived tokens are not the first harvest-now-decrypt-later emergency, but the key model must remain algorithm-agile |
| Signing-key wrapping | ChaCha20-Poly1305 with a 256-bit master key (`enc:v1:`) | Long-lived private signing keys at rest | 256-bit symmetric encryption is not a priority PQC migration item |
| Upstream social-provider secrets | Same `enc:v1:` sealing when a master key is configured | Provider client secrets at rest | No PQC migration issue |
| Password hashing | Argon2id; Keycloak PBKDF2 imports upgraded on first login | Password verification data | No PQC migration issue |
| Authorization/session/refresh tokens | Random opaque values hashed with SHA-256 before storage | Session and token confidentiality/integrity at rest | SHA-256 remains appropriate |
| Upstream OIDC verification | RS256 and ES256 allowlist in `crates/oidc/src/upstream.rs` | Federation assertions, short-lived | Keep strict algorithm validation; extend only through maintained JOSE implementations |
| Passkeys | `webauthn-rs` 0.6.2 (RustCrypto backend) | User authentication credentials | Track FIDO/W3C migration to ML-DSA-capable passkeys; keep the current maintained `webauthn-rs` line |
| Inbound TLS | Not terminated by Rampart; expected at a reverse proxy | All browser/API traffic | Deploy TLS 1.3 with hybrid key agreement such as `X25519MLKEM768` where supported |
| Outbound HTTPS | `reqwest` using the platform/native TLS configuration in the current dependency graph | Calls to upstream identity providers | Inventory platform TLS behavior; prefer builds that can negotiate hybrid ML-KEM as support stabilizes |
| Vendored cryptography | OpenSSL is vendored for Unix `native-tls` builds through `openssl`'s `vendored` feature; Windows/macOS use native TLS backends | Upstream-provider HTTPS primitive implementations | Must be tracked and patched like a first-party dependency |

## Dependency-audit hygiene

- Run `cargo audit` before releases and whenever `Cargo.lock` changes.
- Treat advisories in cryptographic libraries as release-blocking until triaged.
- Do not implement cryptographic primitives locally. Prefer maintained libraries with active
  vulnerability-response practices.
- Keep `Cargo.lock` committed and review dependency diffs, especially for OpenSSL, RustCrypto,
  `jsonwebtoken`, `rustls`, `ring`/`aws-lc-rs`, and WebAuthn crates.
- Monitor the GitHub Advisory Database/RustSec feed and Anthropic's coordinated disclosure feed.
- Record exceptional risk acceptance explicitly in release notes or the security runbook.

## Operational ownership

The project maintainer owns this inventory today. When Rampart is operated by a team, each row should
gain an explicit owner, update cadence, exposure classification, migration difficulty, and retirement
plan.
