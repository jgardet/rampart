# Post-quantum migration plan and implementation status

Status date: 6 December 2026. Research background and rationale are in `pq-rampart.md`; this file is
the implementation-facing plan.

## Completed foundations

- Cryptographic inventory: `docs/crypto-inventory.md`.
- Locked-dependency auditing: `.github/workflows/security-audit.yml` runs `cargo audit` on
  pushes, pull requests, and a daily schedule.
- Hybrid-PQ TLS deployment guidance: `docs/post-quantum-tls.md`.
- Signing keys now carry algorithm metadata in the `realm_keys.alg` column. Existing databases receive
  `ES256` metadata through the additive SQLite migration.
- Key rotation is algorithm-aware in the store/keyring layer, so future key types can rotate independently.
- JWKS keys carry an explicit `alg` member. Verification uses the algorithm bound to the stored key rather
  than trusting an attacker-controlled token header.
- Existing ES256 `kid` values intentionally keep their historical derivation, so upgrading does not
  invalidate tokens signed before algorithm metadata was introduced.
- Emergency compromise response exists: `rampart revoke-key --realm REALM --key-id ID --yes` rotates in a
  replacement when needed and deletes the compromised key so it leaves JWKS immediately. This intentionally
  invalidates tokens signed by the compromised key before their normal expiry.
- Clients have an `id_token_signed_response_alg` policy field. It currently accepts only `ES256`, fails
  closed for other values, and is designed to support ML-DSA algorithms without another schema redesign.
- Upstream social-login JWK selection ignores unknown key types and now honors a JWK `alg` member when one
  is present, in addition to `kty`, `use`, `kid`, and the strict RS256/ES256 token-header allowlist.
- `webauthn-rs` and the test authenticator are upgraded to 0.6.2. A regression fixture proves that
  passkeys serialized by 0.5 remain readable, and the soft-token registration/login tests exercise the upgraded
  RustCrypto-backed implementation.

## Current deliberate limits

- Rampart still issues ES256/P-256 tokens only. `id_token_signed_response_alg` is therefore a migration
  control point, not yet an ML-DSA implementation.
- Access tokens currently use the realm default algorithm (ES256). The per-client OIDC field governs ID
  tokens, matching its standards meaning.
- Key generation is deliberately centralized in `keyring::new_key_pem_for`; unsupported algorithm names are
  never accepted as free-form operational input.
- `id_token_signing_alg_values_supported` is built from supported active-key capabilities, with ES256 as
  the built-in default because a realm can create its first ES256 key on demand.

## ML-DSA pilot path (blocked upstream)

Do not hand-roll ML-DSA JOSE support in Rampart.

Current blocker: `jsonwebtoken` 12.0.0 does not yet ship stable ML-DSA support. As of 3 December 2026,
upstream issue `Keats/jsonwebtoken#534` and pull request `#535` implement ML-DSA-44/65/87 following
FIPS 204 and RFC 9964, but the pull request remains open and is marked breaking. Wait for a maintained,
reviewed release rather than vendoring the pull request.

When a stable release exists:

1. Add ML-DSA support in `model::signing_alg_supported`, `keyring::new_key_pem_for`, and
   `oidc::keys::RealmKey` as one reviewed change.
2. Prefer the library's audited backend (`aws-lc-rs` or reviewed RustCrypto backend), not local cryptography.
3. Generate ML-DSA keys only for explicitly configured pilot realms/clients.
4. Use per-client `id_token_signed_response_alg` rollout. Start with one test client; do not change the realm
   default blindly.
5. Publish a mixed JWKS only after relying parties are tested against unknown/mixed key types. The OpenID
   Foundation has reported real client libraries that fail the whole JWKS when they encounter RFC 9964
   `kty: "AKP"` keys.
6. Measure token/header/URL/cookie/database/log size, signing latency, verification latency, memory, and
   middlebox/proxy behavior. ML-DSA artifacts are much larger than ES256 artifacts.
7. Keep the emergency key-revocation runbook ready and test it in the pilot.
8. Do not invent hybrid JWT signatures. Track JOSE hybrid-signature standardization separately.

Recommended pilot parameter set: ML-DSA-65 unless a concrete deployment requirement says otherwise. Higher
assurance or long-lived trust anchors may justify ML-DSA-87, at a larger size cost. Reassess this choice if
structured-lattice cryptanalysis improves materially.

## Passkeys/WebAuthn path

Current state: Rampart uses `webauthn-rs` 0.6.2, whose core cryptographic operations use RustCrypto rather
than OpenSSL. Existing passkeys serialized by 0.5 are covered by a compatibility fixture and remain readable.
The soft-token integration tests cover registration, authentication, origin binding, challenge reuse, and
credential deletion through the upgraded library.

Post-quantum passkeys remain ecosystem-blocked: authenticator, browser, FIDO/W3C, and library support must be
present together. Rampart should not force replacement of existing classical passkeys. The target end state
is side-by-side support for classical and ML-DSA-capable credentials, with credential algorithm metadata
inventoried for migration planning.

## Continuous reassessment

- Re-check `jsonwebtoken` ML-DSA support and JOSE hybrid-signature standardization monthly during active
  migration work.
- Track FIDO/W3C passkey algorithm migration and `webauthn-rs` releases.
- Track NIST, IETF, OpenID Foundation, CISA/NSA, and independent cryptanalysis. The November/December 2026
  structured-lattice results do not justify emergency replacement of ML-KEM/ML-DSA, but they strengthen the
  case for crypto agility and mathematical diversity.
- Keep HQC and SLH-DSA as diversity/backup options where protocol and size constraints allow; they are not
  drop-in requirements for short-lived OIDC tokens today.
