# Post-quantum cryptography snapshot and Rampart priorities

Date: 2026-12-06

## Executive snapshot

1. **No emergency break of the NIST post-quantum standards is known.** ML-KEM, ML-DSA, and SLH-DSA remain the migration targets. NIST says it remains confident in them.
2. **Frontier AI is now a real cryptanalysis and vulnerability-discovery accelerant.** Anthropic and OpenAI results do not mean cryptography collapsed overnight, but they do mean cryptographic migration plans should assume faster and less predictable progress by attackers.
3. **Two Anthropic-related stories must not be conflated:**
   - public theoretical results about structured lattices, which are not practical attacks on deployed ML-KEM/ML-DSA parameters; and
   - a joint Anthropic/OpenAI statement about undisclosed weaknesses in some currently used cryptography. Those weaknesses reportedly do **not** affect NIST PQC standards and are unrelated to the lattice papers.
4. **The correct response is acceleration, not panic:** inventory cryptography, patch implementations, deploy hybrid post-quantum TLS, build cryptographic agility, and diversify algorithms.
5. **For Rampart, the immediate priority is not hand-writing ML-DSA support.** It is dependency hygiene, hybrid-PQ TLS at the deployment edge, and refactoring the hard-coded ES256/P-256 key model so future algorithms can be introduced safely.

## What happened

### AI-assisted cryptanalysis

Anthropic reported that Claude Mythos Preview helped discover or improve cryptographic attacks:

- **HAWK signatures:** the attack reduced HAWK key-recovery costs enough that the authors withdrew HAWK from NIST's additional-signature process. HAWK was a candidate, not deployed production cryptography, so there is no direct production impact.
- **Reduced-round AES:** Claude improved attacks against a 7-round reduced version of AES-128 by roughly 200-800x in a chosen-plaintext research model. Full AES is not broken.
- **Implementation vulnerabilities:** Anthropic's disclosure dashboard reports thousands of AI-discovered vulnerabilities across open-source projects, including critical bugs in cryptographic libraries such as OpenSSL and wolfSSL. These are implementation bugs, not mathematical breaks.

Sources:

- <https://www.anthropic.com/research/discovering-cryptographic-weaknesses>
- <https://eprint.iacr.org/2026/1593>
- <https://groups.google.com/a/list.nist.gov/g/pqc-forum/c/2r2u6SbHun4/m/S-ZUsHNICQAJ>
- <https://red.anthropic.com/2026/cvd/>

### Structured-lattice research

Anthropic also released formalized theoretical papers describing quantum algorithms for some structured-lattice problems.

Important qualifications:

- The result is **not a practical attack** on standardized ML-KEM, ML-DSA, or FN-DSA parameter sets.
- The estimated cost is astronomically large; the Cryptography Incident Review Group says even `2^1000` quantum operations would be far below the cost for the smallest standardized parameter sets.
- The asymptotic advantage appears as ring degree grows. ML-KEM and ML-DSA use fixed-degree modules and increase rank for larger parameter sets.
- Anthropic reported no improved classical attacks and no improved quantum attacks against unstructured lattices.
- The work nevertheless lowers long-term confidence in structured lattices because new attack lines often improve.

Sources:

- <https://cirg.org/statements/1/>
- <https://blog.trailofbits.com/2026/12/01/answering-your-questions-about-anthropics-lattice-cryptography-results/>
- <https://github.com/anthropics/formal-math/tree/main/lattices>

### Anthropic/OpenAI joint statement

Anthropic and OpenAI separately found undisclosed weaknesses in some cryptography currently protecting the internet while testing unreleased models.

Key facts:

- The weaknesses are mathematical and have always existed.
- They reportedly do **not** affect NIST's post-quantum standards.
- They are not an immediate public threat.
- They are unrelated to Anthropic's public lattice papers.
- Details are restricted, so the exact affected algorithms are not public.
- Both companies are accelerating their own migrations, targeting the first half of 2027, with critical systems earlier.

Sources:

- <https://www.anthropic.com/news/joint-statement-cryptography>
- <https://openai.com/index/joint-statement-recent-advances-cryptography/>
- <https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities>

## Standards and migration landmarks

Final NIST standards:

- **FIPS 203, ML-KEM:** key establishment, derived from CRYSTALS-Kyber.
- **FIPS 204, ML-DSA:** digital signatures, derived from CRYSTALS-Dilithium.
- **FIPS 205, SLH-DSA:** stateless hash-based signatures, derived from SPHINCS+.

Still in progress:

- **FN-DSA/FALCON**, planned as FIPS 206.
- **HQC**, selected as a backup code-based KEM, planned as FIPS 207.

Important protocol standards and guidance:

- **RFC 10024:** hybrid TLS 1.3 key agreement using `X25519MLKEM768`, `SecP256r1MLKEM768`, and `SecP384r1MLKEM1024`.
- **RFC 9964:** ML-DSA for JOSE/COSE, enabling ML-DSA JWTs and WebAuthn/COSE credentials.
- **NIST SP 800-227:** KEM implementation and hybrid key-combiner guidance.
- **NIST IR 8547:** quantum-vulnerable public-key algorithms deprecated after 2030 and disallowed after 2035.
- **EO 14412 / OMB M-26-15:** US federal high-value and high-impact systems must migrate key establishment by 2030-12-31 and digital signatures by 2031-12-31.

Sources:

- <https://csrc.nist.gov/projects/post-quantum-cryptography>
- <https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf>
- <https://www.nist.gov/pqc/nist-statement-implications-recent-research-cryptographic-security>
- <https://www.ietf.org/ietf-ftp/rfc/rfc10024.html>
- <https://www.aha.org/system/files/media/file/2026/12/national-security-agency-cybersecurity-advisory-immediate-actions-to-push-toward-post-quantum-december-2026.pdf>

## Practical migration issues

### Key exchange before signatures

Harvest-now-decrypt-later makes confidential traffic urgent: adversaries can capture ciphertext today and decrypt it after quantum capability matures. Therefore TLS/IPsec/SSH key establishment should migrate first.

Signatures have a different risk profile. Short-lived OIDC access and ID tokens do not need to remain trustworthy for decades. Long-lived roots of trust, firmware signatures, software signing keys, device identities, and archived signatures are much more urgent.

### Hybrid key exchange is the first deployment step

For TLS, hybrid ECDHE+ML-KEM protects the session if either the classical or post-quantum half remains secure. `X25519MLKEM768` is the common internet default. Pure ML-KEM can come later as confidence and interoperability improve.

For CNSA/NSS environments, requirements are stricter: CNSA 2.0 uses ML-KEM-1024 and ML-DSA-87. Those rules do not automatically apply to ordinary commercial systems, but they are a useful high-assurance benchmark.

### Larger objects expose latent bugs

Post-quantum keys and signatures are much larger than RSA/ECC objects. For example, ML-DSA-44 has a 1,312-byte public key and 2,420-byte signature; ML-DSA-87 signatures are 4,627 bytes.

This can break systems through:

- fragmented TLS ClientHello messages and broken middleboxes;
- HTTP header limits;
- token size assumptions;
- cookie, URL, database, and log size limits;
- JWT libraries that reject an entire JWKS because one key type is unknown.

References:

- <https://tldr.fail/>
- <https://openid.net/post-quantum-openid-connect/>

### Implementation quality remains the weak point

PQC implementations have already seen timing side channels, fault attacks, randomness corruption, and constant-time mistakes. Do not implement primitives directly. Use maintained, audited, constant-time cryptographic libraries, prefer validated modules where required, and keep dependency update latency low.

## General recommendations

### Immediately

1. **Inventory all cryptography:** TLS, certificates, JWT signing and verification, WebAuthn/passkeys, SSH/IPsec, code signing, package signing, key wrapping, backup encryption, federated identity providers, vendored crypto libraries, owners, versions, data lifetime, and internet exposure.
2. **Move exposed TLS to TLS 1.3 and hybrid ML-KEM:** prefer `X25519MLKEM768` for general internet services, test with real clients and middleboxes, and measure what is actually negotiated.
3. **Patch aggressively:** monitor NVD, GitHub advisories, vendor advisories, and Anthropic's CVD feed; automate dependency scanning; treat vendored cryptography as owned attack surface.
4. **Do not panic-rotate ML-KEM/ML-DSA keys:** current lattice research does not justify emergency replacement. Hasty custom migration is more dangerous.

### Next 30-90 days

5. **Build cryptographic agility:** store algorithm metadata with every key; support multiple key types; use strict algorithm allowlists; ignore unknown JWKs correctly; make algorithm replacement operational rather than architectural.
6. **Test size and interoperability limits:** fragmented TLS ClientHello messages, large ML-DSA signatures, mixed classical/PQ JWKS documents, unknown key types, proxy/header/database/log limits.
7. **Plan signature migration by lifetime:** prioritize roots, firmware, software signing, and device identity before short-lived tokens. Use SLH-DSA where conservative hash-based security is worth its size cost.

### 6-18 months

8. **Adopt ML-DSA JWT support only through maintained standards-compliant libraries.** Do not hand-roll JOSE ML-DSA and do not invent custom hybrid JWT formats before standards settle.
9. **Diversify mathematical assumptions:** ML-KEM as primary key establishment, HQC as a non-lattice backup once standardized, and SLH-DSA as a non-lattice signature backup.
10. **Re-evaluate parameters as cryptanalysis evolves.** Avoid hard-coded decisions that are expensive to reverse.

## Rampart exposure map

| Area | Current state | Post-quantum concern | Direction |
|---|---|---|---|
| Token signatures | ES256/P-256 only | Shor-vulnerable in the long term; short-lived tokens are less urgent than TLS | Introduce per-key algorithm metadata and per-client signing-algorithm policy before adding ML-DSA |
| Inbound TLS | Rampart speaks plain HTTP; deployment expects a TLS-terminating reverse proxy | The proxy determines whether users get hybrid-PQ key exchange | Make hybrid-PQ TLS a documented deployment requirement; test real negotiation |
| Outbound TLS to social IdPs | `reqwest` with `native-tls` | Behavior depends on platform TLS/configuration | Inventory platform behavior; evaluate rustls + aws-lc-rs or explicit platform verification |
| Upstream IdP verification | Accepts only RS256/ES256 | Will not accept future ML-DSA provider tokens | Keep strict allowlist now; prepare for RFC 9964 ML-DSA when Rust support is stable |
| Passkeys | `webauthn-rs` 0.5.5; classical passkeys | Most passkeys are classical today; ML-DSA passkeys are emerging | Upgrade webauthn-rs and monitor FIDO/W3C transition; support dual-classical/PQ credentials when mature |
| Key wrapping | ChaCha20-Poly1305 with 256-bit keys | Not the urgent part of PQC migration | No immediate change needed |
| Password hashing | Argon2id | Not a PQC migration issue | No immediate change needed |
| Dependencies | `jsonwebtoken` 12.0.0, `webauthn-rs` 0.5.5, vendored OpenSSL 3.6.3 in the lockfile | Migration depends on maintained implementations | Upgrade dependencies as a baseline; do not expect current `jsonwebtoken` to provide production ML-DSA |

Relevant implementation points in the pre-migration baseline (current implementation status is tracked in `docs/post-quantum-migration.md`):

- `crates/core/src/keyring.rs`: realm signing keys are documented and generated as P-256.
- `crates/oidc/src/keys.rs`: JWKs, signing, and verification are hard-coded around ES256.
- `crates/oidc/src/lib.rs`: discovery advertises only `ES256` in `id_token_signing_alg_values_supported`.
- `crates/oidc/src/upstream.rs`: social-login ID tokens are limited to RS256/ES256.
- `README.md`: production deployment expects a TLS-terminating reverse proxy.

## Rampart priority plan

### Priority 0 — inventory and dependency hygiene

- Record every place cryptography is used: JWT signatures, upstream verification, WebAuthn, TLS termination, outbound TLS, key wrapping, password hashing, refresh-token hashing, cert validation, and vendored dependencies.
- Add automated dependency auditing (`cargo audit` or equivalent) and a routine upgrade process.
- Upgrade `webauthn-rs` and `jsonwebtoken` as maintenance baseline, not because ML-DSA is already available in the current JWT crate.

### Priority 1 — hybrid-PQ TLS at the edge

- Document that production deployments must terminate TLS at a TLS 1.3 proxy supporting RFC 10024 hybrid groups.
- Provide tested example configurations for at least one proxy stack.
- Verify the negotiated group externally rather than assuming library support means hybrid was used.
- Test fragmented ClientHello and middlebox behavior.

### Priority 2 — cryptographic agility in Rampart's key model

Before adding a new algorithm, refactor the key model:

- store algorithm and parameter-set metadata with each signing key;
- remove the assumption that every stored PEM is a P-256 key;
- generate discovery metadata from actual key capabilities;
- support multiple coexisting key types in one JWKS;
- keep strict validation keyed to the expected algorithm, not whatever the token claims;
- make emergency key retirement/unpublication possible.

This refactor also helps the existing backlog item for optional RS256 support.

### Priority 3 — OIDC algorithm negotiation and migration controls

- Add per-client `id_token_signed_response_alg` policy support.
- Start with ES256 only, but design for coexistence with ML-DSA algorithms.
- Bind the accepted algorithm to client policy, preventing downgrade/substitution.
- Add conformance tests for unknown JWKs, mixed JWKS documents, oversized tokens, wrong algorithms, `alg=none`, and HMAC confusion.

### Priority 4 — ML-DSA pilot, not forced rollout

- Wait for stable RFC 9964 support in a maintained Rust JWT library.
- Prefer established cryptographic backends such as aws-lc-rs where appropriate; avoid unaudited handwritten implementations.
- Pilot ML-DSA with selected clients behind configuration.
- Measure token size, latency, memory, database/log impact, and client compatibility.
- Do not publish ML-DSA keys to general relying parties until their parsers tolerate mixed JWKS documents.

### Priority 5 — passkeys/WebAuthn transition tracking

- Upgrade `webauthn-rs` and inventory which credential algorithms are registered.
- Track FIDO/W3C ML-DSA passkey standardization and authenticator support.
- When mature, support classical and ML-DSA credentials side by side; do not force users to replace existing credentials prematurely.

### Priority 6 — continuous reassessment

- Track NIST, IETF, OpenID Foundation, FIDO Alliance, NSA/CISA guidance, and independent cryptanalysis.
- Reassess structured-lattice parameter choices if the new attack line improves materially.
- Keep HQC and SLH-DSA in mind as diversity/backup options, not immediate drop-in requirements.

## Bottom line for Rampart

No emergency ES256 key revocation is needed. The right sequence is:

1. inventory and patch;
2. hybrid-PQ TLS at the reverse proxy;
3. crypto-agile key and client-policy architecture;
4. ML-DSA pilot only after stable library support;
5. WebAuthn migration as the ecosystem matures.

The architectural goal is that replacing a signing algorithm or parameter set should be an operational change, not a redesign.
