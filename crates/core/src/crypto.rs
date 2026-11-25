use argon2::{
    password_hash::{rand_core::OsRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Argon2,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::sync::OnceLock;

const KC_PREFIX: &str = "$kc-pbkdf2$";
const KC_MAX_ITERATIONS: u32 = 5_000_000;

pub fn hash_password(password: &str) -> String {
    let salt = SaltString::generate(&mut OsRng);
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .expect("argon2 hashing failed")
        .to_string()
}

pub fn verify_password(password: &str, hash: &str) -> bool {
    if hash.starts_with(KC_PREFIX) {
        return verify_kc_pbkdf2(password, hash);
    }
    match PasswordHash::new(hash) {
        Ok(h) => Argon2::default().verify_password(password.as_bytes(), &h).is_ok(),
        Err(_) => false,
    }
}

/// Verifies against `hash` if present, otherwise burns the same CPU against a dummy hash
/// so that unknown users are not distinguishable by response time. Returns false when `hash` is None.
pub fn verify_password_or_dummy(password: &str, hash: Option<&str>) -> bool {
    static DUMMY: OnceLock<String> = OnceLock::new();
    match hash {
        Some(h) => verify_password(password, h),
        None => {
            let d = DUMMY.get_or_init(|| hash_password("rampart-dummy-password"));
            let _ = verify_password(password, d);
            false
        }
    }
}

pub fn random_token(bytes: usize) -> String {
    let mut b = vec![0u8; bytes];
    rand::rngs::OsRng.fill_bytes(&mut b);
    URL_SAFE_NO_PAD.encode(b)
}

pub fn sha256_b64(s: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(s.as_bytes()))
}

pub fn ct_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// RFC 7636 S256 check. Verifier must be 43..=128 unreserved characters.
pub fn pkce_s256_matches(verifier: &str, challenge: &str) -> bool {
    let ok_len = (43..=128).contains(&verifier.len());
    let ok_chars = verifier
        .bytes()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'.' | b'_' | b'~'));
    ok_len && ok_chars && ct_eq(&sha256_b64(verifier), challenge)
}

pub fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkce_rfc7636_vector() {
        assert!(pkce_s256_matches(
            "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        ));
        assert!(!pkce_s256_matches("short", "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"));
    }

    #[test]
    fn password_roundtrip() {
        let h = hash_password("s3cret");
        assert!(verify_password("s3cret", &h));
        assert!(!verify_password("nope", &h));
        assert!(!verify_password_or_dummy("x", None));
    }
}

fn b64_lenient(s: &str) -> Option<Vec<u8>> {
    use base64::engine::general_purpose::STANDARD_NO_PAD;
    let clean: String = s.chars().filter(|c| !c.is_whitespace() && *c != '=').collect();
    STANDARD_NO_PAD.decode(clean).ok()
}

fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// True for hashes imported from another system that should be upgraded to argon2id after a
/// successful login.
pub fn needs_rehash(hash: &str) -> bool {
    hash.starts_with(KC_PREFIX)
}

/// Builds Rampart's storable form of a Keycloak PBKDF2 credential:
/// `$kc-pbkdf2$<sha1|sha256|sha512>$<iterations>$<salt b64>$<hash b64>`.
///
/// Mirrors Keycloak's `Pbkdf2PasswordHashProvider`: PBKDF2-HMAC over the UTF-8 password, the base64
/// salt from `secretData.salt`, `credentialData.hashIterations`, and a derived-key length equal to
/// the decoded stored value (256 bits for pbkdf2-sha256, 512 otherwise).
pub fn kc_pbkdf2_from_keycloak(algorithm_id: &str, iterations: u32, salt_b64: &str, value_b64: &str) -> Result<String, String> {
    let alg = match algorithm_id {
        "pbkdf2" => "sha1",
        "pbkdf2-sha256" => "sha256",
        "pbkdf2-sha512" => "sha512",
        other => return Err(format!("unsupported Keycloak hash algorithm '{other}'")),
    };
    if iterations == 0 || iterations > KC_MAX_ITERATIONS {
        return Err(format!("iteration count {iterations} out of range"));
    }
    let salt = b64_lenient(salt_b64).filter(|s| !s.is_empty()).ok_or("salt is not valid base64")?;
    let val = b64_lenient(value_b64).filter(|s| !s.is_empty()).ok_or("hash value is not valid base64")?;
    use base64::engine::general_purpose::STANDARD;
    Ok(format!("{KC_PREFIX}{alg}${iterations}${}${}", STANDARD.encode(salt), STANDARD.encode(val)))
}

fn verify_kc_pbkdf2(password: &str, stored: &str) -> bool {
    let parts: Vec<&str> = stored.split('$').collect();
    if parts.len() != 6 {
        return false;
    }
    let Ok(iterations) = parts[3].parse::<u32>() else { return false };
    if iterations == 0 || iterations > KC_MAX_ITERATIONS {
        return false;
    }
    let (Some(salt), Some(want)) = (b64_lenient(parts[4]), b64_lenient(parts[5])) else { return false };
    let mut out = vec![0u8; want.len()];
    match parts[2] {
        "sha1" => pbkdf2::pbkdf2_hmac::<sha1::Sha1>(password.as_bytes(), &salt, iterations, &mut out),
        "sha256" => pbkdf2::pbkdf2_hmac::<sha2::Sha256>(password.as_bytes(), &salt, iterations, &mut out),
        "sha512" => pbkdf2::pbkdf2_hmac::<sha2::Sha512>(password.as_bytes(), &salt, iterations, &mut out),
        _ => return false,
    }
    ct_eq_bytes(&out, &want)
}

#[cfg(test)]
mod kc_tests {
    use super::*;

    // Vectors generated independently with Python's hashlib.pbkdf2_hmac.
    const SALT: &str = "AAECAwQFBgcICQoLDA0ODw==";
    const V: [(&str, &str, &str); 3] = [
        ("pbkdf2", "ndhWw3a4srcTtr4HQFTLiKRlVuARheqNDSZ/M5xlIWnV8dW5o4FxWW4SX6V6pwPMFQrFliwwmyqHNSBeApSZPA==", "sha1"),
        ("pbkdf2-sha256", "yRTMTwbMbo9G0VfjobWqerzuuxe7BETNTErBbKKumGQ=", "sha256"),
        ("pbkdf2-sha512", "Xpx07WjVx4vCIvrmBRj8uOoVVtGqJqtUv2J5bhizSQs7osCteF7W4A61dZDqSIqQjO+dxO6p5FT/Uy7QRBXSXA==", "sha512"),
    ];

    #[test]
    fn keycloak_pbkdf2_variants_verify() {
        for (id, val, _) in V {
            let h = kc_pbkdf2_from_keycloak(id, 1000, SALT, val).unwrap();
            assert!(needs_rehash(&h));
            assert!(verify_password("correct horse", &h), "{id}");
            assert!(!verify_password("wrong horse", &h), "{id}");
        }
    }

    #[test]
    fn rejects_bad_input() {
        assert!(kc_pbkdf2_from_keycloak("argon2", 1, SALT, "AAAA").is_err());
        assert!(kc_pbkdf2_from_keycloak("pbkdf2-sha256", 0, SALT, "AAAA").is_err());
        assert!(kc_pbkdf2_from_keycloak("pbkdf2-sha256", 99_999_999, SALT, "AAAA").is_err());
        assert!(!verify_password("x", "$kc-pbkdf2$sha256$1000$only-three-parts"));
    }
}
