//! Time-based one-time passwords (RFC 6238) and recovery codes.
//!
//! TOTP uses the interoperable baseline: HMAC-SHA1, 30-second steps and six digits. Secrets are
//! 160 bits, base32 encoded. Recovery codes are high-entropy one-use fallback codes; only their
//! SHA-256 digests are stored.
use crate::crypto;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use data_encoding::BASE32_NOPAD;
use hmac::{Hmac, Mac};
use rand::RngCore;
use sha1::Sha1;
use sha2::{Digest, Sha256};

pub const STEP_SECS: i64 = 30;
pub const DIGITS: usize = 6;
pub const RECOVERY_COUNT: usize = 8;

type HmacSha1 = Hmac<Sha1>;

fn hotp(secret: &[u8], counter: u64, digits: usize) -> String {
    let mut h = HmacSha1::new_from_slice(secret).expect("HMAC accepts keys of any length");
    h.update(&counter.to_be_bytes());
    let hs = h.finalize().into_bytes();
    let offset = (hs[hs.len() - 1] & 0x0f) as usize;
    let binary =
        ((u32::from(hs[offset]) & 0x7f) << 24) | (u32::from(hs[offset + 1]) << 16) | (u32::from(hs[offset + 2]) << 8) | u32::from(hs[offset + 3]);
    let modulo = 10u32.pow(digits as u32);
    format!("{:0width$}", binary % modulo, width = digits)
}

fn decode_secret(secret: &str) -> Option<Vec<u8>> {
    let clean: String = secret.chars().filter(|c| !c.is_whitespace() && *c != '-').map(|c| c.to_ascii_uppercase()).collect();
    let bytes = BASE32_NOPAD.decode(clean.as_bytes()).ok()?;
    (bytes.len() >= 10).then_some(bytes)
}

/// A fresh 160-bit TOTP secret, base32 without padding.
pub fn generate_secret() -> String {
    let mut b = [0u8; 20];
    rand::rngs::OsRng.fill_bytes(&mut b);
    BASE32_NOPAD.encode(&b)
}

/// The current code. Exposed for setup verification and tests; login uses [`verify_at`].
pub fn code_at(secret: &str, timestamp: i64) -> Option<String> {
    let secret = decode_secret(secret)?;
    Some(hotp(&secret, (timestamp / STEP_SECS) as u64, DIGITS))
}

/// Returns the accepted counter step when `code` is valid within +/- `window` steps of `now`.
pub fn verify_at(secret: &str, code: &str, now: i64, window: i64) -> Option<i64> {
    let code: String = code.chars().filter(|c| !c.is_whitespace() && *c != '-').collect();
    if code.len() != DIGITS || !code.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let secret = decode_secret(secret)?;
    let step = now / STEP_SECS;
    // Prefer the newest matching step. Six-digit collisions across neighbouring windows are rare
    // but possible; choosing the newest avoids rejecting a genuinely fresh code as a replay.
    for offset in (-window..=window).rev() {
        let candidate_step = step + offset;
        if candidate_step < 0 {
            continue;
        }
        let candidate = hotp(&secret, candidate_step as u64, DIGITS);
        if crypto::ct_eq(&candidate, &code) {
            return Some(candidate_step);
        }
    }
    None
}

fn urlenc(s: &str) -> String {
    // byte_serialize is form encoding, where spaces are `+`. In a URI path `+` is a literal
    // plus, so convert it to RFC 3986 `%20`; literal plus characters are already `%2B`.
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect::<String>().replace('+', "%20")
}

/// otpauth URL understood by common authenticator applications.
pub fn otpauth_url(issuer: &str, account: &str, secret: &str) -> String {
    format!(
        "otpauth://totp/{}:{}?secret={}&issuer={}&algorithm=SHA1&digits={DIGITS}&period={STEP_SECS}",
        urlenc(issuer),
        urlenc(account),
        secret,
        urlenc(issuer)
    )
}

const RECOVERY_ALPHABET: &[u8; 32] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

fn random_recovery_code() -> String {
    let mut bytes = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    let raw: String = bytes.iter().map(|b| RECOVERY_ALPHABET[(b & 31) as usize] as char).collect();
    format!("{}-{}-{}", &raw[..4], &raw[4..8], &raw[8..])
}

/// Generates plaintext recovery codes. Show them once; store only [`hash_recovery_code`] digests.
pub fn generate_recovery_codes() -> Vec<String> {
    (0..RECOVERY_COUNT).map(|_| random_recovery_code()).collect()
}

pub fn canonical_recovery_code(code: &str) -> String {
    code.chars().filter(|c| c.is_ascii_alphanumeric()).map(|c| c.to_ascii_uppercase()).collect()
}

pub fn hash_recovery_code(code: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(canonical_recovery_code(code).as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ascii_secret() -> String {
        BASE32_NOPAD.encode(b"12345678901234567890")
    }

    #[test]
    fn rfc6238_sha1_vectors() {
        // RFC 6238 test values are eight digits; production login uses six.
        let secret = b"12345678901234567890";
        for (t, want) in [
            (59, "94287082"),
            (1_111_111_109, "07081804"),
            (1_111_111_111, "14050471"),
            (1_234_567_890, "89005924"),
            (2_000_000_000, "69279037"),
            (20_000_000_000, "65353130"),
        ] {
            assert_eq!(hotp(secret, t / 30, 8), want, "t={t}");
        }
    }

    #[test]
    fn verifies_current_neighbouring_and_rejects_bad_codes() {
        let secret = ascii_secret();
        let now = 59;
        assert_eq!(verify_at(&secret, "287082", now, 1), Some(1));
        assert_eq!(verify_at(&secret, "287082", now + STEP_SECS, 1), Some(1), "previous step is accepted");
        assert_eq!(verify_at(&secret, "000000", now, 1), None);
        assert!(verify_at(&secret, "94287", now, 1).is_none());
        assert!(verify_at(&secret, "94287x", now, 1).is_none());
        assert!(verify_at("bad secret", "942870", now, 1).is_none());
    }

    #[test]
    fn recovery_codes_are_formatted_and_hash_canonical_input() {
        let codes = generate_recovery_codes();
        assert_eq!(codes.len(), RECOVERY_COUNT);
        assert!(codes.iter().all(|c| c.len() == 14 && c.chars().filter(|x| *x == '-').count() == 2));
        assert_ne!(codes[0], codes[1]);
        let mixed = codes[0].to_lowercase().replace('-', "");
        assert_eq!(hash_recovery_code(&mixed), hash_recovery_code(&codes[0]));
    }

    #[test]
    fn otpauth_url_escapes_label_and_issuer() {
        let url = otpauth_url("Rampart Demo", "alice@example.com", "ABC234");
        assert!(url.starts_with("otpauth://totp/Rampart%20Demo:alice%40example.com?"), "{url}");
        assert!(url.contains("secret=ABC234"));
        assert!(url.contains("issuer=Rampart%20Demo"));
    }
}
