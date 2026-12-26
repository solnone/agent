//! Pure-Rust RFC 6238 TOTP (SHA-1, 6 digits, 30s period) and Encrypt-then-MAC secret storage.
//!
//! Zero `unsafe` code. Uses `argon2`'s `OsRng` for CSPRNG nonces/secrets, `hmac` + `sha1` for
//! RFC 4226/6238 HOTP/TOTP, `hmac` + `sha2` for domain-separated authenticated encryption, and
//! `subtle::ConstantTimeEq` for all secret/tag/code comparisons.

mod cipher;

#[cfg(test)]
mod tests;

use argon2::password_hash::rand_core::{OsRng, RngCore as _};
use domain::DomainError;
use hmac::{Hmac, Mac as _};
use sha1::Sha1;
use subtle::ConstantTimeEq as _;

pub use cipher::{
    DEFAULT_MFA_KEY_ID, MIN_MFA_ENCRYPTION_KEY_LEN, MfaSecretCipher, validate_mfa_key_id,
};

type HmacSha1 = Hmac<Sha1>;

/// Standard TOTP time-step duration in seconds (RFC 6238).
pub const TOTP_PERIOD_SECS: u64 = 30;
/// Standard number of decimal digits in a TOTP code.
pub const TOTP_DIGITS: u32 = 6;
/// Allowed clock skew in steps on each side of the current step (`±30s`).
pub const TOTP_ALLOWED_SKEW_STEPS: i64 = 1;
/// Length in bytes of freshly generated TOTP shared secrets (160 bits, RFC 4226 recommended).
pub const TOTP_SECRET_BYTES: usize = 20;
/// Default issuer label embedded in `otpauth://` provisioning URIs.
pub const TOTP_ISSUER: &str = "RefundAgentOps";

const BASE32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// Generates a cryptographically random 160-bit TOTP shared secret.
pub fn generate_totp_secret() -> Vec<u8> {
    let mut secret = vec![0_u8; TOTP_SECRET_BYTES];
    OsRng.fill_bytes(&mut secret);
    secret
}

/// Encodes arbitrary bytes using RFC 4648 Base32 (uppercase, no padding).
pub fn encode_base32_nopad(input: &[u8]) -> String {
    if input.is_empty() {
        return String::new();
    }
    let out_len = input.len().saturating_mul(8).div_ceil(5);
    let mut out = String::with_capacity(out_len);
    let mut buffer: u32 = 0;
    let mut bits_left: u32 = 0;

    for &byte in input {
        buffer = (buffer << 8) | u32::from(byte);
        bits_left += 8;
        while bits_left >= 5 {
            bits_left -= 5;
            let idx = usize::try_from((buffer >> bits_left) & 0x1F).unwrap_or(0);
            out.push(char::from(BASE32_ALPHABET[idx]));
        }
    }
    if bits_left > 0 {
        let idx = usize::try_from((buffer << (5 - bits_left)) & 0x1F).unwrap_or(0);
        out.push(char::from(BASE32_ALPHABET[idx]));
    }
    out
}

/// Decodes an RFC 4648 Base32 string (case-insensitive, ignoring spaces/hyphens, unpadded).
pub fn decode_base32_nopad(encoded: &str) -> Result<Vec<u8>, DomainError> {
    let mut out = Vec::with_capacity(encoded.len().saturating_mul(5) / 8);
    let mut buffer: u32 = 0;
    let mut bits_left: u32 = 0;

    for ch in encoded.bytes() {
        if matches!(ch, b' ' | b'-' | b'\t' | b'\r' | b'\n') {
            continue;
        }
        let val = match ch {
            b'A'..=b'Z' => ch - b'A',
            b'a'..=b'z' => ch - b'a',
            b'2'..=b'7' => 26 + (ch - b'2'),
            _ => {
                return Err(DomainError::Validation(
                    "invalid base32 character in TOTP secret".to_owned(),
                ));
            }
        };
        buffer = (buffer << 5) | u32::from(val);
        bits_left += 5;
        if bits_left >= 8 {
            bits_left -= 8;
            let byte = u8::try_from((buffer >> bits_left) & 0xFF).unwrap_or(0);
            out.push(byte);
        }
    }
    Ok(out)
}

/// Computes a 6-digit RFC 6238 / RFC 4226 TOTP code for the given counter `step`.
pub fn compute_totp_at_step(secret: &[u8], step: i64) -> Result<String, DomainError> {
    if secret.is_empty() {
        return Err(DomainError::Validation(
            "TOTP secret must not be empty".to_owned(),
        ));
    }
    let mut mac = HmacSha1::new_from_slice(secret)
        .map_err(|err| DomainError::Infrastructure(format!("TOTP HMAC init failed: {err}")))?;
    mac.update(&step.to_be_bytes());
    let digest = mac.finalize().into_bytes();

    let offset = usize::from(digest[19] & 0x0F);
    let binary = u32::from_be_bytes([
        digest[offset] & 0x7F,
        digest[offset + 1],
        digest[offset + 2],
        digest[offset + 3],
    ]);
    let modulus = 10_u32.pow(TOTP_DIGITS);
    Ok(format!("{:06}", binary % modulus))
}

/// Computes the current TOTP time-step index for `unix_secs`.
pub const fn totp_step_for_unix_secs(unix_secs: i64) -> i64 {
    let period = TOTP_PERIOD_SECS.cast_signed();
    unix_secs.div_euclid(period)
}

/// Verifies a 6-digit TOTP code against `secret` at `unix_secs` with `±TOTP_ALLOWED_SKEW_STEPS`
/// clock-skew tolerance using constant-time comparison.
///
/// Returns `Ok(Some(matched_step))` when valid (for monotonic anti-replay persistence), or
/// `Ok(None)` when malformed or non-matching.
pub fn verify_totp_code(
    secret: &[u8],
    code: &str,
    unix_secs: i64,
) -> Result<Option<i64>, DomainError> {
    let trimmed = code.trim();
    if trimmed.len() != TOTP_DIGITS as usize || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return Ok(None);
    }
    let provided = trimmed.as_bytes();
    let current_step = totp_step_for_unix_secs(unix_secs);

    let mut matched: Option<i64> = None;
    for offset in -TOTP_ALLOWED_SKEW_STEPS..=TOTP_ALLOWED_SKEW_STEPS {
        let Some(step) = current_step.checked_add(offset) else {
            continue;
        };
        if step < 0 {
            continue;
        }
        let expected = compute_totp_at_step(secret, step)?;
        if bool::from(provided.ct_eq(expected.as_bytes())) && matched.is_none() {
            matched = Some(step);
        }
    }
    Ok(matched)
}

/// Builds a standards-compliant `otpauth://totp/...` provisioning URI for authenticator apps.
pub fn build_otpauth_uri(issuer: &str, account_email: &str, secret_base32: &str) -> String {
    let enc_issuer = percent_encode_uri_component(issuer);
    let enc_account = percent_encode_uri_component(account_email);
    format!(
        "otpauth://totp/{enc_issuer}:{enc_account}?secret={secret_base32}&issuer={enc_issuer}&algorithm=SHA1&digits={TOTP_DIGITS}&period={TOTP_PERIOD_SECS}"
    )
}

fn percent_encode_uri_component(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for byte in raw.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(byte));
        } else {
            out.push('%');
            out.push(hex_upper(byte >> 4));
            out.push(hex_upper(byte & 0x0F));
        }
    }
    out
}

const fn hex_upper(nibble: u8) -> char {
    match nibble {
        0..=9 => (b'0' + nibble) as char,
        10..=15 => (b'A' + (nibble - 10)) as char,
        _ => '0',
    }
}
