//! Pure-Rust RFC 6238 TOTP (SHA-1, 6 digits, 30s period) and Encrypt-then-MAC secret storage.
//!
//! Zero `unsafe` code. Uses `argon2`'s `OsRng` for CSPRNG nonces/secrets, `hmac` + `sha1` for
//! RFC 4226/6238 HOTP/TOTP, `hmac` + `sha2` for domain-separated authenticated encryption, and
//! `subtle::ConstantTimeEq` for all secret/tag/code comparisons.

use argon2::password_hash::rand_core::{OsRng, RngCore as _};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
use domain::DomainError;
use hmac::{Hmac, Mac as _};
use secrecy::{ExposeSecret, SecretString};
use sha1::Sha1;
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq as _;

type HmacSha1 = Hmac<Sha1>;
type HmacSha256 = Hmac<Sha256>;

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
/// Default key identifier assigned to the primary MFA encryption key.
pub const DEFAULT_MFA_KEY_ID: &str = "v1";
/// Minimum required byte length for `MFA_ENCRYPTION_KEY`.
pub const MIN_MFA_ENCRYPTION_KEY_LEN: usize = 32;

const BASE32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const CIPHER_VERSION_PREFIX: &str = "v1:";
const CIPHER_VERSION_AAD: &[u8] = b"v1";
const CIPHER_NONCE_LEN: usize = 16;
const CIPHER_TAG_LEN: usize = 32;
const ENC_KEY_DOMAIN: &[u8] = b"refund-agent:mfa:enc:v1";
const MAC_KEY_DOMAIN: &[u8] = b"refund-agent:mfa:mac:v1";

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

/// Authenticated Encrypt-then-MAC cipher protecting stored TOTP shared secrets at rest.
///
/// Format:
/// - Newly encrypted values: `v1:<kid>:<base64(nonce[16] || ciphertext[N] || hmac_sha256_tag[32])>`
/// - Legacy values (decrypt-only): `v1:<base64(nonce[16] || ciphertext[N] || hmac_sha256_tag[32])>`
#[derive(Clone)]
pub struct MfaSecretCipher {
    primary: MfaKeyMaterial,
    previous: Vec<MfaKeyMaterial>,
}

#[derive(Clone)]
struct MfaKeyMaterial {
    kid: String,
    enc_key: [u8; 32],
    mac_key: [u8; 32],
}

impl std::fmt::Debug for MfaKeyMaterial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MfaKeyMaterial")
            .field("kid", &self.kid)
            .field("enc_key", &"[REDACTED]")
            .field("mac_key", &"[REDACTED]")
            .finish()
    }
}

impl std::fmt::Debug for MfaSecretCipher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MfaSecretCipher")
            .field("primary", &self.primary)
            .field("previous_count", &self.previous.len())
            .finish()
    }
}

impl MfaKeyMaterial {
    fn from_secret(kid: String, master_key: &SecretString) -> Result<Self, DomainError> {
        validate_mfa_key_id(&kid)?;
        let key_bytes = master_key.expose_secret().as_bytes();
        if key_bytes.len() < MIN_MFA_ENCRYPTION_KEY_LEN {
            return Err(DomainError::Validation(format!(
                "MFA encryption key must be at least {MIN_MFA_ENCRYPTION_KEY_LEN} bytes"
            )));
        }
        let enc_key = derive_subkey(key_bytes, ENC_KEY_DOMAIN)?;
        let mac_key = derive_subkey(key_bytes, MAC_KEY_DOMAIN)?;
        Ok(Self {
            kid,
            enc_key,
            mac_key,
        })
    }

    fn encrypt_with_aad(&self, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, DomainError> {
        let mut nonce = [0_u8; CIPHER_NONCE_LEN];
        OsRng.fill_bytes(&mut nonce);

        let ciphertext = apply_sha256_ctr(&self.enc_key, &nonce, plaintext);
        let tag = compute_mac_tag_with_aad(&self.mac_key, aad, &nonce, &ciphertext)?;

        let mut blob = Vec::with_capacity(CIPHER_NONCE_LEN + ciphertext.len() + CIPHER_TAG_LEN);
        blob.extend_from_slice(&nonce);
        blob.extend_from_slice(&ciphertext);
        blob.extend_from_slice(&tag);
        Ok(blob)
    }

    fn decrypt_with_aad(&self, blob: &[u8], aad: &[u8]) -> Result<Vec<u8>, DomainError> {
        let (nonce, rest) = blob.split_at(CIPHER_NONCE_LEN);
        let (ciphertext, tag) = rest.split_at(rest.len() - CIPHER_TAG_LEN);
        let expected_tag = compute_mac_tag_with_aad(&self.mac_key, aad, nonce, ciphertext)?;
        if !bool::from(tag.ct_eq(&expected_tag)) {
            return Err(DomainError::Infrastructure(
                "encrypted MFA secret authentication check failed".to_owned(),
            ));
        }
        Ok(apply_sha256_ctr(&self.enc_key, nonce, ciphertext))
    }
}

/// Validates an MFA encryption key identifier (`kid`) so it safely embeds in `v1:<kid>:<b64>`.
pub fn validate_mfa_key_id(kid: &str) -> Result<(), DomainError> {
    if kid.is_empty() || kid.contains(':') || kid.chars().any(char::is_whitespace) {
        return Err(DomainError::Validation(
            "MFA key id must be non-empty and must not contain ':' or whitespace".to_owned(),
        ));
    }
    Ok(())
}

impl MfaSecretCipher {
    /// Derives independent encryption and MAC subkeys from `master_key` via HMAC-SHA256.
    pub fn from_master_key(master_key: &SecretString) -> Result<Self, DomainError> {
        Self::with_key_rotation(DEFAULT_MFA_KEY_ID, master_key, &[])
    }

    /// Creates a cipher encrypting with `primary_kid`/`primary_key` while accepting ciphertexts
    /// encrypted under `previous_keys` during zero-downtime key rotation.
    pub fn with_key_rotation(
        primary_kid: &str,
        primary_key: &SecretString,
        previous_keys: &[(String, SecretString)],
    ) -> Result<Self, DomainError> {
        let primary = MfaKeyMaterial::from_secret(primary_kid.trim().to_owned(), primary_key)?;
        let mut seen_kids = std::collections::HashSet::with_capacity(previous_keys.len() + 1);
        seen_kids.insert(primary.kid.clone());

        let mut previous = Vec::with_capacity(previous_keys.len());
        for (kid, secret) in previous_keys {
            let trimmed_kid = kid.trim().to_owned();
            validate_mfa_key_id(&trimmed_kid)?;
            if !seen_kids.insert(trimmed_kid.clone()) {
                return Err(DomainError::Validation(format!(
                    "duplicate MFA encryption key id '{trimmed_kid}'"
                )));
            }
            previous.push(MfaKeyMaterial::from_secret(trimmed_kid, secret)?);
        }

        Ok(Self { primary, previous })
    }

    /// Encrypts `plaintext` with the primary key, a fresh 16-byte CSPRNG nonce, and HMAC-SHA256.
    pub fn encrypt(&self, plaintext: &[u8]) -> Result<String, DomainError> {
        let prefix = format!("{CIPHER_VERSION_PREFIX}{}:", self.primary.kid);
        let blob = self
            .primary
            .encrypt_with_aad(plaintext, prefix.as_bytes())?;
        Ok(format!("{prefix}{}", BASE64_STANDARD.encode(blob)))
    }

    /// Verifies the HMAC-SHA256 authentication tag in constant time before decrypting.
    /// Supports both key-identified `v1:<kid>:<b64>` and legacy `v1:<b64>` ciphertexts.
    pub fn decrypt(&self, encoded: &str) -> Result<Vec<u8>, DomainError> {
        let Some(rest) = encoded.strip_prefix(CIPHER_VERSION_PREFIX) else {
            return Err(DomainError::Infrastructure(
                "unsupported encrypted MFA secret format".to_owned(),
            ));
        };

        if let Some((kid, b64)) = rest.split_once(':') {
            let blob = decode_mfa_blob(b64)?;
            let material = std::iter::once(&self.primary)
                .chain(self.previous.iter())
                .find(|k| k.kid == kid)
                .ok_or_else(|| {
                    DomainError::Infrastructure("unknown MFA encryption key id".to_owned())
                })?;
            let aad = format!("{CIPHER_VERSION_PREFIX}{kid}:");
            return material.decrypt_with_aad(&blob, aad.as_bytes());
        }

        // Legacy `v1:<base64>` without key id: try primary then previous keys.
        let blob = decode_mfa_blob(rest)?;
        for material in std::iter::once(&self.primary).chain(self.previous.iter()) {
            if let Ok(plaintext) = material.decrypt_with_aad(&blob, CIPHER_VERSION_AAD) {
                return Ok(plaintext);
            }
        }
        Err(DomainError::Infrastructure(
            "encrypted MFA secret authentication check failed".to_owned(),
        ))
    }
}

fn decode_mfa_blob(b64: &str) -> Result<Vec<u8>, DomainError> {
    let blob = BASE64_STANDARD.decode(b64).map_err(|_| {
        DomainError::Infrastructure("invalid base64 in encrypted MFA secret".to_owned())
    })?;
    if blob.len() < CIPHER_NONCE_LEN + CIPHER_TAG_LEN {
        return Err(DomainError::Infrastructure(
            "encrypted MFA secret payload is truncated".to_owned(),
        ));
    }
    Ok(blob)
}

fn derive_subkey(master_key: &[u8], domain: &[u8]) -> Result<[u8; 32], DomainError> {
    let mut mac = HmacSha256::new_from_slice(master_key)
        .map_err(|err| DomainError::Infrastructure(format!("MFA key derivation failed: {err}")))?;
    mac.update(domain);
    let digest = mac.finalize().into_bytes();
    let mut key = [0_u8; 32];
    key.copy_from_slice(&digest);
    Ok(key)
}

fn compute_mac_tag_with_aad(
    mac_key: &[u8; 32],
    aad: &[u8],
    nonce: &[u8],
    ciphertext: &[u8],
) -> Result<[u8; CIPHER_TAG_LEN], DomainError> {
    let mut mac = HmacSha256::new_from_slice(mac_key)
        .map_err(|err| DomainError::Infrastructure(format!("MFA MAC init failed: {err}")))?;
    mac.update(aad);
    mac.update(nonce);
    mac.update(ciphertext);
    let digest = mac.finalize().into_bytes();
    let mut tag = [0_u8; CIPHER_TAG_LEN];
    tag.copy_from_slice(&digest);
    Ok(tag)
}

fn apply_sha256_ctr(enc_key: &[u8; 32], nonce: &[u8], input: &[u8]) -> Vec<u8> {
    let mut output = Vec::with_capacity(input.len());
    for (block_idx, chunk) in input.chunks(32).enumerate() {
        let mut hasher = Sha256::new();
        hasher.update(enc_key);
        hasher.update(nonce);
        let counter = u32::try_from(block_idx).unwrap_or(u32::MAX);
        hasher.update(counter.to_be_bytes());
        let keystream = hasher.finalize();
        for (&b, &k) in chunk.iter().zip(keystream.iter()) {
            output.push(b ^ k);
        }
    }
    output
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn rfc6238_sha1_official_test_vectors_match() {
        // RFC 6238 Appendix B test seed for SHA-1 ("12345678901234567890").
        let seed = b"12345678901234567890";
        for (unix_secs, expected_6_digit) in [
            (59_i64, "287082"),
            (1_111_111_109_i64, "081804"),
            (1_111_111_111_i64, "050471"),
            (1_234_567_890_i64, "005924"),
            (2_000_000_000_i64, "279037"),
        ] {
            let step = totp_step_for_unix_secs(unix_secs);
            assert_eq!(compute_totp_at_step(seed, step).unwrap(), expected_6_digit);
            assert_eq!(
                verify_totp_code(seed, expected_6_digit, unix_secs).unwrap(),
                Some(step)
            );
        }
    }

    #[test]
    fn verify_totp_code_honors_skew_window_and_rejects_bad_input() {
        let seed = b"12345678901234567890";
        let now = 1_700_000_010_i64;
        let current_step = totp_step_for_unix_secs(now);
        let prev_code = compute_totp_at_step(seed, current_step - 1).unwrap();
        let next_code = compute_totp_at_step(seed, current_step + 1).unwrap();
        let too_old = compute_totp_at_step(seed, current_step - 2).unwrap();

        assert_eq!(
            verify_totp_code(seed, &prev_code, now).unwrap(),
            Some(current_step - 1)
        );
        assert_eq!(
            verify_totp_code(seed, &next_code, now).unwrap(),
            Some(current_step + 1)
        );
        assert_eq!(verify_totp_code(seed, &too_old, now).unwrap(), None);
        assert_eq!(verify_totp_code(seed, "12345", now).unwrap(), None);
        assert_eq!(verify_totp_code(seed, "abcdef", now).unwrap(), None);
    }

    #[test]
    fn base32_round_trips_and_rejects_invalid_characters() {
        let secret = generate_totp_secret();
        let encoded = encode_base32_nopad(&secret);
        assert_eq!(encoded.len(), 32);
        assert_eq!(decode_base32_nopad(&encoded).unwrap(), secret);
        assert_eq!(
            decode_base32_nopad(&encoded.to_ascii_lowercase()).unwrap(),
            secret
        );
        assert!(decode_base32_nopad("INVALID=1890").is_err());
    }

    #[test]
    fn mfa_secret_cipher_round_trips_uses_random_nonces_and_rejects_tampering() {
        let key_a = SecretString::from("master-key-a-must-be-at-least-32-bytes".to_owned());
        let key_b = SecretString::from("master-key-b-must-be-at-least-32-bytes".to_owned());
        let cipher_a = MfaSecretCipher::from_master_key(&key_a).unwrap();
        let cipher_b = MfaSecretCipher::from_master_key(&key_b).unwrap();
        let secret = generate_totp_secret();

        let enc1 = cipher_a.encrypt(&secret).unwrap();
        let enc2 = cipher_a.encrypt(&secret).unwrap();
        assert_ne!(enc1, enc2);
        assert_eq!(cipher_a.decrypt(&enc1).unwrap(), secret);
        assert_eq!(cipher_a.decrypt(&enc2).unwrap(), secret);
        assert!(cipher_b.decrypt(&enc1).is_err());

        // Tamper one byte in decoded payload -> MAC fails before decrypting.
        let (kid, b64) = enc1
            .strip_prefix(CIPHER_VERSION_PREFIX)
            .unwrap()
            .split_once(':')
            .unwrap();
        assert_eq!(kid, DEFAULT_MFA_KEY_ID);
        let mut raw = BASE64_STANDARD.decode(b64).unwrap();
        let mid = raw.len() / 2;
        raw[mid] ^= 0xFF;
        let tampered = format!(
            "{CIPHER_VERSION_PREFIX}{kid}:{}",
            BASE64_STANDARD.encode(raw)
        );
        assert!(cipher_a.decrypt(&tampered).is_err());
        assert!(cipher_a.decrypt("v2:AAAA").is_err());
    }

    #[test]
    fn mfa_secret_cipher_supports_key_rotation_and_legacy_format() {
        let key_1 = SecretString::from("mfa-rotation-key-one-at-least-32-bytes".to_owned());
        let key_2 = SecretString::from("mfa-rotation-key-two-at-least-32-bytes".to_owned());
        let secret = generate_totp_secret();

        let cipher_v1 = MfaSecretCipher::with_key_rotation("k1", &key_1, &[]).unwrap();
        let enc_v1 = cipher_v1.encrypt(&secret).unwrap();
        assert!(enc_v1.starts_with("v1:k1:"));

        // Construct a legacy v1:<base64> ciphertext encrypted with key_1.
        let legacy_blob = cipher_v1
            .primary
            .encrypt_with_aad(&secret, CIPHER_VERSION_AAD)
            .unwrap();
        let legacy_enc = format!(
            "{CIPHER_VERSION_PREFIX}{}",
            BASE64_STANDARD.encode(legacy_blob)
        );
        assert_eq!(cipher_v1.decrypt(&legacy_enc).unwrap(), secret);

        // Rotate to k2 with k1 retained in previous keys.
        let rotated =
            MfaSecretCipher::with_key_rotation("k2", &key_2, &[("k1".to_owned(), key_1.clone())])
                .unwrap();
        assert_eq!(rotated.decrypt(&enc_v1).unwrap(), secret);
        assert_eq!(rotated.decrypt(&legacy_enc).unwrap(), secret);

        let enc_v2 = rotated.encrypt(&secret).unwrap();
        assert!(enc_v2.starts_with("v1:k2:"));
        assert_eq!(rotated.decrypt(&enc_v2).unwrap(), secret);

        // Tampering with kid fails MAC check even though k2 exists.
        let b64_v1 = enc_v1.strip_prefix("v1:k1:").unwrap();
        assert!(rotated.decrypt(&format!("v1:k2:{b64_v1}")).is_err());
        assert!(rotated.decrypt(&format!("v1:unknown:{b64_v1}")).is_err());

        // Reject invalid / duplicate kids and short keys.
        assert!(MfaSecretCipher::with_key_rotation("bad:id", &key_2, &[]).is_err());
        assert!(
            MfaSecretCipher::with_key_rotation("k2", &key_2, &[("k2".to_owned(), key_1)]).is_err()
        );
        let short = SecretString::from("too-short".to_owned());
        assert!(MfaSecretCipher::from_master_key(&short).is_err());
    }

    #[test]
    fn otpauth_uri_encodes_issuer_and_account_cleanly() {
        let uri = build_otpauth_uri("Refund Agent Ops", "admin@example.com", "JBSWY3DPEHPK3PXP");
        assert!(uri.starts_with(
            "otpauth://totp/Refund%20Agent%20Ops:admin%40example.com?secret=JBSWY3DPEHPK3PXP"
        ));
        assert!(uri.contains("&issuer=Refund%20Agent%20Ops"));
        assert!(uri.contains("&algorithm=SHA1&digits=6&period=30"));
    }
}
