use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
use secrecy::SecretString;

use super::{
    DEFAULT_MFA_KEY_ID, MfaSecretCipher, build_otpauth_uri,
    cipher::{CIPHER_VERSION_AAD, CIPHER_VERSION_PREFIX},
    compute_totp_at_step, decode_base32_nopad, encode_base32_nopad, generate_totp_secret,
    totp_step_for_unix_secs, verify_totp_code,
};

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
    assert!(MfaSecretCipher::with_key_rotation("k2", &key_2, &[("k2".to_owned(), key_1)]).is_err());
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
