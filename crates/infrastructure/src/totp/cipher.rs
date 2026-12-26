//! Authenticated Encrypt-then-MAC cipher protecting stored TOTP shared secrets at rest.

use argon2::password_hash::rand_core::{OsRng, RngCore as _};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
use domain::DomainError;
use hmac::{Hmac, Mac as _};
use secrecy::{ExposeSecret, SecretString};
use sha2::{Digest as _, Sha256};
use subtle::ConstantTimeEq as _;

type HmacSha256 = Hmac<Sha256>;

/// Default key identifier assigned to the primary MFA encryption key.
pub const DEFAULT_MFA_KEY_ID: &str = "v1";
/// Minimum required byte length for `MFA_ENCRYPTION_KEY`.
pub const MIN_MFA_ENCRYPTION_KEY_LEN: usize = 32;

pub(super) const CIPHER_VERSION_PREFIX: &str = "v1:";
pub(super) const CIPHER_VERSION_AAD: &[u8] = b"v1";
const CIPHER_NONCE_LEN: usize = 16;
const CIPHER_TAG_LEN: usize = 32;
const ENC_KEY_DOMAIN: &[u8] = b"refund-agent:mfa:enc:v1";
const MAC_KEY_DOMAIN: &[u8] = b"refund-agent:mfa:mac:v1";

/// Authenticated Encrypt-then-MAC cipher protecting stored TOTP shared secrets at rest.
///
/// Format:
/// - Newly encrypted values: `v1:<kid>:<base64(nonce[16] || ciphertext[N] || hmac_sha256_tag[32])>`
/// - Legacy values (decrypt-only): `v1:<base64(nonce[16] || ciphertext[N] || hmac_sha256_tag[32])>`
#[derive(Clone)]
pub struct MfaSecretCipher {
    pub(super) primary: MfaKeyMaterial,
    previous: Vec<MfaKeyMaterial>,
}

#[derive(Clone)]
pub(super) struct MfaKeyMaterial {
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
        let key_bytes = master_key.expose_secret().as_bytes();
        let enc_key = derive_subkey(key_bytes, ENC_KEY_DOMAIN)?;
        let mac_key = derive_subkey(key_bytes, MAC_KEY_DOMAIN)?;
        Ok(Self {
            kid,
            enc_key,
            mac_key,
        })
    }

    pub(super) fn encrypt_with_aad(
        &self,
        plaintext: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, DomainError> {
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

fn validate_mfa_key(kid: &str, master_key: &SecretString) -> Result<(), DomainError> {
    validate_mfa_key_id(kid)?;
    if master_key.expose_secret().len() < MIN_MFA_ENCRYPTION_KEY_LEN {
        return Err(DomainError::Validation(format!(
            "MFA encryption key must be at least {MIN_MFA_ENCRYPTION_KEY_LEN} bytes"
        )));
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
        let trimmed_primary = primary_kid.trim();
        validate_mfa_key(trimmed_primary, primary_key)?;
        crate::internal::validate_rotated_keys(
            trimmed_primary,
            previous_keys,
            validate_mfa_key,
            |dup| DomainError::Validation(format!("duplicate MFA encryption key id '{dup}'")),
        )?;
        let primary = MfaKeyMaterial::from_secret(trimmed_primary.to_owned(), primary_key)?;
        let previous = previous_keys
            .iter()
            .map(|(kid, secret)| MfaKeyMaterial::from_secret(kid.trim().to_owned(), secret))
            .collect::<Result<Vec<_>, _>>()?;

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
