//! Authentication and signature verification primitives:
//! `Argon2id` password hashing, `JWT` issue/verify, and constant-time LINE HMAC-SHA256 verification.

use argon2::{
    Argon2,
    password_hash::{
        PasswordHash, PasswordHasher as _, PasswordVerifier, SaltString, rand_core::OsRng,
    },
};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
use chrono::Utc;
use domain::{DomainError, UserRole};
use hmac::{Hmac, Mac};
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation, decode, encode};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use uuid::Uuid;

type HmacSha256 = Hmac<Sha256>;

/// Minimum required length (in bytes) for HS256 JWT signing secrets.
pub const MIN_JWT_SECRET_LEN: usize = 32;

/// Minimum required length (in bytes) for `/metrics` Bearer scrape tokens.
pub const MIN_METRICS_TOKEN_LEN: usize = 32;

/// Expected `iss` claim on all JWT tokens issued by this service.
pub const JWT_ISSUER: &str = "refund-agent-api";

/// Expected `aud` claim on all JWT tokens issued by this service.
pub const JWT_AUDIENCE: &str = "refund-agent";

/// Password hashing and verification backed by `Argon2id`.
#[derive(Debug, Default, Clone, Copy)]
pub struct PasswordService;

impl PasswordService {
    /// Hashes a plaintext password using `Argon2id` with a fresh random salt.
    pub fn hash_password(plain: &SecretString) -> Result<String, DomainError> {
        let salt = SaltString::generate(&mut OsRng);
        Argon2::default()
            .hash_password(plain.expose_secret().as_bytes(), &salt)
            .map(|hash| hash.to_string())
            .map_err(|err| DomainError::Infrastructure(format!("password hashing failed: {err}")))
    }

    /// Verifies a plaintext password against a stored `Argon2id` PHC string.
    pub fn verify_password(plain: &SecretString, stored_hash: &str) -> Result<bool, DomainError> {
        let parsed = PasswordHash::new(stored_hash).map_err(|err| {
            DomainError::Infrastructure(format!("invalid stored password hash format: {err}"))
        })?;
        match Argon2::default().verify_password(plain.expose_secret().as_bytes(), &parsed) {
            Ok(()) => Ok(true),
            Err(argon2::password_hash::Error::Password) => Ok(false),
            Err(err) => Err(DomainError::Infrastructure(format!(
                "password verification failed: {err}"
            ))),
        }
    }
}

/// JWT claims embedded in bearer tokens for operators and service accounts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthClaims {
    pub iss: String,
    pub aud: String,
    pub sub: Uuid,
    pub email: String,
    pub role: UserRole,
    pub iat: u64,
    pub exp: u64,
}

/// HS256 JWT token issuer and verifier with strict issuer, audience, and secret-length validation.
#[derive(Clone)]
pub struct JwtService {
    secret: SecretString,
    validation: Validation,
}

impl JwtService {
    /// Creates a new `JwtService`, rejecting signing secrets shorter than `MIN_JWT_SECRET_LEN`.
    pub fn new(secret: SecretString) -> Result<Self, DomainError> {
        if secret.expose_secret().len() < MIN_JWT_SECRET_LEN {
            return Err(DomainError::Validation(format!(
                "jwt secret must be at least {MIN_JWT_SECRET_LEN} bytes"
            )));
        }
        let mut validation = Validation::new(Algorithm::HS256);
        validation.validate_exp = true;
        validation.leeway = 5;
        validation.set_issuer(&[JWT_ISSUER]);
        validation.set_audience(&[JWT_AUDIENCE]);
        Ok(Self { secret, validation })
    }

    /// Issues a signed HS256 JWT token valid for `ttl_secs`.
    pub fn issue_token(
        &self,
        user_id: Uuid,
        email: &str,
        role: UserRole,
        ttl_secs: u64,
    ) -> Result<String, DomainError> {
        let now_secs = u64::try_from(Utc::now().timestamp())
            .map_err(|err| DomainError::Infrastructure(format!("clock error: {err}")))?;
        let exp = now_secs
            .checked_add(ttl_secs)
            .ok_or_else(|| DomainError::Validation("token TTL overflow".to_owned()))?;

        let claims = AuthClaims {
            iss: JWT_ISSUER.to_owned(),
            aud: JWT_AUDIENCE.to_owned(),
            sub: user_id,
            email: email.to_owned(),
            role,
            iat: now_secs,
            exp,
        };

        encode(
            &Header::new(Algorithm::HS256),
            &claims,
            &EncodingKey::from_secret(self.secret.expose_secret().as_bytes()),
        )
        .map_err(|err| DomainError::Infrastructure(format!("jwt encoding failed: {err}")))
    }

    /// Validates signature, issuer, audience, and expiration of a bearer JWT token.
    pub fn verify_token(&self, token: &str) -> Result<AuthClaims, DomainError> {
        decode::<AuthClaims>(
            token,
            &DecodingKey::from_secret(self.secret.expose_secret().as_bytes()),
            &self.validation,
        )
        .map(|data| data.claims)
        .map_err(|err| DomainError::Unauthorized(format!("invalid or expired token: {err}")))
    }
}

/// Verifies an `Authorization: Bearer <token>` header against `expected` in constant time.
pub fn verify_bearer_secret(auth_header: Option<&str>, expected: &SecretString) -> bool {
    let Some(raw) = auth_header else {
        return false;
    };
    let Some((scheme, token)) = raw.split_once(' ') else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("bearer") {
        return false;
    }
    let provided = token.trim().as_bytes();
    let expected_bytes = expected.expose_secret().as_bytes();
    if provided.is_empty() || provided.len() != expected_bytes.len() {
        return false;
    }
    bool::from(provided.ct_eq(expected_bytes))
}

/// Computes the base64-encoded HMAC-SHA256 `X-Line-Signature` for a raw webhook body.
pub fn compute_line_signature(
    channel_secret: &SecretString,
    body: &[u8],
) -> Result<String, DomainError> {
    let mut mac = HmacSha256::new_from_slice(channel_secret.expose_secret().as_bytes())
        .map_err(|err| DomainError::Infrastructure(format!("hmac init failed: {err}")))?;
    mac.update(body);
    let digest = mac.finalize().into_bytes();
    Ok(BASE64_STANDARD.encode(digest))
}

/// Verifies LINE Messaging API `X-Line-Signature` in constant time.
pub fn verify_line_signature(
    channel_secret: &SecretString,
    body: &[u8],
    signature_header: &str,
) -> bool {
    let Ok(provided_bytes) = BASE64_STANDARD.decode(signature_header.trim()) else {
        return false;
    };
    let Ok(mut mac) = HmacSha256::new_from_slice(channel_secret.expose_secret().as_bytes()) else {
        return false;
    };
    mac.update(body);
    let expected = mac.finalize().into_bytes();
    if provided_bytes.len() != expected.len() {
        return false;
    }
    bool::from(provided_bytes.as_slice().ct_eq(expected.as_slice()))
}
