//! Operator and service-account authentication endpoint.

use std::{fmt, sync::OnceLock};

use axum::{Json, extract::State, http::StatusCode};
use chrono::{DateTime, Duration, Utc};
use infrastructure::{MAX_USER_EMAIL_LEN, PasswordService};
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::sync::Semaphore;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::{
    error::{ApiError, ResultExt as _},
    handlers::common::{audit_user_event, validate_password_max_len, verify_and_consume_user_totp},
    middleware::{AuthenticatedUser, ClientIp, TraceId},
    state::AppState,
};

const TOKEN_TTL_SECS: u64 = 3600;

/// Login request body.
#[derive(Clone, Deserialize, ToSchema)]
pub struct LoginRequest {
    pub email: String,
    pub password: String,
    /// Optional 6-digit RFC 6238 TOTP code (required when the account has MFA enabled).
    #[serde(default)]
    pub totp_code: Option<String>,
}

impl fmt::Debug for LoginRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoginRequest")
            .field("email", &self.email)
            .field("password", &"[REDACTED]")
            .field("totp_code", &self.totp_code.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

/// Issued JWT login response.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct LoginResponse {
    pub access_token: String,
    pub token_type: String,
    pub expires_in: u64,
    pub role: String,
    pub user_id: Uuid,
    #[serde(default)]
    pub mfa_enabled: bool,
    #[serde(default)]
    pub mfa_setup_required: bool,
}

static DUMMY_ARGON2_HASH: OnceLock<String> = OnceLock::new();
static ARGON2_SEMAPHORE: OnceLock<Semaphore> = OnceLock::new();

fn argon2_semaphore() -> &'static Semaphore {
    ARGON2_SEMAPHORE.get_or_init(|| {
        let permits = std::thread::available_parallelism()
            .map_or(4, |n| n.get().saturating_mul(2))
            .clamp(4, 32);
        Semaphore::new(permits)
    })
}

fn acquire_argon2_permit(
    trace_id: &str,
) -> Result<tokio::sync::SemaphorePermit<'static>, ApiError> {
    argon2_semaphore().try_acquire().map_err(|_| {
        metrics::counter!("auth_login_failures_total", "reason" => "argon2_saturated").increment(1);
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "AUTH_BUSY",
            "authentication service busy; please retry shortly",
        )
        .with_trace_id(trace_id)
        .with_retry_after(1)
    })
}

fn record_login_failure(reason: &'static str, client_ip: &str, trace_id: &str) {
    metrics::counter!("auth_login_failures_total", "reason" => reason).increment(1);
    tracing::warn!(reason, client_ip, trace_id, "operator login rejected");
}

fn dummy_password_hash() -> &'static str {
    DUMMY_ARGON2_HASH
        .get_or_init(|| {
            PasswordService::hash_password(&SecretString::from(
                "constant-time-dummy-password-2026".to_owned(),
            ))
            .unwrap_or_else(|_| {
                "$argon2id$v=19$m=19456,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_owned()
            })
        })
        .as_str()
}

fn validate_login_input(req: &LoginRequest, trace_id: &str) -> Result<String, ApiError> {
    let normalized_email = req.email.trim().to_ascii_lowercase();
    if normalized_email.is_empty() || normalized_email.chars().count() > MAX_USER_EMAIL_LEN {
        return Err(ApiError::bad_request(format!(
            "email must be between 1 and {MAX_USER_EMAIL_LEN} characters"
        ))
        .with_trace_id(trace_id));
    }
    validate_password_max_len(&req.password, trace_id)?;
    Ok(normalized_email)
}

/// Verifies a plaintext password against a stored `Argon2id` hash under the shared CPU semaphore.
pub(crate) async fn verify_password_guarded(
    password: SecretString,
    stored_hash: String,
    trace_id: &str,
) -> Result<bool, ApiError> {
    let _permit = acquire_argon2_permit(trace_id)?;
    tokio::task::spawn_blocking(move || PasswordService::verify_password(&password, &stored_hash))
        .await
        .map_err(|err| {
            ApiError::from(domain::DomainError::Infrastructure(format!(
                "password verification task failed: {err}"
            )))
            .with_trace_id(trace_id)
        })?
        .map_api_err(trace_id)
}

async fn reject_login_for_user(
    state: &AppState,
    user: &domain::User,
    reason: &'static str,
    audit_action: &'static str,
    client_ip: &str,
    trace_id: &str,
    error: ApiError,
) -> ApiError {
    record_login_failure(reason, client_ip, trace_id);
    audit_user_event(
        state,
        trace_id,
        user.id,
        user.role,
        audit_action,
        json!({ "client_ip": client_ip }),
    )
    .await;
    error.with_trace_id(trace_id)
}

async fn verify_login_mfa(
    state: &AppState,
    user: &domain::User,
    totp_code: Option<&str>,
    client_ip: &str,
    trace_id: &str,
) -> Result<bool, ApiError> {
    if !user.mfa_enabled {
        return Ok(false);
    }
    let Some(code) = crate::handlers::common::trim_non_empty(totp_code) else {
        return Err(reject_login_for_user(
            state,
            user,
            "mfa_required",
            "USER_LOGIN_MFA_REQUIRED",
            client_ip,
            trace_id,
            ApiError::new(
                StatusCode::UNAUTHORIZED,
                "MFA_REQUIRED",
                "multi-factor authentication code is required",
            ),
        )
        .await);
    };

    if !verify_and_consume_user_totp(state, user, code, trace_id).await? {
        return Err(reject_login_for_user(
            state,
            user,
            "invalid_mfa",
            "USER_LOGIN_MFA_FAILED",
            client_ip,
            trace_id,
            ApiError::new(
                StatusCode::UNAUTHORIZED,
                "INVALID_MFA_CODE",
                "invalid or already used multi-factor authentication code",
            ),
        )
        .await);
    }
    Ok(true)
}

/// Authenticates an internal operator or service account and issues an HS256 JWT.
#[utoipa::path(
    post,
    path = "/api/v1/auth/login",
    request_body = LoginRequest,
    responses(
        (status = 200, description = "JWT issued", body = LoginResponse),
        (status = 401, description = "Invalid credentials"),
        (status = 429, description = "Too many login attempts"),
        (status = 503, description = "Authentication rate-limiter unavailable")
    )
)]
pub async fn login(
    State(state): State<AppState>,
    TraceId(trace_id): TraceId,
    ClientIp(client_ip): ClientIp,
    Json(req): Json<LoginRequest>,
) -> Result<Json<LoginResponse>, ApiError> {
    let normalized_email = validate_login_input(&req, &trace_id)?;
    if let Err(rate_err) = state
        .login_rate_limiter
        .check_and_record_login(&client_ip, &normalized_email)
        .await
    {
        record_login_failure("rate_limited", &client_ip, &trace_id);
        return Err(rate_err.into_api_error(&trace_id));
    }

    let maybe_user = state
        .users
        .find_by_email(&normalized_email)
        .await
        .map_api_err(&trace_id)?;

    let password_secret = SecretString::from(req.password);
    let Some(user) = maybe_user else {
        // Equalize Argon2id CPU work off the async executor even when the email does not exist.
        // Propagate AUTH_BUSY (503) identically for known and unknown emails to avoid enumeration.
        let _ =
            verify_password_guarded(password_secret, dummy_password_hash().to_owned(), &trace_id)
                .await?;
        record_login_failure("invalid_credentials", &client_ip, &trace_id);
        return Err(ApiError::unauthorized("invalid email or password").with_trace_id(&trace_id));
    };

    let valid =
        verify_password_guarded(password_secret, user.password_hash.clone(), &trace_id).await?;

    if !valid {
        return Err(reject_login_for_user(
            &state,
            &user,
            "invalid_credentials",
            "USER_LOGIN_FAILED",
            &client_ip,
            &trace_id,
            ApiError::unauthorized("invalid email or password"),
        )
        .await);
    }

    if !user.is_active {
        return Err(reject_login_for_user(
            &state,
            &user,
            "account_disabled",
            "USER_LOGIN_DISABLED",
            &client_ip,
            &trace_id,
            ApiError::forbidden("account is disabled"),
        )
        .await);
    }

    let mfa_verified = verify_login_mfa(
        &state,
        &user,
        req.totp_code.as_deref(),
        &client_ip,
        &trace_id,
    )
    .await?;
    let mfa_setup_required = state.is_mfa_setup_required(&user);

    let token = state
        .jwt_service
        .issue_token_for_user_with_mfa(&user, TOKEN_TTL_SECS, mfa_verified, mfa_setup_required)
        .map_api_err(&trace_id)?;

    audit_user_event(
        &state,
        &trace_id,
        user.id,
        user.role,
        "USER_LOGIN",
        json!({
            "role": user.role.as_str(),
            "mfa_verified": mfa_verified,
            "mfa_setup_required": mfa_setup_required,
        }),
    )
    .await;

    Ok(Json(LoginResponse {
        access_token: token,
        token_type: "Bearer".to_owned(),
        expires_in: TOKEN_TTL_SECS,
        role: user.role.as_str().to_owned(),
        user_id: user.id,
        mfa_enabled: user.mfa_enabled,
        mfa_setup_required,
    }))
}

/// Response returned after explicitly revoking the caller's active JWT token.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct LogoutResponse {
    pub revoked: bool,
}

/// Revokes the caller's bearer JWT (`jti`) immediately until its natural expiration.
#[utoipa::path(
    post,
    path = "/api/v1/auth/logout",
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "Token revoked", body = LogoutResponse),
        (status = 401, description = "Missing, invalid, or already revoked token")
    )
)]
pub async fn logout(
    State(state): State<AppState>,
    AuthenticatedUser(claims): AuthenticatedUser,
    TraceId(trace_id): TraceId,
) -> Result<Json<LogoutResponse>, ApiError> {
    let mut revoked = false;
    if let Some(jti) = claims.jti {
        let fallback_exp =
            Utc::now() + Duration::seconds(i64::try_from(TOKEN_TTL_SECS).unwrap_or(3600));
        let expires_at = i64::try_from(claims.exp)
            .ok()
            .and_then(|secs| DateTime::from_timestamp(secs, 0))
            .unwrap_or(fallback_exp);
        state
            .token_revocations
            .revoke(jti, expires_at)
            .await
            .map_api_err(&trace_id)?;
        revoked = true;
    }

    audit_user_event(
        &state,
        &trace_id,
        claims.sub,
        claims.role,
        "USER_LOGOUT",
        json!({
            "role": claims.role.as_str(),
            "revoked": revoked,
        }),
    )
    .await;

    Ok(Json(LogoutResponse { revoked }))
}
