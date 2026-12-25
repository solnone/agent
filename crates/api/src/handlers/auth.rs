//! Operator and service-account authentication endpoint.

use std::{fmt, net::SocketAddr, sync::Arc, sync::OnceLock};

use axum::{
    Extension, Json,
    extract::{ConnectInfo, State},
    http::{HeaderMap, StatusCode},
};
use chrono::{DateTime, Duration, Utc};
use domain::NewAuditLog;
use infrastructure::{
    MAX_USER_EMAIL_LEN, MAX_USER_PASSWORD_LEN, PasswordService, verify_totp_code,
};
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::sync::Semaphore;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::{
    error::ApiError,
    handlers::common::{actor_type_for_role, append_audit_logged},
    middleware::{AuthenticatedUser, TraceId, extract_client_ip},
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
static ARGON2_SEMAPHORE: OnceLock<Arc<Semaphore>> = OnceLock::new();

fn argon2_semaphore() -> &'static Arc<Semaphore> {
    ARGON2_SEMAPHORE.get_or_init(|| {
        let permits = std::thread::available_parallelism()
            .map_or(4, |n| n.get().saturating_mul(2))
            .clamp(4, 32);
        Arc::new(Semaphore::new(permits))
    })
}

fn acquire_argon2_permit(trace_id: &str) -> Result<tokio::sync::OwnedSemaphorePermit, ApiError> {
    Arc::clone(argon2_semaphore())
        .try_acquire_owned()
        .map_err(|_| {
            metrics::counter!("auth_login_failures_total", "reason" => "argon2_saturated")
                .increment(1);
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
    if req.password.chars().count() > MAX_USER_PASSWORD_LEN {
        return Err(ApiError::bad_request(format!(
            "password must not exceed {MAX_USER_PASSWORD_LEN} characters"
        ))
        .with_trace_id(trace_id));
    }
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
        .map_err(|err| ApiError::from(err).with_trace_id(trace_id))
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
    let Some(code) = totp_code.map(str::trim).filter(|c| !c.is_empty()) else {
        record_login_failure("mfa_required", client_ip, trace_id);
        audit_login_event(
            state,
            trace_id,
            user,
            "USER_LOGIN_MFA_REQUIRED",
            json!({ "client_ip": client_ip }),
        )
        .await;
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "MFA_REQUIRED",
            "multi-factor authentication code is required",
        )
        .with_trace_id(trace_id));
    };

    let Some(encrypted) = user.mfa_totp_secret_enc.as_deref() else {
        return Err(ApiError::from(domain::DomainError::Infrastructure(
            "MFA is enabled for this account but encrypted secret is missing".to_owned(),
        ))
        .with_trace_id(trace_id));
    };
    let secret = state
        .mfa_cipher
        .decrypt(encrypted)
        .map_err(|err| ApiError::from(err).with_trace_id(trace_id))?;
    let matched_step = verify_totp_code(&secret, code, Utc::now().timestamp())
        .map_err(|err| ApiError::from(err).with_trace_id(trace_id))?;
    let accepted = match matched_step {
        Some(step) => state
            .users
            .consume_mfa_step(user.id, step)
            .await
            .map_err(|err| ApiError::from(err).with_trace_id(trace_id))?,
        None => false,
    };

    if !accepted {
        record_login_failure("invalid_mfa", client_ip, trace_id);
        audit_login_event(
            state,
            trace_id,
            user,
            "USER_LOGIN_MFA_FAILED",
            json!({ "client_ip": client_ip }),
        )
        .await;
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "INVALID_MFA_CODE",
            "invalid or already used multi-factor authentication code",
        )
        .with_trace_id(trace_id));
    }
    Ok(true)
}

async fn audit_login_event(
    state: &AppState,
    trace_id: &str,
    user: &domain::User,
    action: &'static str,
    payload_json: serde_json::Value,
) {
    append_audit_logged(
        state,
        NewAuditLog {
            trace_id: trace_id.to_owned(),
            workflow_id: None,
            entity_type: "user".to_owned(),
            entity_id: user.id.to_string(),
            actor_type: actor_type_for_role(user.role),
            actor_id: user.id.to_string(),
            action: action.to_owned(),
            payload_json,
        },
    )
    .await;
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
    headers: HeaderMap,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
    Json(req): Json<LoginRequest>,
) -> Result<Json<LoginResponse>, ApiError> {
    let normalized_email = validate_login_input(&req, &trace_id)?;
    let client_ip = extract_client_ip(
        &headers,
        connect_info.map(|Extension(ConnectInfo(addr))| addr.ip()),
        &state.trusted_proxy_cidrs,
    );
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
        .map_err(|err| ApiError::from(err).with_trace_id(&trace_id))?;

    let password_secret = SecretString::from(req.password);
    let Some(user) = maybe_user else {
        // Equalize Argon2id CPU work off the async executor even when the email does not exist.
        let _ =
            verify_password_guarded(password_secret, dummy_password_hash().to_owned(), &trace_id)
                .await;
        record_login_failure("invalid_credentials", &client_ip, &trace_id);
        return Err(ApiError::unauthorized("invalid email or password").with_trace_id(&trace_id));
    };

    let valid =
        verify_password_guarded(password_secret, user.password_hash.clone(), &trace_id).await?;

    if !valid {
        record_login_failure("invalid_credentials", &client_ip, &trace_id);
        audit_login_event(
            &state,
            &trace_id,
            &user,
            "USER_LOGIN_FAILED",
            json!({ "client_ip": client_ip }),
        )
        .await;
        return Err(ApiError::unauthorized("invalid email or password").with_trace_id(&trace_id));
    }

    if !user.is_active {
        record_login_failure("account_disabled", &client_ip, &trace_id);
        audit_login_event(
            &state,
            &trace_id,
            &user,
            "USER_LOGIN_DISABLED",
            json!({ "client_ip": client_ip }),
        )
        .await;
        return Err(ApiError::forbidden("account is disabled").with_trace_id(&trace_id));
    }

    let mfa_verified = verify_login_mfa(
        &state,
        &user,
        req.totp_code.as_deref(),
        &client_ip,
        &trace_id,
    )
    .await?;
    let mfa_setup_required = state.require_mfa_for_privileged_roles
        && user.role.is_privileged_human()
        && !user.mfa_enabled;

    let token = state
        .jwt_service
        .issue_token_for_user_with_mfa(&user, TOKEN_TTL_SECS, mfa_verified, mfa_setup_required)
        .map_err(|err| ApiError::from(err).with_trace_id(&trace_id))?;

    audit_login_event(
        &state,
        &trace_id,
        &user,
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
            .map_err(|err| ApiError::from(err).with_trace_id(&trace_id))?;
        revoked = true;
    }

    append_audit_logged(
        &state,
        NewAuditLog {
            trace_id,
            workflow_id: None,
            entity_type: "user".to_owned(),
            entity_id: claims.sub.to_string(),
            actor_type: actor_type_for_role(claims.role),
            actor_id: claims.sub.to_string(),
            action: "USER_LOGOUT".to_owned(),
            payload_json: json!({
                "role": claims.role.as_str(),
                "revoked": revoked,
            }),
        },
    )
    .await;

    Ok(Json(LogoutResponse { revoked }))
}
