//! Self-service RFC 6238 TOTP MFA enrollment, verification, status, and disable endpoints.

use std::{fmt, net::SocketAddr};

use axum::{
    Extension, Json,
    extract::{ConnectInfo, State},
    http::{HeaderMap, StatusCode},
};
use chrono::Utc;
use domain::NewAuditLog;
use infrastructure::{
    MAX_USER_PASSWORD_LEN, TOTP_DIGITS, TOTP_ISSUER, TOTP_PERIOD_SECS, build_otpauth_uri,
    encode_base32_nopad, generate_totp_secret, verify_totp_code,
};
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use serde_json::json;
use utoipa::ToSchema;

use crate::{
    error::ApiError,
    handlers::{
        auth::verify_password_guarded,
        common::{actor_type_for_role, append_audit_logged},
    },
    middleware::{AuthenticatedUser, TraceId, extract_client_ip},
    state::AppState,
};

/// Current MFA enrollment status for the authenticated user.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct MfaStatusResponse {
    pub mfa_enabled: bool,
    pub mfa_setup_required: bool,
    pub has_pending_enrollment: bool,
}

/// Newly generated TOTP provisioning details returned by `POST /api/v1/auth/mfa/enroll`.
#[derive(Clone, Serialize, Deserialize, ToSchema)]
pub struct MfaEnrollResponse {
    pub secret_base32: String,
    pub otpauth_uri: String,
    pub issuer: String,
    pub period_secs: u64,
    pub digits: u32,
}

impl fmt::Debug for MfaEnrollResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MfaEnrollResponse")
            .field("secret_base32", &"[REDACTED]")
            .field("otpauth_uri", &"[REDACTED]")
            .field("issuer", &self.issuer)
            .field("period_secs", &self.period_secs)
            .field("digits", &self.digits)
            .finish()
    }
}

/// Request payload confirming MFA enrollment with a 6-digit TOTP code.
#[derive(Clone, Deserialize, ToSchema)]
pub struct MfaVerifyRequest {
    pub totp_code: String,
}

impl fmt::Debug for MfaVerifyRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MfaVerifyRequest")
            .field("totp_code", &"[REDACTED]")
            .finish()
    }
}

/// Request payload disabling MFA (requires both current password and valid TOTP code).
#[derive(Clone, Deserialize, ToSchema)]
pub struct MfaDisableRequest {
    pub password: String,
    pub totp_code: String,
}

impl fmt::Debug for MfaDisableRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MfaDisableRequest")
            .field("password", &"[REDACTED]")
            .field("totp_code", &"[REDACTED]")
            .finish()
    }
}

/// Outcome returned after enabling or disabling MFA.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct MfaToggleResponse {
    pub mfa_enabled: bool,
}

async fn load_current_user(
    state: &AppState,
    user_id: uuid::Uuid,
    trace_id: &str,
) -> Result<domain::User, ApiError> {
    state
        .users
        .find_by_id(user_id)
        .await
        .map_err(|err| ApiError::from(err).with_trace_id(trace_id))?
        .ok_or_else(|| {
            ApiError::unauthorized("authenticated user no longer exists").with_trace_id(trace_id)
        })
}

async fn audit_mfa_event(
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

async fn enforce_mfa_rate_limit(
    state: &AppState,
    headers: &HeaderMap,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
    user_id: uuid::Uuid,
    operation: &'static str,
    trace_id: &str,
) -> Result<String, ApiError> {
    let client_ip = extract_client_ip(
        headers,
        connect_info.map(|Extension(ConnectInfo(addr))| addr.ip()),
        &state.trusted_proxy_cidrs,
    );
    if let Err(rate_err) = state
        .mfa_rate_limiter
        .check_and_record_mfa(&client_ip, user_id)
        .await
    {
        metrics::counter!(
            "auth_mfa_failures_total",
            "operation" => operation,
            "reason" => "rate_limited"
        )
        .increment(1);
        tracing::warn!(operation, client_ip, trace_id, "MFA request rate limited");
        return Err(rate_err.into_mfa_api_error(trace_id));
    }
    Ok(client_ip)
}

async fn record_mfa_failure(
    state: &AppState,
    trace_id: &str,
    user: &domain::User,
    operation: &'static str,
    reason: &'static str,
    client_ip: &str,
    action: &'static str,
) {
    metrics::counter!(
        "auth_mfa_failures_total",
        "operation" => operation,
        "reason" => reason
    )
    .increment(1);
    tracing::warn!(
        operation,
        reason,
        client_ip,
        trace_id,
        "MFA operation rejected"
    );
    audit_mfa_event(
        state,
        trace_id,
        user,
        action,
        json!({ "client_ip": client_ip, "reason": reason }),
    )
    .await;
}

fn invalid_mfa_credentials_error(trace_id: &str) -> ApiError {
    ApiError::new(
        StatusCode::UNAUTHORIZED,
        "INVALID_MFA_CREDENTIALS",
        "invalid password or multi-factor authentication code",
    )
    .with_trace_id(trace_id)
}

/// Returns the caller's current MFA enrollment state.
#[utoipa::path(
    get,
    path = "/api/v1/auth/mfa/status",
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "MFA enrollment status", body = MfaStatusResponse),
        (status = 401, description = "Unauthorized")
    )
)]
pub async fn mfa_status(
    State(state): State<AppState>,
    AuthenticatedUser(claims): AuthenticatedUser,
    TraceId(trace_id): TraceId,
) -> Result<Json<MfaStatusResponse>, ApiError> {
    let user = load_current_user(&state, claims.sub, &trace_id).await?;
    let mfa_setup_required = state.require_mfa_for_privileged_roles
        && user.role.is_privileged_human()
        && !user.mfa_enabled;
    Ok(Json(MfaStatusResponse {
        mfa_enabled: user.mfa_enabled,
        mfa_setup_required,
        has_pending_enrollment: !user.mfa_enabled && user.mfa_totp_secret_enc.is_some(),
    }))
}

/// Generates and stores an encrypted pending TOTP secret for the caller.
#[utoipa::path(
    post,
    path = "/api/v1/auth/mfa/enroll",
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "Pending TOTP provisioning secret generated", body = MfaEnrollResponse),
        (status = 401, description = "Unauthorized"),
        (status = 409, description = "MFA already enabled")
    )
)]
pub async fn mfa_enroll(
    State(state): State<AppState>,
    AuthenticatedUser(claims): AuthenticatedUser,
    TraceId(trace_id): TraceId,
) -> Result<Json<MfaEnrollResponse>, ApiError> {
    let secret = generate_totp_secret();
    let encrypted = state
        .mfa_cipher
        .encrypt(&secret)
        .map_err(|err| ApiError::from(err).with_trace_id(&trace_id))?;
    let user = state
        .users
        .set_pending_mfa_secret(claims.sub, encrypted)
        .await
        .map_err(|err| ApiError::from(err).with_trace_id(&trace_id))?;

    let secret_base32 = encode_base32_nopad(&secret);
    let otpauth_uri = build_otpauth_uri(TOTP_ISSUER, &user.email, &secret_base32);
    audit_mfa_event(
        &state,
        &trace_id,
        &user,
        "USER_MFA_ENROLL_STARTED",
        json!({ "mfa_enabled": user.mfa_enabled }),
    )
    .await;

    Ok(Json(MfaEnrollResponse {
        secret_base32,
        otpauth_uri,
        issuer: TOTP_ISSUER.to_owned(),
        period_secs: TOTP_PERIOD_SECS,
        digits: TOTP_DIGITS,
    }))
}

/// Verifies a pending TOTP code and activates MFA (invalidating prior non-MFA JWTs).
#[utoipa::path(
    post,
    path = "/api/v1/auth/mfa/verify",
    request_body = MfaVerifyRequest,
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "MFA activated; re-login with TOTP required", body = MfaToggleResponse),
        (status = 401, description = "Invalid TOTP code or unauthorized"),
        (status = 409, description = "No pending enrollment or already enabled"),
        (status = 429, description = "Too many MFA attempts"),
        (status = 503, description = "MFA rate-limiter unavailable")
    )
)]
pub async fn mfa_verify(
    State(state): State<AppState>,
    AuthenticatedUser(claims): AuthenticatedUser,
    TraceId(trace_id): TraceId,
    headers: HeaderMap,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
    Json(req): Json<MfaVerifyRequest>,
) -> Result<Json<MfaToggleResponse>, ApiError> {
    let client_ip = enforce_mfa_rate_limit(
        &state,
        &headers,
        connect_info,
        claims.sub,
        "verify",
        &trace_id,
    )
    .await?;
    let user = load_current_user(&state, claims.sub, &trace_id).await?;
    if user.mfa_enabled {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "CONFLICT",
            "MFA is already enabled for this account",
        )
        .with_trace_id(&trace_id));
    }
    let Some(encrypted) = user.mfa_totp_secret_enc.as_deref() else {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "CONFLICT",
            "MFA enrollment has not been started; call /api/v1/auth/mfa/enroll first",
        )
        .with_trace_id(&trace_id));
    };
    let secret = state
        .mfa_cipher
        .decrypt(encrypted)
        .map_err(|err| ApiError::from(err).with_trace_id(&trace_id))?;
    let Some(matched_step) = verify_totp_code(&secret, &req.totp_code, Utc::now().timestamp())
        .map_err(|err| ApiError::from(err).with_trace_id(&trace_id))?
    else {
        record_mfa_failure(
            &state,
            &trace_id,
            &user,
            "verify",
            "invalid_totp",
            &client_ip,
            "USER_MFA_VERIFY_FAILED",
        )
        .await;
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "INVALID_MFA_CODE",
            "invalid multi-factor authentication code",
        )
        .with_trace_id(&trace_id));
    };

    let updated = state
        .users
        .enable_mfa(user.id, matched_step)
        .await
        .map_err(|err| ApiError::from(err).with_trace_id(&trace_id))?;
    audit_mfa_event(
        &state,
        &trace_id,
        &updated,
        "USER_MFA_ENABLED",
        json!({ "mfa_enabled": updated.mfa_enabled }),
    )
    .await;

    Ok(Json(MfaToggleResponse { mfa_enabled: true }))
}

/// Disables MFA after verifying both the caller's current password and a fresh TOTP code.
#[utoipa::path(
    post,
    path = "/api/v1/auth/mfa/disable",
    request_body = MfaDisableRequest,
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "MFA disabled; re-login required", body = MfaToggleResponse),
        (status = 400, description = "Password exceeds maximum length"),
        (status = 401, description = "Invalid password or TOTP code"),
        (status = 409, description = "MFA is not enabled"),
        (status = 429, description = "Too many MFA attempts"),
        (status = 503, description = "MFA rate-limiter unavailable")
    )
)]
pub async fn mfa_disable(
    State(state): State<AppState>,
    AuthenticatedUser(claims): AuthenticatedUser,
    TraceId(trace_id): TraceId,
    headers: HeaderMap,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
    Json(req): Json<MfaDisableRequest>,
) -> Result<Json<MfaToggleResponse>, ApiError> {
    let client_ip = enforce_mfa_rate_limit(
        &state,
        &headers,
        connect_info,
        claims.sub,
        "disable",
        &trace_id,
    )
    .await?;
    if req.password.chars().count() > MAX_USER_PASSWORD_LEN {
        return Err(ApiError::bad_request(format!(
            "password must not exceed {MAX_USER_PASSWORD_LEN} characters"
        ))
        .with_trace_id(&trace_id));
    }
    let user = load_current_user(&state, claims.sub, &trace_id).await?;
    if !user.mfa_enabled {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            "CONFLICT",
            "MFA is not currently enabled",
        )
        .with_trace_id(&trace_id));
    }
    let valid_pw = verify_password_guarded(
        SecretString::from(req.password),
        user.password_hash.clone(),
        &trace_id,
    )
    .await?;
    if !valid_pw {
        record_mfa_failure(
            &state,
            &trace_id,
            &user,
            "disable",
            "invalid_credentials",
            &client_ip,
            "USER_MFA_DISABLE_FAILED",
        )
        .await;
        return Err(invalid_mfa_credentials_error(&trace_id));
    }
    let Some(encrypted) = user.mfa_totp_secret_enc.as_deref() else {
        return Err(ApiError::from(domain::DomainError::Infrastructure(
            "MFA is enabled for this account but encrypted secret is missing".to_owned(),
        ))
        .with_trace_id(&trace_id));
    };
    let secret = state
        .mfa_cipher
        .decrypt(encrypted)
        .map_err(|err| ApiError::from(err).with_trace_id(&trace_id))?;
    let matched_step = verify_totp_code(&secret, &req.totp_code, Utc::now().timestamp())
        .map_err(|err| ApiError::from(err).with_trace_id(&trace_id))?;
    let accepted = match matched_step {
        Some(step) => state
            .users
            .consume_mfa_step(user.id, step)
            .await
            .map_err(|err| ApiError::from(err).with_trace_id(&trace_id))?,
        None => false,
    };
    if !accepted {
        record_mfa_failure(
            &state,
            &trace_id,
            &user,
            "disable",
            "invalid_credentials",
            &client_ip,
            "USER_MFA_DISABLE_FAILED",
        )
        .await;
        return Err(invalid_mfa_credentials_error(&trace_id));
    }

    let updated = state
        .users
        .disable_mfa(user.id)
        .await
        .map_err(|err| ApiError::from(err).with_trace_id(&trace_id))?;
    audit_mfa_event(
        &state,
        &trace_id,
        &updated,
        "USER_MFA_DISABLED",
        json!({ "mfa_enabled": updated.mfa_enabled }),
    )
    .await;

    Ok(Json(MfaToggleResponse { mfa_enabled: false }))
}
