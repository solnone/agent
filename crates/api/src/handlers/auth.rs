//! Operator and service-account authentication endpoint.

use std::{fmt, net::SocketAddr, sync::OnceLock};

use axum::{
    Extension, Json,
    extract::{ConnectInfo, State},
    http::HeaderMap,
};
use chrono::{DateTime, Duration, Utc};
use domain::NewAuditLog;
use infrastructure::PasswordService;
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use serde_json::json;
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
}

impl fmt::Debug for LoginRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoginRequest")
            .field("email", &self.email)
            .field("password", &"[REDACTED]")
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
}

static DUMMY_ARGON2_HASH: OnceLock<String> = OnceLock::new();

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
    let normalized_email = req.email.trim().to_ascii_lowercase();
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
        let _ = tokio::task::spawn_blocking(move || {
            PasswordService::verify_password(&password_secret, dummy_password_hash())
        })
        .await;
        return Err(ApiError::unauthorized("invalid email or password").with_trace_id(&trace_id));
    };

    let stored_hash = user.password_hash.clone();
    let valid = tokio::task::spawn_blocking(move || {
        PasswordService::verify_password(&password_secret, &stored_hash)
    })
    .await
    .map_err(|err| {
        ApiError::from(domain::DomainError::Infrastructure(format!(
            "password verification task failed: {err}"
        )))
        .with_trace_id(&trace_id)
    })?
    .map_err(|err| ApiError::from(err).with_trace_id(&trace_id))?;

    if !valid {
        return Err(ApiError::unauthorized("invalid email or password").with_trace_id(&trace_id));
    }

    if !user.is_active {
        return Err(ApiError::forbidden("account is disabled").with_trace_id(&trace_id));
    }

    let token = state
        .jwt_service
        .issue_token(user.id, &user.email, user.role, TOKEN_TTL_SECS)
        .map_err(|err| ApiError::from(err).with_trace_id(&trace_id))?;

    append_audit_logged(
        &state,
        NewAuditLog {
            trace_id: trace_id.clone(),
            workflow_id: None,
            entity_type: "user".to_owned(),
            entity_id: user.id.to_string(),
            actor_type: actor_type_for_role(user.role),
            actor_id: user.id.to_string(),
            action: "USER_LOGIN".to_owned(),
            payload_json: json!({ "role": user.role.as_str() }),
        },
    )
    .await;

    Ok(Json(LoginResponse {
        access_token: token,
        token_type: "Bearer".to_owned(),
        expires_in: TOKEN_TTL_SECS,
        role: user.role.as_str().to_owned(),
        user_id: user.id,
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
