//! Operator and service-account authentication endpoint.

use axum::{Json, extract::State};
use domain::{ActorType, NewAuditLog};
use infrastructure::PasswordService;
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use serde_json::json;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::{error::ApiError, middleware::TraceId, state::AppState};

const TOKEN_TTL_SECS: u64 = 3600;

/// Login request body.
#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct LoginRequest {
    pub email: String,
    pub password: String,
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

/// Authenticates an internal operator or service account and issues an HS256 JWT.
#[utoipa::path(
    post,
    path = "/api/v1/auth/login",
    request_body = LoginRequest,
    responses(
        (status = 200, description = "JWT issued", body = LoginResponse),
        (status = 401, description = "Invalid credentials")
    )
)]
pub async fn login(
    State(state): State<AppState>,
    TraceId(trace_id): TraceId,
    Json(req): Json<LoginRequest>,
) -> Result<Json<LoginResponse>, ApiError> {
    let user = state
        .users
        .find_by_email(req.email.trim())
        .await
        .map_err(|err| ApiError::from(err).with_trace_id(&trace_id))?
        .ok_or_else(|| {
            ApiError::unauthorized("invalid email or password").with_trace_id(&trace_id)
        })?;

    if !user.is_active {
        return Err(ApiError::forbidden("account is disabled").with_trace_id(&trace_id));
    }

    let valid =
        PasswordService::verify_password(&SecretString::from(req.password), &user.password_hash)
            .map_err(|err| ApiError::from(err).with_trace_id(&trace_id))?;

    if !valid {
        return Err(ApiError::unauthorized("invalid email or password").with_trace_id(&trace_id));
    }

    let token = state
        .jwt_service
        .issue_token(user.id, &user.email, user.role, TOKEN_TTL_SECS)
        .map_err(|err| ApiError::from(err).with_trace_id(&trace_id))?;

    let _ = state
        .audit_logs
        .append(NewAuditLog {
            trace_id: trace_id.clone(),
            workflow_id: None,
            entity_type: "user".to_owned(),
            entity_id: user.id.to_string(),
            actor_type: ActorType::Human,
            actor_id: user.id.to_string(),
            action: "USER_LOGIN".to_owned(),
            payload_json: json!({ "role": user.role.as_str() }),
        })
        .await;

    Ok(Json(LoginResponse {
        access_token: token,
        token_type: "Bearer".to_owned(),
        expires_in: TOKEN_TTL_SECS,
        role: user.role.as_str().to_owned(),
        user_id: user.id,
    }))
}
