//! `ADMIN`-only user account management endpoints.

use std::{fmt, str::FromStr};

use axum::{
    Json,
    extract::{Path, Query, State},
    http::StatusCode,
};
use chrono::{DateTime, Utc};
use domain::{UpdateUserCommand, User, UserRole};
use infrastructure::{validate_user_email, validate_user_password};
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use serde_json::json;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::{
    error::{ApiError, ResultExt as _},
    handlers::common::{
        ADMIN_ONLY_ROLES, ListPaginationQuery, audit_user_event_as, hash_password_blocking,
        paginate_params, parse_optional_from_str,
    },
    middleware::{AuthenticatedUser, TraceId, require_role},
    state::AppState,
};

/// Public operator account view (never includes password hashes).
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct UserDto {
    pub id: Uuid,
    pub email: String,
    pub role: String,
    pub is_active: bool,
    #[serde(default)]
    pub mfa_enabled: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl From<User> for UserDto {
    fn from(u: User) -> Self {
        Self {
            id: u.id,
            email: u.email,
            role: u.role.as_str().to_owned(),
            is_active: u.is_active,
            mfa_enabled: u.mfa_enabled,
            created_at: u.created_at,
            updated_at: u.updated_at,
        }
    }
}

/// Request payload for creating a new internal operator account.
#[derive(Clone, Deserialize, ToSchema)]
pub struct CreateUserRequest {
    pub email: String,
    pub password: String,
    pub role: String,
}

impl fmt::Debug for CreateUserRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreateUserRequest")
            .field("email", &self.email)
            .field("password", &"[REDACTED]")
            .field("role", &self.role)
            .finish()
    }
}

/// Partial update payload for modifying an operator's role, active flag, or password.
#[derive(Clone, Deserialize, ToSchema)]
pub struct UpdateUserRequest {
    pub role: Option<String>,
    pub is_active: Option<bool>,
    pub password: Option<String>,
    #[serde(default)]
    pub reset_mfa: Option<bool>,
}

impl fmt::Debug for UpdateUserRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UpdateUserRequest")
            .field("role", &self.role)
            .field("is_active", &self.is_active)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .field("reset_mfa", &self.reset_mfa)
            .finish()
    }
}

/// Lists internal operator accounts with offset pagination (`ADMIN` only).
#[utoipa::path(
    get,
    path = "/api/v1/users",
    params(ListPaginationQuery),
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "Internal user accounts", body = [UserDto]),
        (status = 403, description = "Forbidden role")
    )
)]
pub async fn list_users(
    State(state): State<AppState>,
    AuthenticatedUser(actor): AuthenticatedUser,
    TraceId(trace_id): TraceId,
    Query(query): Query<ListPaginationQuery>,
) -> Result<Json<Vec<UserDto>>, ApiError> {
    require_role(&actor, ADMIN_ONLY_ROLES, &trace_id)?;

    let (limit, offset) = paginate_params(query.limit, query.offset);

    let users = state
        .users
        .list(limit, offset)
        .await
        .map_api_err(&trace_id)?;

    Ok(Json(users.into_iter().map(UserDto::from).collect()))
}

/// Creates a new internal operator account (`ADMIN` only).
#[utoipa::path(
    post,
    path = "/api/v1/users",
    request_body = CreateUserRequest,
    security(("bearer_auth" = [])),
    responses(
        (status = 201, description = "User created", body = UserDto),
        (status = 400, description = "Invalid email, password, or role"),
        (status = 403, description = "Forbidden role"),
        (status = 409, description = "Email already exists")
    )
)]
pub async fn create_user(
    State(state): State<AppState>,
    AuthenticatedUser(actor): AuthenticatedUser,
    TraceId(trace_id): TraceId,
    Json(req): Json<CreateUserRequest>,
) -> Result<(StatusCode, Json<UserDto>), ApiError> {
    require_role(&actor, ADMIN_ONLY_ROLES, &trace_id)?;

    let email = validate_user_email(&req.email).map_api_err(&trace_id)?;
    let role = UserRole::from_str(req.role.trim()).map_api_err(&trace_id)?;
    let password = SecretString::from(req.password);
    validate_user_password(&password).map_api_err(&trace_id)?;

    let password_hash = hash_password_blocking(password)
        .await
        .map_api_err(&trace_id)?;

    let created = state
        .users
        .create(&email, &password_hash, role)
        .await
        .map_api_err(&trace_id)?;

    audit_user_event_as(
        &state,
        &trace_id,
        created.id,
        actor.sub,
        actor.role,
        "USER_CREATED",
        json!({
            "email": created.email,
            "role": created.role.as_str(),
            "is_active": created.is_active,
        }),
    )
    .await;

    Ok((StatusCode::CREATED, Json(UserDto::from(created))))
}

/// Updates an operator's role, active status, or password (`ADMIN` only).
#[utoipa::path(
    patch,
    path = "/api/v1/users/{user_id}",
    params(("user_id" = Uuid, Path, description = "User ID")),
    request_body = UpdateUserRequest,
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "User updated", body = UserDto),
        (status = 400, description = "Empty patch or invalid field"),
        (status = 403, description = "Forbidden role"),
        (status = 404, description = "User not found"),
        (status = 409, description = "Self-lockout or last-active-admin violation")
    )
)]
pub async fn update_user(
    State(state): State<AppState>,
    AuthenticatedUser(actor): AuthenticatedUser,
    TraceId(trace_id): TraceId,
    Path(user_id): Path<Uuid>,
    Json(req): Json<UpdateUserRequest>,
) -> Result<Json<UserDto>, ApiError> {
    require_role(&actor, ADMIN_ONLY_ROLES, &trace_id)?;

    let mfa_reset = req.reset_mfa == Some(true);
    let parsed_role = parse_optional_from_str::<UserRole>(req.role.as_deref(), "role", &trace_id)?;
    if req.role.as_deref().is_some_and(|r| r.trim().is_empty()) {
        return Err(ApiError::bad_request("role must not be empty").with_trace_id(&trace_id));
    }
    if parsed_role.is_none() && req.is_active.is_none() && req.password.is_none() && !mfa_reset {
        return Err(ApiError::bad_request(
            "at least one of role, is_active, password, or reset_mfa=true must be provided",
        )
        .with_trace_id(&trace_id));
    }

    if user_id == actor.sub && mfa_reset {
        return Err(ApiError::conflict(
            "cannot reset your own MFA via admin patch; use /api/v1/auth/mfa/disable",
        )
        .with_trace_id(&trace_id));
    }

    let self_lockout = user_id == actor.sub
        && (req.is_active == Some(false) || parsed_role.is_some_and(|r| r != UserRole::Admin));
    if self_lockout {
        return Err(
            ApiError::conflict("cannot deactivate or demote your own admin account")
                .with_trace_id(&trace_id),
        );
    }

    let password_reset = req.password.is_some();
    let password_hash = match req.password {
        Some(raw_pw) => {
            let secret = SecretString::from(raw_pw);
            validate_user_password(&secret).map_api_err(&trace_id)?;
            Some(
                hash_password_blocking(secret)
                    .await
                    .map_api_err(&trace_id)?,
            )
        }
        None => None,
    };

    let updated = state
        .users
        .update(
            user_id,
            UpdateUserCommand {
                role: parsed_role,
                is_active: req.is_active,
                password_hash,
                mfa_reset,
            },
        )
        .await
        .map_api_err(&trace_id)?;

    audit_user_event_as(
        &state,
        &trace_id,
        updated.id,
        actor.sub,
        actor.role,
        "USER_UPDATED",
        json!({
            "target_email": updated.email,
            "role": updated.role.as_str(),
            "is_active": updated.is_active,
            "password_reset": password_reset,
            "mfa_reset": mfa_reset,
        }),
    )
    .await;

    Ok(Json(UserDto::from(updated)))
}
