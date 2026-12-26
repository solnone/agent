//! JWT authentication extractors and RBAC role enforcement.

use axum::{
    extract::FromRequestParts,
    http::{StatusCode, header},
};
use domain::{User, UserRole};
use infrastructure::AuthClaims;

use crate::{
    error::{ApiError, ResultExt as _},
    state::AppState,
};

use super::http::{TraceId, extract_or_generate_trace_id};

/// Authenticated operator or internal service principal extracted from `Authorization: Bearer`.
#[derive(Debug, Clone)]
pub struct AuthenticatedUser(pub AuthClaims);

/// Authenticated principal bundled with the already-loaded [`User`] row to avoid redundant DB lookups.
#[derive(Debug, Clone)]
pub struct AuthenticatedOperator {
    pub claims: AuthClaims,
    pub user: User,
}

impl FromRequestParts<AppState> for AuthenticatedUser {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let operator = extract_authenticated_operator(parts, state).await?;
        Ok(Self(operator.claims))
    }
}

impl FromRequestParts<AppState> for AuthenticatedOperator {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        extract_authenticated_operator(parts, state).await
    }
}

async fn extract_authenticated_operator(
    parts: &axum::http::request::Parts,
    state: &AppState,
) -> Result<AuthenticatedOperator, ApiError> {
    let trace_id = parts.extensions.get::<TraceId>().map_or_else(
        || extract_or_generate_trace_id(&parts.headers),
        |t| t.0.clone(),
    );

    let auth_header = parts
        .headers
        .get(header::AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        .ok_or_else(|| {
            ApiError::unauthorized("missing Authorization header").with_trace_id(&trace_id)
        })?;

    let token = auth_header
        .split_once(' ')
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("bearer"))
        .map(|(_, tok)| tok.trim())
        .filter(|t| !t.is_empty())
        .ok_or_else(|| ApiError::unauthorized("expected Bearer token").with_trace_id(&trace_id))?;

    let mut claims = state
        .jwt_service
        .verify_token(token)
        .map_api_err(&trace_id)?;

    if let Some(jti) = claims.jti
        && state
            .token_revocations
            .is_revoked(jti)
            .await
            .map_api_err(&trace_id)?
    {
        return Err(ApiError::unauthorized("token has been revoked").with_trace_id(&trace_id));
    }

    let user = state
        .users
        .find_by_id(claims.sub)
        .await
        .map_api_err(&trace_id)?
        .ok_or_else(|| {
            ApiError::unauthorized("authenticated user no longer exists").with_trace_id(&trace_id)
        })?;

    if !user.is_active {
        return Err(ApiError::forbidden("account is disabled").with_trace_id(&trace_id));
    }

    if user.role != claims.role {
        return Err(
            ApiError::unauthorized("token role no longer matches account role")
                .with_trace_id(&trace_id),
        );
    }

    if claims.token_version.unwrap_or(1) != user.token_version {
        return Err(
            ApiError::unauthorized("token has been invalidated by credential update")
                .with_trace_id(&trace_id),
        );
    }

    if user.mfa_enabled && !claims.mfa_verified {
        return Err(ApiError::unauthorized(
            "multi-factor authentication is required for this session",
        )
        .with_trace_id(&trace_id));
    }

    claims.mfa_setup_required = state.is_mfa_setup_required(&user);

    Ok(AuthenticatedOperator { claims, user })
}

/// Enforces RBAC role membership (and pending MFA enrollment guard) on a handler.
pub fn require_role(
    claims: &AuthClaims,
    allowed: &[UserRole],
    trace_id: &str,
) -> Result<(), ApiError> {
    if claims.mfa_setup_required {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "MFA_ENROLLMENT_REQUIRED",
            "MFA enrollment is required for this role; complete setup via /api/v1/auth/mfa/enroll and /api/v1/auth/mfa/verify",
        )
        .with_trace_id(trace_id));
    }
    if allowed.contains(&claims.role) {
        return Ok(());
    }
    Err(ApiError::forbidden(format!(
        "role '{}' is not permitted for this operation",
        claims.role
    ))
    .with_trace_id(trace_id))
}

#[cfg(test)]
mod tests {
    use axum::{
        Router,
        body::Body,
        http::{Request, StatusCode, header},
        routing::get,
    };
    use domain::UserRepository;
    use tower::ServiceExt;
    use uuid::Uuid;

    use super::*;

    fn sample_claims(role: UserRole) -> AuthClaims {
        AuthClaims {
            iss: "refund-agent-api".to_owned(),
            aud: "refund-agent".to_owned(),
            sub: Uuid::new_v4(),
            email: "user@example.com".to_owned(),
            role,
            jti: None,
            token_version: Some(1),
            mfa_verified: false,
            mfa_setup_required: false,
            iat: 1,
            exp: 9_999_999_999,
        }
    }

    #[test]
    fn require_role_allows_and_forbids_with_trace_id() {
        let claims = sample_claims(UserRole::RefundReviewer);
        assert!(require_role(&claims, &[UserRole::RefundReviewer, UserRole::Admin], "t-1").is_ok());

        let err = require_role(&claims, &[UserRole::Admin], "t-2").unwrap_err();
        assert_eq!(err.status, StatusCode::FORBIDDEN);
        assert_eq!(err.trace_id.as_deref(), Some("t-2"));
    }

    #[tokio::test]
    async fn authenticated_user_extractor_validates_bearer_schemes() {
        async fn protected(AuthenticatedUser(claims): AuthenticatedUser) -> String {
            claims.email
        }

        let ctx = AppState::in_memory_for_test(
            "test-jwt-secret-must-be-at-least-32-bytes-long",
            "test-line-secret",
            false,
        )
        .unwrap();
        let user = ctx
            .users
            .create("op@example.com", "hashed", UserRole::Admin)
            .await
            .unwrap();
        let token = ctx
            .state
            .jwt_service
            .issue_token(user.id, &user.email, user.role, 3600)
            .unwrap();

        let app = Router::new()
            .route("/check", get(protected))
            .with_state(ctx.state);

        let missing = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/check")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(missing.status(), StatusCode::UNAUTHORIZED);

        let basic = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/check")
                    .header(header::AUTHORIZATION, "Basic abc")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(basic.status(), StatusCode::UNAUTHORIZED);

        let blank = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/check")
                    .header(header::AUTHORIZATION, "Bearer   ")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(blank.status(), StatusCode::UNAUTHORIZED);

        let ok = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/check")
                    .header(header::AUTHORIZATION, format!("bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok.status(), StatusCode::OK);

        let ok_upper = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/check")
                    .header(header::AUTHORIZATION, format!("BEARER {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok_upper.status(), StatusCode::OK);

        ctx.users.set_active(user.id, false).unwrap();
        let disabled = app
            .oneshot(
                Request::builder()
                    .uri("/check")
                    .header(header::AUTHORIZATION, format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(disabled.status(), StatusCode::FORBIDDEN);
    }
}
