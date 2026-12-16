//! HTTP middleware & Axum extractors for trace correlation, security headers, JWT `AuthN`, and RBAC.

use std::future::Future;

use axum::{
    extract::{FromRequestParts, Request},
    http::{HeaderName, HeaderValue, header},
    middleware::Next,
    response::Response,
};
use domain::UserRole;
use infrastructure::AuthClaims;
use uuid::Uuid;

use crate::{error::ApiError, state::AppState};

const X_REQUEST_ID: HeaderName = HeaderName::from_static("x-request-id");

/// Request trace identifier extracted from `x-request-id` or generated per request.
#[derive(Debug, Clone)]
pub struct TraceId(pub String);

impl<S> FromRequestParts<S> for TraceId
where
    S: Send + Sync,
{
    type Rejection = ApiError;

    fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        _state: &S,
    ) -> impl Future<Output = Result<Self, Self::Rejection>> + Send {
        let value = if let Some(existing) = parts.extensions.get::<Self>() {
            existing.clone()
        } else {
            let id = parts
                .headers
                .get(&X_REQUEST_ID)
                .and_then(|v| v.to_str().ok())
                .filter(|s| !s.trim().is_empty())
                .map_or_else(|| Uuid::new_v4().to_string(), str::to_owned);
            Self(id)
        };
        std::future::ready(Ok(value))
    }
}

/// Authenticated operator or internal service principal extracted from `Authorization: Bearer`.
#[derive(Debug, Clone)]
pub struct AuthenticatedUser(pub AuthClaims);

impl FromRequestParts<AppState> for AuthenticatedUser {
    type Rejection = ApiError;

    fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        state: &AppState,
    ) -> impl Future<Output = Result<Self, Self::Rejection>> + Send {
        std::future::ready(extract_authenticated_user(parts, state))
    }
}

fn extract_authenticated_user(
    parts: &axum::http::request::Parts,
    state: &AppState,
) -> Result<AuthenticatedUser, ApiError> {
    let trace_id = parts
        .extensions
        .get::<TraceId>()
        .map_or_else(|| "unknown".to_owned(), |t| t.0.clone());

    let auth_header = parts
        .headers
        .get(header::AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        .ok_or_else(|| {
            ApiError::unauthorized("missing Authorization header").with_trace_id(&trace_id)
        })?;

    let token = auth_header
        .strip_prefix("Bearer ")
        .or_else(|| auth_header.strip_prefix("bearer "))
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .ok_or_else(|| ApiError::unauthorized("expected Bearer token").with_trace_id(&trace_id))?;

    let claims = state
        .jwt_service
        .verify_token(token)
        .map_err(|err| ApiError::from(err).with_trace_id(trace_id))?;

    Ok(AuthenticatedUser(claims))
}

/// Enforces RBAC role membership on a handler.
pub fn require_role(
    claims: &AuthClaims,
    allowed: &[UserRole],
    trace_id: &str,
) -> Result<(), ApiError> {
    if allowed.contains(&claims.role) {
        return Ok(());
    }
    Err(ApiError::forbidden(format!(
        "role '{}' is not permitted for this operation",
        claims.role
    ))
    .with_trace_id(trace_id))
}

/// Middleware attaching `x-request-id`, hardened HTTP security headers, and request counters.
pub async fn trace_and_security_headers(mut req: Request, next: Next) -> Response {
    let trace_id = req
        .headers()
        .get(&X_REQUEST_ID)
        .and_then(|v| v.to_str().ok())
        .filter(|s| !s.trim().is_empty())
        .map_or_else(|| Uuid::new_v4().to_string(), str::to_owned);

    let method = req.method().as_str().to_owned();
    let path = req.uri().path().to_owned();
    req.extensions_mut().insert(TraceId(trace_id.clone()));

    let mut response = next.run(req).await;
    let status = response.status().as_u16().to_string();
    let is_sensitive_path = path.starts_with("/api/") || path.starts_with("/webhooks/");

    metrics::counter!(
        "http_requests_total",
        "method" => method,
        "path" => path,
        "status" => status
    )
    .increment(1);

    let headers = response.headers_mut();
    if let Ok(val) = HeaderValue::from_str(&trace_id) {
        headers.insert(X_REQUEST_ID, val);
    }
    if is_sensitive_path {
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );

    response
}

#[cfg(test)]
mod tests {
    use axum::{Router, body::Body, http::StatusCode, routing::get};
    use tower::ServiceExt;

    use super::*;

    fn sample_claims(role: UserRole) -> AuthClaims {
        AuthClaims {
            iss: "refund-agent-api".to_owned(),
            aud: "refund-agent".to_owned(),
            sub: Uuid::new_v4(),
            email: "user@example.com".to_owned(),
            role,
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
        let token = ctx
            .state
            .jwt_service
            .issue_token(Uuid::new_v4(), "op@example.com", UserRole::Admin, 3600)
            .unwrap();

        let app = Router::new()
            .route("/check", get(protected))
            .with_state(ctx.state);

        // Missing Authorization header -> 401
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

        // Non-Bearer scheme -> 401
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

        // Blank Bearer token -> 401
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

        // Lowercase "bearer <valid_jwt>" -> 200
        let ok = app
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
    }
}
