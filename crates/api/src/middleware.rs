//! HTTP middleware & Axum extractors for trace correlation, security headers, JWT `AuthN`, and RBAC.

use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use axum::{
    extract::{FromRequestParts, MatchedPath, Request},
    http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use domain::UserRole;
use infrastructure::AuthClaims;
use uuid::Uuid;

use crate::{error::ApiError, state::AppState};

const X_REQUEST_ID: HeaderName = HeaderName::from_static("x-request-id");
const X_FORWARDED_FOR: HeaderName = HeaderName::from_static("x-forwarded-for");
const X_REAL_IP: HeaderName = HeaderName::from_static("x-real-ip");
const MAX_TRACE_ID_LEN: usize = 128;
const REQUEST_TIMEOUT_SECS: u64 = 30;
const DEFAULT_LOGIN_MAX_ATTEMPTS: u32 = 30;
const DEFAULT_LOGIN_WINDOW_SECS: u64 = 60;
const MAX_RATE_LIMIT_BUCKETS: usize = 1_024;
const IP_RATE_LIMIT_MULTIPLIER: u32 = 3;

fn extract_or_generate_trace_id(headers: &HeaderMap) -> String {
    headers
        .get(&X_REQUEST_ID)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= MAX_TRACE_ID_LEN)
        .map_or_else(|| Uuid::new_v4().to_string(), str::to_owned)
}

/// Extracts the client IP address from valid forwarding headers, falling back to `peer_ip`.
pub fn extract_client_ip(headers: &HeaderMap, peer_ip: Option<IpAddr>) -> String {
    if let Some(ip) = headers
        .get(&X_FORWARDED_FOR)
        .and_then(|v| v.to_str().ok())
        .and_then(|raw| raw.split(',').next())
        .map(str::trim)
        .and_then(|candidate| candidate.parse::<IpAddr>().ok())
    {
        return ip.to_string();
    }

    if let Some(ip) = headers
        .get(&X_REAL_IP)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .and_then(|candidate| candidate.parse::<IpAddr>().ok())
    {
        return ip.to_string();
    }

    peer_ip.map_or_else(|| "unknown".to_owned(), |ip| ip.to_string())
}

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
        let value = parts
            .extensions
            .get::<Self>()
            .cloned()
            .unwrap_or_else(|| Self(extract_or_generate_trace_id(&parts.headers)));
        std::future::ready(Ok(value))
    }
}

/// Authenticated operator or internal service principal extracted from `Authorization: Bearer`.
#[derive(Debug, Clone)]
pub struct AuthenticatedUser(pub AuthClaims);

impl FromRequestParts<AppState> for AuthenticatedUser {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        extract_authenticated_user(parts, state).await
    }
}

async fn extract_authenticated_user(
    parts: &axum::http::request::Parts,
    state: &AppState,
) -> Result<AuthenticatedUser, ApiError> {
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

    let claims = state
        .jwt_service
        .verify_token(token)
        .map_err(|err| ApiError::from(err).with_trace_id(&trace_id))?;

    let user = state
        .users
        .find_by_id(claims.sub)
        .await
        .map_err(|err| ApiError::from(err).with_trace_id(&trace_id))?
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

/// Route-layer middleware recording Prometheus request counters keyed by matched route template.
pub async fn record_http_metrics(req: Request, next: Next) -> Response {
    let method = req.method().as_str().to_owned();
    let matched_path = req
        .extensions()
        .get::<MatchedPath>()
        .map_or("UNMATCHED", MatchedPath::as_str)
        .to_owned();

    let response = next.run(req).await;
    let status = response.status().as_u16().to_string();

    metrics::counter!(
        "http_requests_total",
        "method" => method,
        "path" => matched_path,
        "status" => status
    )
    .increment(1);

    response
}

/// Middleware attaching `x-request-id` and hardened HTTP security headers.
pub async fn trace_and_security_headers(mut req: Request, next: Next) -> Response {
    let trace_id = extract_or_generate_trace_id(req.headers());
    let is_sensitive_path = {
        let raw_path = req.uri().path();
        raw_path.starts_with("/api/") || raw_path.starts_with("/webhooks/")
    };
    req.extensions_mut().insert(TraceId(trace_id.clone()));

    let mut response = next.run(req).await;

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

/// Middleware enforcing an upper bound on HTTP request execution latency.
pub async fn request_timeout(req: Request, next: Next) -> Response {
    let trace_id = req.extensions().get::<TraceId>().map_or_else(
        || extract_or_generate_trace_id(req.headers()),
        |t| t.0.clone(),
    );

    match tokio::time::timeout(Duration::from_secs(REQUEST_TIMEOUT_SECS), next.run(req)).await {
        Ok(resp) => resp,
        Err(_) => ApiError::new(
            StatusCode::REQUEST_TIMEOUT,
            "REQUEST_TIMEOUT",
            "request timed out",
        )
        .with_trace_id(trace_id)
        .into_response(),
    }
}

#[derive(Debug, Clone, Copy)]
struct RateBucket {
    count: u32,
    window_start: Instant,
}

/// Fixed-window in-memory rate limiter protecting login endpoints against brute-force attempts.
#[derive(Debug, Clone)]
pub struct LoginRateLimiter {
    max_attempts: u32,
    window: Duration,
    buckets: Arc<Mutex<HashMap<String, RateBucket>>>,
}

impl Default for LoginRateLimiter {
    fn default() -> Self {
        Self::new(
            DEFAULT_LOGIN_MAX_ATTEMPTS,
            Duration::from_secs(DEFAULT_LOGIN_WINDOW_SECS),
        )
    }
}

impl LoginRateLimiter {
    /// Creates a new [`LoginRateLimiter`] allowing `max_attempts` per `window`.
    pub fn new(max_attempts: u32, window: Duration) -> Self {
        Self {
            max_attempts: max_attempts.max(1),
            window: window.max(Duration::from_secs(1)),
            buckets: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Records an attempt for `key`; returns `Err(retry_after_secs)` when the limit is exceeded.
    pub fn check_and_record(&self, key: &str) -> Result<(), u64> {
        let now = Instant::now();
        let Ok(mut guard) = self.buckets.lock() else {
            return Ok(());
        };
        self.prune_expired_buckets(&mut guard, now);

        self.check_bucket(&guard, key, self.max_attempts, now)?;
        self.record_bucket(&mut guard, key, now);
        Ok(())
    }

    /// Applies composite rate limiting on both `(client_ip, email)` and `client_ip`
    /// (`3 * max_attempts`) without incrementing either bucket when a request is rejected.
    pub fn check_and_record_login(&self, client_ip: &str, email: &str) -> Result<(), u64> {
        let ip = client_ip.trim();
        let normalized_email = email.trim().to_ascii_lowercase();
        let pair_key = format!("pair:{ip}:{normalized_email}");
        let ip_key = format!("ip:{ip}");
        let ip_limit = self.max_attempts.saturating_mul(IP_RATE_LIMIT_MULTIPLIER);

        let now = Instant::now();
        let Ok(mut guard) = self.buckets.lock() else {
            return Ok(());
        };
        self.prune_expired_buckets(&mut guard, now);

        self.check_bucket(&guard, &pair_key, self.max_attempts, now)?;
        self.check_bucket(&guard, &ip_key, ip_limit, now)?;

        self.record_bucket(&mut guard, &pair_key, now);
        self.record_bucket(&mut guard, &ip_key, now);
        Ok(())
    }

    fn prune_expired_buckets(&self, buckets: &mut HashMap<String, RateBucket>, now: Instant) {
        if buckets.len() >= MAX_RATE_LIMIT_BUCKETS {
            buckets.retain(|_, b| now.saturating_duration_since(b.window_start) < self.window);
        }
    }

    fn check_bucket(
        &self,
        buckets: &HashMap<String, RateBucket>,
        key: &str,
        limit: u32,
        now: Instant,
    ) -> Result<(), u64> {
        if let Some(bucket) = buckets.get(key) {
            let elapsed = now.saturating_duration_since(bucket.window_start);
            if elapsed < self.window && bucket.count >= limit {
                let remaining = self.window.saturating_sub(elapsed).as_secs().max(1);
                return Err(remaining);
            }
        }
        Ok(())
    }

    fn record_bucket(&self, buckets: &mut HashMap<String, RateBucket>, key: &str, now: Instant) {
        let bucket = buckets.entry(key.to_owned()).or_insert(RateBucket {
            count: 0,
            window_start: now,
        });
        let elapsed = now.saturating_duration_since(bucket.window_start);
        if elapsed >= self.window {
            bucket.count = 1;
            bucket.window_start = now;
        } else {
            bucket.count += 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use axum::{Router, body::Body, http::StatusCode, routing::get};
    use domain::UserRepository;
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

        // Uppercase "BEARER <valid_jwt>" -> 200 (case-insensitive per RFC 9110)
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

        // Disabling the user immediately invalidates previously issued JWTs -> 403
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

    #[test]
    fn login_rate_limiter_blocks_after_max_attempts() {
        let limiter = LoginRateLimiter::new(2, Duration::from_secs(60));
        assert!(limiter.check_and_record("user@example.com").is_ok());
        assert!(limiter.check_and_record("user@example.com").is_ok());
        assert!(limiter.check_and_record("user@example.com").is_err());
        assert!(limiter.check_and_record("other@example.com").is_ok());
    }

    #[test]
    fn extract_or_generate_trace_id_trims_and_bounds_length() {
        let mut headers = HeaderMap::new();
        headers.insert(X_REQUEST_ID, HeaderValue::from_static("  req-123  "));
        assert_eq!(extract_or_generate_trace_id(&headers), "req-123");

        let oversized = "x".repeat(MAX_TRACE_ID_LEN + 1);
        headers.insert(X_REQUEST_ID, HeaderValue::from_str(&oversized).unwrap());
        let generated = extract_or_generate_trace_id(&headers);
        assert_ne!(generated, oversized);
        assert!(Uuid::parse_str(&generated).is_ok());
    }

    #[test]
    fn extract_client_ip_prefers_valid_forwarded_headers_then_peer_ip() {
        let peer: IpAddr = "192.0.2.50".parse().unwrap();

        // Valid x-forwarded-for list takes the first IP.
        let mut headers = HeaderMap::new();
        headers.insert(
            X_FORWARDED_FOR,
            HeaderValue::from_static(" 203.0.113.10 , 10.0.0.1 "),
        );
        headers.insert(X_REAL_IP, HeaderValue::from_static("198.51.100.7"));
        assert_eq!(extract_client_ip(&headers, Some(peer)), "203.0.113.10");

        // Invalid x-forwarded-for falls back to valid x-real-ip.
        headers.insert(X_FORWARDED_FOR, HeaderValue::from_static("not-an-ip"));
        assert_eq!(extract_client_ip(&headers, Some(peer)), "198.51.100.7");

        // Invalid forwarding headers fall back to peer_ip.
        headers.insert(X_REAL_IP, HeaderValue::from_static("also-invalid"));
        assert_eq!(extract_client_ip(&headers, Some(peer)), "192.0.2.50");

        // No headers and no peer_ip falls back to "unknown".
        assert_eq!(extract_client_ip(&HeaderMap::new(), None), "unknown");
    }

    #[test]
    fn login_rate_limiter_composite_isolates_ips_and_blocks_ip_stuffing() {
        let limiter = LoginRateLimiter::new(2, Duration::from_secs(60));

        // 2 attempts for (10.0.0.1, alice@example.com) pass, 3rd is blocked.
        assert!(
            limiter
                .check_and_record_login("10.0.0.1", "alice@example.com")
                .is_ok()
        );
        assert!(
            limiter
                .check_and_record_login("10.0.0.1", "alice@example.com")
                .is_ok()
        );
        assert!(
            limiter
                .check_and_record_login("10.0.0.1", "alice@example.com")
                .is_err()
        );

        // Same email from a different IP is unaffected.
        assert!(
            limiter
                .check_and_record_login("10.0.0.2", "alice@example.com")
                .is_ok()
        );

        // Credential stuffing from 10.0.0.3 hits ip limit (2 * 3 = 6 total).
        for email in ["u1@example.com", "u2@example.com", "u3@example.com"] {
            assert!(limiter.check_and_record_login("10.0.0.3", email).is_ok());
            assert!(limiter.check_and_record_login("10.0.0.3", email).is_ok());
        }
        assert!(
            limiter
                .check_and_record_login("10.0.0.3", "u4@example.com")
                .is_err()
        );
    }
}
