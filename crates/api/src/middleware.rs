//! HTTP middleware & Axum extractors for trace correlation, security headers, JWT `AuthN`, and RBAC.

use std::{net::IpAddr, sync::Arc, time::Duration};

use axum::{
    extract::{FromRequestParts, MatchedPath, Request},
    http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use domain::{RateLimitDecision, RateLimitStore, UserRole};
use infrastructure::{AuthClaims, InMemoryRateLimitStore, TrustedProxyCidr};
use tracing::error;
use uuid::Uuid;

use crate::{error::ApiError, state::AppState};

const X_REQUEST_ID: HeaderName = HeaderName::from_static("x-request-id");
const X_FORWARDED_FOR: HeaderName = HeaderName::from_static("x-forwarded-for");
const X_REAL_IP: HeaderName = HeaderName::from_static("x-real-ip");
const MAX_TRACE_ID_LEN: usize = 128;
const REQUEST_TIMEOUT_SECS: u64 = 30;
const DEFAULT_LOGIN_MAX_ATTEMPTS: u32 = 30;
const DEFAULT_LOGIN_WINDOW_SECS: u64 = 60;
const IP_RATE_LIMIT_MULTIPLIER: u32 = 3;
const STORE_UNAVAILABLE_RETRY_AFTER_SECS: u64 = 5;

/// Failure reason returned by [`LoginRateLimiter`] when a request cannot proceed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RateLimitError {
    /// Caller exceeded the configured attempt budget and should retry after `retry_after_secs`.
    Limited { retry_after_secs: u64 },
    /// Backing rate-limit store failed; login fails closed to preserve brute-force protection.
    StoreUnavailable,
}

impl RateLimitError {
    /// Maps this failure to a client-safe HTTP error without leaking internal store details.
    pub fn into_api_error(self, trace_id: &str) -> ApiError {
        match self {
            Self::Limited { retry_after_secs } => ApiError::new(
                StatusCode::TOO_MANY_REQUESTS,
                "RATE_LIMITED",
                "too many login attempts; please retry later",
            )
            .with_trace_id(trace_id)
            .with_retry_after(retry_after_secs),
            Self::StoreUnavailable => ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "RATE_LIMIT_UNAVAILABLE",
                "authentication service temporarily unavailable; please retry later",
            )
            .with_trace_id(trace_id)
            .with_retry_after(STORE_UNAVAILABLE_RETRY_AFTER_SECS),
        }
    }
}

fn extract_or_generate_trace_id(headers: &HeaderMap) -> String {
    headers
        .get(&X_REQUEST_ID)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= MAX_TRACE_ID_LEN)
        .map_or_else(|| Uuid::new_v4().to_string(), str::to_owned)
}

fn is_trusted_ip(ip: IpAddr, trusted_proxies: &[TrustedProxyCidr]) -> bool {
    trusted_proxies.iter().any(|cidr| cidr.contains(ip))
}

fn parse_xff_right_to_left(raw: &str, trusted_proxies: &[TrustedProxyCidr]) -> Option<IpAddr> {
    let mut parsed_hops = Vec::new();
    for segment in raw.rsplit(',') {
        let ip = segment.trim().parse::<IpAddr>().ok()?.to_canonical();
        parsed_hops.push(ip);
    }
    if parsed_hops.is_empty() {
        return None;
    }
    parsed_hops
        .iter()
        .copied()
        .find(|ip| !is_trusted_ip(*ip, trusted_proxies))
        .or_else(|| parsed_hops.last().copied())
}

/// Extracts the client IP address, trusting forwarding headers only when `peer_ip`
/// belongs to `trusted_proxies`. Parses `X-Forwarded-For` right-to-left and returns
/// the first untrusted hop to prevent spoofed leftmost entries.
pub fn extract_client_ip(
    headers: &HeaderMap,
    peer_ip: Option<IpAddr>,
    trusted_proxies: &[TrustedProxyCidr],
) -> String {
    let canonical_peer = peer_ip.map(|ip| ip.to_canonical());
    let is_trusted_proxy = canonical_peer.is_some_and(|peer| is_trusted_ip(peer, trusted_proxies));

    if is_trusted_proxy {
        if let Some(ip) = headers
            .get(&X_FORWARDED_FOR)
            .and_then(|v| v.to_str().ok())
            .and_then(|raw| parse_xff_right_to_left(raw, trusted_proxies))
        {
            return ip.to_string();
        }

        if let Some(ip) = headers
            .get(&X_REAL_IP)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .and_then(|candidate| candidate.parse::<IpAddr>().ok())
            .map(|ip| ip.to_canonical())
        {
            return ip.to_string();
        }
    }

    canonical_peer.map_or_else(|| "unknown".to_owned(), |ip| ip.to_string())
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

    if let Some(jti) = claims.jti
        && state
            .token_revocations
            .is_revoked(jti)
            .await
            .map_err(|err| ApiError::from(err).with_trace_id(&trace_id))?
    {
        return Err(ApiError::unauthorized("token has been revoked").with_trace_id(&trace_id));
    }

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

/// Route-layer middleware recording Prometheus request counters and latency histograms
/// keyed by matched route template.
pub async fn record_http_metrics(req: Request, next: Next) -> Response {
    let start = std::time::Instant::now();
    let method = req.method().as_str().to_owned();
    let matched_path = req
        .extensions()
        .get::<MatchedPath>()
        .map_or("UNMATCHED", MatchedPath::as_str)
        .to_owned();

    let response = next.run(req).await;
    let status = response.status().as_u16().to_string();
    let duration_secs = start.elapsed().as_secs_f64();

    metrics::counter!(
        "http_requests_total",
        "method" => method.clone(),
        "path" => matched_path.clone(),
        "status" => status.clone()
    )
    .increment(1);
    metrics::histogram!(
        "http_request_duration_seconds",
        "method" => method,
        "path" => matched_path,
        "status" => status
    )
    .record(duration_secs);

    response
}

const HSTS_HEADER_VALUE: HeaderValue =
    HeaderValue::from_static("max-age=31536000; includeSubDomains");
const STRICT_CSP_HEADER_VALUE: HeaderValue =
    HeaderValue::from_static("default-src 'none'; frame-ancestors 'none'");
const OPS_CSP_HEADER_VALUE: HeaderValue = HeaderValue::from_static(
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data: blob:; frame-ancestors 'none'",
);
const SWAGGER_CSP_HEADER_VALUE: HeaderValue = HeaderValue::from_static(
    "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; frame-ancestors 'none'",
);

/// Middleware attaching `x-request-id`, recording `trace_id` on the request span,
/// and applying hardened HTTP security headers.
pub async fn trace_and_security_headers(mut req: Request, next: Next) -> Response {
    let trace_id = extract_or_generate_trace_id(req.headers());
    tracing::Span::current().record("trace_id", trace_id.as_str());

    let raw_path = req.uri().path();
    let is_sensitive_path = raw_path.starts_with("/api/") || raw_path.starts_with("/webhooks/");
    let is_ops_path = raw_path == "/ops" || raw_path.starts_with("/ops/assets/");
    let is_swagger_path = raw_path.starts_with("/swagger-ui");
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
    headers.insert(header::STRICT_TRANSPORT_SECURITY, HSTS_HEADER_VALUE);
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        if is_ops_path {
            OPS_CSP_HEADER_VALUE
        } else if is_swagger_path {
            SWAGGER_CSP_HEADER_VALUE
        } else {
            STRICT_CSP_HEADER_VALUE
        },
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

/// Pluggable fixed-window rate limiter protecting login endpoints against brute-force attempts.
///
/// Uses `InMemoryRateLimitStore` in tests and `PgRateLimitStore` in multi-replica production.
#[derive(Clone)]
pub struct LoginRateLimiter {
    store: Arc<dyn RateLimitStore>,
    max_attempts: u32,
    window_secs: u64,
}

impl Default for LoginRateLimiter {
    fn default() -> Self {
        Self::with_default_limits(Arc::new(InMemoryRateLimitStore::new()))
    }
}

impl LoginRateLimiter {
    /// Creates an in-memory [`LoginRateLimiter`] allowing `max_attempts` per `window`.
    pub fn new(max_attempts: u32, window: Duration) -> Self {
        Self::with_store(
            Arc::new(InMemoryRateLimitStore::new()),
            max_attempts,
            window,
        )
    }

    /// Creates a [`LoginRateLimiter`] backed by a shared [`RateLimitStore`] using default limits.
    pub fn with_default_limits(store: Arc<dyn RateLimitStore>) -> Self {
        Self::with_store(
            store,
            DEFAULT_LOGIN_MAX_ATTEMPTS,
            Duration::from_secs(DEFAULT_LOGIN_WINDOW_SECS),
        )
    }

    /// Creates a [`LoginRateLimiter`] backed by a shared [`RateLimitStore`].
    pub fn with_store(store: Arc<dyn RateLimitStore>, max_attempts: u32, window: Duration) -> Self {
        Self {
            store,
            max_attempts: max_attempts.max(1),
            window_secs: window.as_secs().max(1),
        }
    }

    /// Records an attempt for `key`; returns [`RateLimitError`] when limited or store fails.
    pub async fn check_and_record(&self, key: &str) -> Result<(), RateLimitError> {
        self.evaluate(&[(key, self.max_attempts)]).await
    }

    /// Applies composite rate limiting on both `(client_ip, email)` and `client_ip`
    /// (`3 * max_attempts`) without incrementing either bucket when a request is rejected.
    pub async fn check_and_record_login(
        &self,
        client_ip: &str,
        email: &str,
    ) -> Result<(), RateLimitError> {
        let ip = client_ip.trim();
        let normalized_email = email.trim().to_ascii_lowercase();
        let pair_key = format!("pair:{ip}:{normalized_email}");
        let ip_key = format!("ip:{ip}");
        let ip_limit = self.max_attempts.saturating_mul(IP_RATE_LIMIT_MULTIPLIER);

        self.evaluate(&[(&pair_key, self.max_attempts), (&ip_key, ip_limit)])
            .await
    }

    async fn evaluate(&self, buckets: &[(&str, u32)]) -> Result<(), RateLimitError> {
        match self
            .store
            .check_and_record_many(buckets, self.window_secs)
            .await
        {
            Ok(RateLimitDecision::Allowed) => Ok(()),
            Ok(RateLimitDecision::Limited { retry_after_secs }) => {
                Err(RateLimitError::Limited { retry_after_secs })
            }
            Err(err) => {
                error!(error = %err, "rate-limit store unavailable; failing closed");
                Err(RateLimitError::StoreUnavailable)
            }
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
            jti: None,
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

    #[tokio::test]
    async fn login_rate_limiter_blocks_after_max_attempts() {
        let limiter = LoginRateLimiter::new(2, Duration::from_secs(60));
        assert!(limiter.check_and_record("user@example.com").await.is_ok());
        assert!(limiter.check_and_record("user@example.com").await.is_ok());
        assert!(matches!(
            limiter.check_and_record("user@example.com").await,
            Err(RateLimitError::Limited { .. })
        ));
        assert!(limiter.check_and_record("other@example.com").await.is_ok());
    }

    #[tokio::test]
    async fn login_rate_limiter_fails_closed_when_store_is_unavailable() {
        struct FailingRateLimitStore;

        #[async_trait::async_trait]
        impl RateLimitStore for FailingRateLimitStore {
            async fn check_and_record_many(
                &self,
                _buckets: &[(&str, u32)],
                _window_secs: u64,
            ) -> Result<RateLimitDecision, domain::DomainError> {
                Err(domain::DomainError::Infrastructure(
                    "db connection lost".to_owned(),
                ))
            }

            async fn purge_expired(
                &self,
                _now: chrono::DateTime<chrono::Utc>,
                _batch_limit: u64,
            ) -> Result<u64, domain::DomainError> {
                Ok(0)
            }
        }

        let limiter = LoginRateLimiter::with_default_limits(Arc::new(FailingRateLimitStore));
        assert_eq!(
            limiter
                .check_and_record_login("10.0.0.1", "alice@example.com")
                .await,
            Err(RateLimitError::StoreUnavailable)
        );
        let api_err = RateLimitError::StoreUnavailable.into_api_error("trace-rl");
        assert_eq!(api_err.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(api_err.code, "RATE_LIMIT_UNAVAILABLE");
        assert_eq!(
            api_err.retry_after_secs,
            Some(STORE_UNAVAILABLE_RETRY_AFTER_SECS)
        );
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
    fn extract_client_ip_prefers_valid_forwarded_headers_only_from_trusted_proxy() {
        let peer: IpAddr = "192.0.2.50".parse().unwrap();
        let mapped_peer: IpAddr = "::ffff:192.0.2.50".parse().unwrap();
        let trusted = vec![
            TrustedProxyCidr::parse("192.0.2.0/24").unwrap(),
            TrustedProxyCidr::parse("10.0.0.0/8").unwrap(),
        ];

        // Untrusted peer ignores spoofed forwarding headers.
        let mut headers = HeaderMap::new();
        headers.insert(
            X_FORWARDED_FOR,
            HeaderValue::from_static(" 198.51.100.1 , 203.0.113.10 , 10.0.0.5 "),
        );
        headers.insert(X_REAL_IP, HeaderValue::from_static("198.51.100.7"));
        assert_eq!(extract_client_ip(&headers, Some(peer), &[]), "192.0.2.50");
        assert_eq!(extract_client_ip(&headers, None, &trusted), "unknown");

        // Trusted peer parses X-Forwarded-For right-to-left, skipping trusted hops
        // and ignoring spoofed leftmost client entries.
        assert_eq!(
            extract_client_ip(&headers, Some(peer), &trusted),
            "203.0.113.10"
        );

        // IPv4-mapped IPv6 peer matches IPv4 trusted CIDR.
        assert_eq!(
            extract_client_ip(&headers, Some(mapped_peer), &trusted),
            "203.0.113.10"
        );

        // Invalid x-forwarded-for (even partial) falls back to valid x-real-ip.
        headers.insert(
            X_FORWARDED_FOR,
            HeaderValue::from_static("not-an-ip, 203.0.113.10"),
        );
        assert_eq!(
            extract_client_ip(&headers, Some(peer), &trusted),
            "198.51.100.7"
        );

        // Invalid forwarding headers fall back to canonical peer_ip.
        headers.insert(X_REAL_IP, HeaderValue::from_static("also-invalid"));
        assert_eq!(
            extract_client_ip(&headers, Some(mapped_peer), &trusted),
            "192.0.2.50"
        );

        // No headers and no peer_ip falls back to "unknown".
        assert_eq!(
            extract_client_ip(&HeaderMap::new(), None, &trusted),
            "unknown"
        );
    }

    #[tokio::test]
    async fn login_rate_limiter_composite_isolates_ips_and_blocks_ip_stuffing() {
        let limiter = LoginRateLimiter::new(2, Duration::from_secs(60));

        // 2 attempts for (10.0.0.1, alice@example.com) pass, 3rd is blocked.
        assert!(
            limiter
                .check_and_record_login("10.0.0.1", "alice@example.com")
                .await
                .is_ok()
        );
        assert!(
            limiter
                .check_and_record_login("10.0.0.1", "alice@example.com")
                .await
                .is_ok()
        );
        assert!(matches!(
            limiter
                .check_and_record_login("10.0.0.1", "alice@example.com")
                .await,
            Err(RateLimitError::Limited { .. })
        ));

        // Same email from a different IP is unaffected.
        assert!(
            limiter
                .check_and_record_login("10.0.0.2", "alice@example.com")
                .await
                .is_ok()
        );

        // Credential stuffing from 10.0.0.3 hits ip limit (2 * 3 = 6 total).
        for email in ["u1@example.com", "u2@example.com", "u3@example.com"] {
            assert!(
                limiter
                    .check_and_record_login("10.0.0.3", email)
                    .await
                    .is_ok()
            );
            assert!(
                limiter
                    .check_and_record_login("10.0.0.3", email)
                    .await
                    .is_ok()
            );
        }
        assert!(matches!(
            limiter
                .check_and_record_login("10.0.0.3", "u4@example.com")
                .await,
            Err(RateLimitError::Limited { .. })
        ));
    }
}
