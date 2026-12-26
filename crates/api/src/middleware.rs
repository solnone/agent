//! HTTP middleware & Axum extractors for trace correlation, security headers, JWT `AuthN`, and RBAC.

use std::{
    net::{IpAddr, SocketAddr},
    time::Duration,
};

use axum::{
    Extension,
    extract::{ConnectInfo, FromRequestParts, MatchedPath, Request},
    http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use domain::UserRole;
use infrastructure::{AuthClaims, TrustedProxyCidr};
use uuid::Uuid;

use crate::{
    error::{ApiError, ResultExt as _},
    state::AppState,
};

pub use crate::rate_limiters::{
    CustomerWebhookRateLimiter, LoginRateLimiter, MfaRateLimiter, RateLimitError,
};

const X_REQUEST_ID: HeaderName = HeaderName::from_static("x-request-id");
const X_FORWARDED_FOR: HeaderName = HeaderName::from_static("x-forwarded-for");
const X_REAL_IP: HeaderName = HeaderName::from_static("x-real-ip");
const MAX_TRACE_ID_LEN: usize = 128;
const REQUEST_TIMEOUT_SECS: u64 = 30;

fn extract_or_generate_trace_id(headers: &HeaderMap) -> String {
    headers
        .get(&X_REQUEST_ID)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| {
            !s.is_empty()
                && s.len() <= MAX_TRACE_ID_LEN
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
        })
        .map_or_else(|| Uuid::new_v4().to_string(), str::to_owned)
}

fn is_trusted_ip(ip: IpAddr, trusted_proxies: &[TrustedProxyCidr]) -> bool {
    trusted_proxies.iter().any(|cidr| cidr.contains(ip))
}

fn parse_xff_headers(headers: &HeaderMap, trusted_proxies: &[TrustedProxyCidr]) -> Option<IpAddr> {
    let values: Vec<_> = headers.get_all(&X_FORWARDED_FOR).iter().collect();
    let mut last_valid_trusted: Option<IpAddr> = None;

    'outer: for value in values.into_iter().rev() {
        let Ok(raw) = value.to_str() else {
            break;
        };
        for segment in raw.rsplit(',') {
            let Ok(ip) = segment.trim().parse::<IpAddr>() else {
                // Stop scanning further left so attacker-injected garbage in the
                // untrusted prefix cannot invalidate valid proxy-appended rightmost hops.
                break 'outer;
            };
            let canonical = ip.to_canonical();
            if !is_trusted_ip(canonical, trusted_proxies) {
                return Some(canonical);
            }
            last_valid_trusted = Some(canonical);
        }
    }

    last_valid_trusted
}

/// Extracts the client IP address, trusting forwarding headers only when `peer_ip`
/// belongs to `trusted_proxies`. Parses all `X-Forwarded-For` headers right-to-left
/// and returns the first untrusted hop to prevent spoofed leftmost entries.
pub fn extract_client_ip(
    headers: &HeaderMap,
    peer_ip: Option<IpAddr>,
    trusted_proxies: &[TrustedProxyCidr],
) -> String {
    let canonical_peer = peer_ip.map(|ip| ip.to_canonical());
    let is_trusted_proxy = canonical_peer.is_some_and(|peer| is_trusted_ip(peer, trusted_proxies));

    if is_trusted_proxy {
        if headers.contains_key(&X_FORWARDED_FOR) {
            if let Some(ip) = parse_xff_headers(headers, trusted_proxies) {
                return ip.to_string();
            }
            return canonical_peer.map_or_else(|| "unknown".to_owned(), |ip| ip.to_string());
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

/// Client IP address extractor honoring `X-Forwarded-For` / `X-Real-IP` only for trusted proxies.
#[derive(Debug, Clone)]
pub struct ClientIp(pub String);

impl FromRequestParts<AppState> for ClientIp {
    type Rejection = ApiError;

    fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        state: &AppState,
    ) -> impl Future<Output = Result<Self, Self::Rejection>> + Send {
        let peer_ip = parts
            .extensions
            .get::<Extension<ConnectInfo<SocketAddr>>>()
            .map(|Extension(ConnectInfo(addr))| addr.ip());
        // Fall back to direct ConnectInfo extension inserted by axum's into_make_service_with_connect_info.
        let peer_ip = peer_ip.or_else(|| {
            parts
                .extensions
                .get::<ConnectInfo<SocketAddr>>()
                .map(|ConnectInfo(addr)| addr.ip())
        });
        let ip = extract_client_ip(&parts.headers, peer_ip, &state.trusted_proxy_cidrs);
        std::future::ready(Ok(Self(ip)))
    }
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

    Ok(AuthenticatedUser(claims))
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
    HeaderValue::from_static("default-src 'none'; base-uri 'none'; frame-ancestors 'none'");
const OPS_CSP_HEADER_VALUE: HeaderValue = HeaderValue::from_static(
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data: blob:; base-uri 'none'; form-action 'self'; object-src 'none'; frame-ancestors 'none'",
);
const SWAGGER_CSP_HEADER_VALUE: HeaderValue = HeaderValue::from_static(
    "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; base-uri 'none'; frame-ancestors 'none'",
);

/// Middleware attaching `x-request-id`, recording `trace_id` on the request span,
/// and applying hardened HTTP security headers.
pub async fn trace_and_security_headers(mut req: Request, next: Next) -> Response {
    let trace_id = extract_or_generate_trace_id(req.headers());
    tracing::Span::current().record("trace_id", trace_id.as_str());

    let raw_path = req.uri().path();
    let is_sensitive_path = raw_path.starts_with("/api/")
        || raw_path.starts_with("/webhooks/")
        || raw_path == "/ops"
        || raw_path == "/metrics";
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
            StatusCode::GATEWAY_TIMEOUT,
            "GATEWAY_TIMEOUT",
            "request timed out",
        )
        .with_trace_id(trace_id)
        .into_response(),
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

        // Leftmost garbage must not invalidate a valid rightmost untrusted hop or fall back to X-Real-IP.
        headers.insert(
            X_FORWARDED_FOR,
            HeaderValue::from_static("not-an-ip, 203.0.113.10"),
        );
        assert_eq!(
            extract_client_ip(&headers, Some(peer), &trusted),
            "203.0.113.10"
        );

        // Leftmost garbage with only a trusted hop to the right keeps that trusted hop
        // instead of falling back to a potentially spoofed X-Real-IP.
        headers.insert(
            X_FORWARDED_FOR,
            HeaderValue::from_static("not-an-ip, 10.0.0.5"),
        );
        assert_eq!(
            extract_client_ip(&headers, Some(peer), &trusted),
            "10.0.0.5"
        );

        // Invalid rightmost X-Forwarded-For ignores X-Real-IP and falls back to canonical peer_ip.
        headers.insert(X_FORWARDED_FOR, HeaderValue::from_static("not-an-ip"));
        assert_eq!(
            extract_client_ip(&headers, Some(mapped_peer), &trusted),
            "192.0.2.50"
        );

        // Multiple X-Forwarded-For headers are parsed from the last header right-to-left.
        headers.insert(X_FORWARDED_FOR, HeaderValue::from_static("198.51.100.99"));
        headers.append(
            X_FORWARDED_FOR,
            HeaderValue::from_static("203.0.113.10, 10.0.0.5"),
        );
        assert_eq!(
            extract_client_ip(&headers, Some(peer), &trusted),
            "203.0.113.10"
        );

        // Only when X-Forwarded-For is absent does a trusted proxy fall back to X-Real-IP.
        headers.remove(&X_FORWARDED_FOR);
        assert_eq!(
            extract_client_ip(&headers, Some(peer), &trusted),
            "198.51.100.7"
        );

        // Invalid X-Real-IP falls back to canonical peer_ip.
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
}
