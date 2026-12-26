//! HTTP trace correlation, security headers, timeout, and Prometheus request metrics middleware.

use std::time::Duration;

use axum::{
    extract::{FromRequestParts, MatchedPath, Request},
    http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use metrics::SharedString;
use uuid::Uuid;

use crate::error::ApiError;

const X_REQUEST_ID: HeaderName = HeaderName::from_static("x-request-id");
const MAX_TRACE_ID_LEN: usize = 128;
const REQUEST_TIMEOUT_SECS: u64 = 30;

pub(super) fn extract_or_generate_trace_id(headers: &HeaderMap) -> String {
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

fn method_label(method: &Method) -> SharedString {
    match *method {
        Method::GET => SharedString::const_str("GET"),
        Method::POST => SharedString::const_str("POST"),
        Method::PUT => SharedString::const_str("PUT"),
        Method::PATCH => SharedString::const_str("PATCH"),
        Method::DELETE => SharedString::const_str("DELETE"),
        Method::HEAD => SharedString::const_str("HEAD"),
        Method::OPTIONS => SharedString::const_str("OPTIONS"),
        _ => SharedString::from_owned(method.as_str().to_owned()),
    }
}

/// Route-layer middleware recording Prometheus request counters and latency histograms
/// keyed by matched route template.
pub async fn record_http_metrics(req: Request, next: Next) -> Response {
    let start = std::time::Instant::now();
    let method = method_label(req.method());
    let matched_path: SharedString = req.extensions().get::<MatchedPath>().map_or_else(
        || SharedString::const_str("UNMATCHED"),
        |p| SharedString::from_owned(p.as_str().to_owned()),
    );

    let response = next.run(req).await;
    let status = SharedString::from_owned(response.status().as_str().to_owned());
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
    use super::*;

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
}
