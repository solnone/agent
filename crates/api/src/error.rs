//! Unified HTTP error envelope mapping domain and gateway errors cleanly without leaking internals.

use axum::{
    Json,
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use domain::{DomainError, GatewayError};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

/// Structured error details returned inside `ErrorEnvelope`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ErrorBody {
    pub code: String,
    pub message: String,
    pub trace_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub details: Option<serde_json::Value>,
}

/// Standard JSON error response wrapper.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ErrorEnvelope {
    pub error: ErrorBody,
}

/// API error convertible into an Axum HTTP response.
#[derive(Debug, Clone)]
pub struct ApiError {
    pub status: StatusCode,
    pub code: &'static str,
    pub message: String,
    pub trace_id: Option<String>,
    pub details: Option<serde_json::Value>,
    pub retry_after_secs: Option<u64>,
}

impl ApiError {
    /// Creates a new `ApiError` with explicit HTTP status, error code, and client-safe message.
    pub fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
            trace_id: None,
            details: None,
            retry_after_secs: None,
        }
    }

    /// Attaches a `Retry-After` delay (in seconds) for `429` / `503` responses.
    #[must_use]
    pub const fn with_retry_after(mut self, secs: u64) -> Self {
        self.retry_after_secs = Some(secs);
        self
    }

    /// Attaches a request trace identifier to the error envelope.
    #[must_use]
    pub fn with_trace_id(mut self, trace_id: impl Into<String>) -> Self {
        self.trace_id = Some(trace_id.into());
        self
    }

    /// Attaches optional structured metadata (for example `tx_id` on timeout).
    #[must_use]
    pub fn with_details(mut self, details: serde_json::Value) -> Self {
        self.details = Some(details);
        self
    }

    /// Convenience constructor for `400 Bad Request`.
    pub fn bad_request(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "BAD_REQUEST", message)
    }

    /// Convenience constructor for `401 Unauthorized`.
    pub fn unauthorized(message: impl Into<String>) -> Self {
        Self::new(StatusCode::UNAUTHORIZED, "UNAUTHORIZED", message)
    }

    /// Convenience constructor for `403 Forbidden`.
    pub fn forbidden(message: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, "FORBIDDEN", message)
    }

    /// Convenience constructor for `404 Not Found`.
    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, "NOT_FOUND", message)
    }

    /// Convenience constructor for `409 Conflict`.
    pub fn conflict(message: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, "CONFLICT", message)
    }
}

/// Extension trait attaching request `trace_id` when converting errors into [`ApiError`].
pub trait ResultExt<T> {
    fn map_api_err(self, trace_id: &str) -> Result<T, ApiError>;
}

impl<T, E> ResultExt<T> for Result<T, E>
where
    E: Into<ApiError>,
{
    fn map_api_err(self, trace_id: &str) -> Result<T, ApiError> {
        self.map_err(|err| err.into().with_trace_id(trace_id))
    }
}

impl From<infrastructure::RefundExecutionError> for ApiError {
    fn from(err: infrastructure::RefundExecutionError) -> Self {
        match err {
            infrastructure::RefundExecutionError::Domain(domain_err) => Self::from(domain_err),
            infrastructure::RefundExecutionError::Gateway(gw_err) => Self::from(gw_err),
        }
    }
}

impl From<DomainError> for ApiError {
    fn from(err: DomainError) -> Self {
        match err {
            DomainError::Unauthorized(msg) => {
                Self::new(StatusCode::UNAUTHORIZED, "UNAUTHORIZED", msg)
            }
            DomainError::Forbidden(msg) => Self::new(StatusCode::FORBIDDEN, "FORBIDDEN", msg),
            DomainError::NotFound(msg) => Self::new(StatusCode::NOT_FOUND, "NOT_FOUND", msg),
            DomainError::Validation(msg) | DomainError::InvalidMoney(msg) => {
                Self::new(StatusCode::BAD_REQUEST, "BAD_REQUEST", msg)
            }
            DomainError::Conflict(msg) | DomainError::OptimisticLockConflict(msg) => {
                Self::new(StatusCode::CONFLICT, "CONFLICT", msg)
            }
            DomainError::InvalidStateTransition { from, to } => Self::new(
                StatusCode::CONFLICT,
                "INVALID_STATE_TRANSITION",
                format!("invalid state transition from {from} to {to}"),
            ),
            DomainError::IdempotencyPayloadMismatch { scope, key } => Self::new(
                StatusCode::CONFLICT,
                "IDEMPOTENCY_PAYLOAD_MISMATCH",
                format!(
                    "idempotency key '{key}' in scope '{scope}' was already used with a different payload"
                ),
            ),
            DomainError::IdempotencyInProgress { scope, key } => Self::new(
                StatusCode::CONFLICT,
                "IDEMPOTENCY_IN_PROGRESS",
                format!("idempotency key '{key}' in scope '{scope}' is currently executing"),
            ),
            DomainError::TamperDetected { audit_id, reason } => {
                tracing::error!(audit_id, %reason, "audit log chain tamper detected");
                Self::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "AUDIT_TAMPER_DETECTED",
                    "audit log integrity verification failed",
                )
            }
            DomainError::Infrastructure(internal) => {
                tracing::error!(%internal, "infrastructure error");
                Self::new(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "INTERNAL_ERROR",
                    "internal server error",
                )
            }
        }
    }
}

impl From<GatewayError> for ApiError {
    fn from(err: GatewayError) -> Self {
        match err {
            GatewayError::TimeoutUnknownOutcome(msg) => Self::new(
                StatusCode::GATEWAY_TIMEOUT,
                "GATEWAY_TIMEOUT_RECONCILE_REQUIRED",
                msg,
            ),
            GatewayError::TransientUnavailable(msg) => {
                Self::new(StatusCode::SERVICE_UNAVAILABLE, "GATEWAY_UNAVAILABLE", msg)
            }
            GatewayError::PermanentDecline(msg) => {
                Self::new(StatusCode::UNPROCESSABLE_ENTITY, "GATEWAY_DECLINED", msg)
            }
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let trace_id = self.trace_id.unwrap_or_else(|| "unknown".to_owned());
        let envelope = ErrorEnvelope {
            error: ErrorBody {
                code: self.code.to_owned(),
                message: self.message,
                trace_id,
                details: self.details,
            },
        };
        let mut resp = (self.status, Json(envelope)).into_response();
        if self.status == StatusCode::UNAUTHORIZED {
            resp.headers_mut()
                .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
        }
        if let Some(secs) = self.retry_after_secs
            && let Ok(val) = HeaderValue::from_str(&secs.to_string())
        {
            resp.headers_mut().insert(header::RETRY_AFTER, val);
        }
        resp
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn domain_and_gateway_errors_map_status_codes_without_leaking_internals() {
        let cases: Vec<(DomainError, StatusCode, &str)> = vec![
            (
                DomainError::Unauthorized("bad token".to_owned()),
                StatusCode::UNAUTHORIZED,
                "UNAUTHORIZED",
            ),
            (
                DomainError::Forbidden("denied".to_owned()),
                StatusCode::FORBIDDEN,
                "FORBIDDEN",
            ),
            (
                DomainError::NotFound("missing".to_owned()),
                StatusCode::NOT_FOUND,
                "NOT_FOUND",
            ),
            (
                DomainError::Validation("bad field".to_owned()),
                StatusCode::BAD_REQUEST,
                "BAD_REQUEST",
            ),
            (
                DomainError::InvalidMoney("negative".to_owned()),
                StatusCode::BAD_REQUEST,
                "BAD_REQUEST",
            ),
            (
                DomainError::Conflict("dup".to_owned()),
                StatusCode::CONFLICT,
                "CONFLICT",
            ),
            (
                DomainError::InvalidStateTransition {
                    from: "A".to_owned(),
                    to: "B".to_owned(),
                },
                StatusCode::CONFLICT,
                "INVALID_STATE_TRANSITION",
            ),
            (
                DomainError::IdempotencyPayloadMismatch {
                    scope: "s".to_owned(),
                    key: "k".to_owned(),
                },
                StatusCode::CONFLICT,
                "IDEMPOTENCY_PAYLOAD_MISMATCH",
            ),
            (
                DomainError::IdempotencyInProgress {
                    scope: "s".to_owned(),
                    key: "k".to_owned(),
                },
                StatusCode::CONFLICT,
                "IDEMPOTENCY_IN_PROGRESS",
            ),
        ];

        for (err, expected_status, expected_code) in cases {
            let api_err = ApiError::from(err);
            assert_eq!(api_err.status, expected_status);
            assert_eq!(api_err.code, expected_code);
        }

        let infra_err = ApiError::from(DomainError::Infrastructure(
            "postgres password=secret".to_owned(),
        ));
        assert_eq!(infra_err.status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(infra_err.code, "INTERNAL_ERROR");
        assert_eq!(infra_err.message, "internal server error");
        assert!(!infra_err.message.contains("secret"));
        assert!(!infra_err.message.contains("postgres"));

        let tamper_err = ApiError::from(DomainError::TamperDetected {
            audit_id: 9,
            reason: "internal hash detail".to_owned(),
        });
        assert_eq!(tamper_err.status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(tamper_err.code, "AUDIT_TAMPER_DETECTED");
        assert!(!tamper_err.message.contains("internal hash detail"));

        let gw_timeout = ApiError::from(GatewayError::TimeoutUnknownOutcome("timeout".to_owned()));
        assert_eq!(gw_timeout.status, StatusCode::GATEWAY_TIMEOUT);
        assert_eq!(gw_timeout.code, "GATEWAY_TIMEOUT_RECONCILE_REQUIRED");

        let gw_unavail = ApiError::from(GatewayError::TransientUnavailable("503".to_owned()));
        assert_eq!(gw_unavail.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(gw_unavail.code, "GATEWAY_UNAVAILABLE");

        let gw_declined = ApiError::from(GatewayError::PermanentDecline("declined".to_owned()));
        assert_eq!(gw_declined.status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(gw_declined.code, "GATEWAY_DECLINED");
    }

    #[tokio::test]
    async fn into_response_formats_envelope_with_and_without_details() {
        let plain = ApiError::not_found("missing item").into_response();
        assert_eq!(plain.status(), StatusCode::NOT_FOUND);
        let plain_bytes = axum::body::to_bytes(plain.into_body(), usize::MAX)
            .await
            .unwrap();
        let plain_json: serde_json::Value = serde_json::from_slice(&plain_bytes).unwrap();
        assert_eq!(plain_json["error"]["code"], "NOT_FOUND");
        assert_eq!(plain_json["error"]["trace_id"], "unknown");
        assert!(plain_json["error"].get("details").is_none());

        let detailed = ApiError::bad_request("invalid")
            .with_trace_id("t-1")
            .with_details(json!({ "tx_id": "123" }))
            .into_response();
        assert_eq!(detailed.status(), StatusCode::BAD_REQUEST);
        let det_bytes = axum::body::to_bytes(detailed.into_body(), usize::MAX)
            .await
            .unwrap();
        let det_json: serde_json::Value = serde_json::from_slice(&det_bytes).unwrap();
        assert_eq!(det_json["error"]["code"], "BAD_REQUEST");
        assert_eq!(det_json["error"]["trace_id"], "t-1");
        assert_eq!(det_json["error"]["details"]["tx_id"], "123");
    }
}
