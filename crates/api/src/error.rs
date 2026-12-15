//! Unified HTTP error envelope mapping domain and gateway errors cleanly without leaking internals.

use axum::{
    Json,
    http::StatusCode,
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
        }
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
            DomainError::Conflict(msg) => Self::new(StatusCode::CONFLICT, "CONFLICT", msg),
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
        if let Some(extra) = self.details {
            let body = serde_json::json!({
                "error": {
                    "code": self.code,
                    "message": self.message,
                    "trace_id": trace_id,
                    "details": extra,
                }
            });
            return (self.status, Json(body)).into_response();
        }

        let envelope = ErrorEnvelope {
            error: ErrorBody {
                code: self.code.to_owned(),
                message: self.message,
                trace_id,
            },
        };
        (self.status, Json(envelope)).into_response()
    }
}
