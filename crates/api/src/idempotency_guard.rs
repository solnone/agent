//! Shared HTTP idempotency key extraction, canonical hashing, and cached replay helpers.

use axum::{
    Json,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use infrastructure::{canonicalize_json, sha256_hex};
use serde::Serialize;

use crate::error::ApiError;

/// Extracts an optional non-empty `Idempotency-Key` header.
pub fn extract_optional_idempotency_key(headers: &HeaderMap) -> Option<String> {
    headers
        .get("idempotency-key")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

/// Extracts a required non-empty `Idempotency-Key` header or returns `400 Bad Request`.
pub fn extract_required_idempotency_key(
    headers: &HeaderMap,
    trace_id: &str,
) -> Result<String, ApiError> {
    extract_optional_idempotency_key(headers).ok_or_else(|| {
        ApiError::bad_request("missing required Idempotency-Key header").with_trace_id(trace_id)
    })
}

/// Computes a key-order-invariant SHA-256 fingerprint for a serializable request payload.
pub fn canonical_request_hash<T: Serialize>(value: &T, trace_id: &str) -> Result<String, ApiError> {
    let json_val = serde_json::to_value(value).map_err(|err| {
        ApiError::bad_request(format!("failed to serialize request: {err}")).with_trace_id(trace_id)
    })?;
    let canonical =
        canonicalize_json(&json_val).map_err(|err| ApiError::from(err).with_trace_id(trace_id))?;
    Ok(sha256_hex(canonical.as_bytes()))
}

/// Reconstructs an HTTP response from a cached idempotency record.
pub fn replay_response(response_status: i16, response_body: serde_json::Value) -> Response {
    let status = StatusCode::from_u16(u16::try_from(response_status).unwrap_or(200))
        .unwrap_or(StatusCode::OK);
    (status, Json(response_body)).into_response()
}
