//! Shared HTTP idempotency key extraction, canonical hashing, and cached replay helpers.

use std::future::Future;

use axum::{
    Json,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use domain::{IdempotencyBeginResult, IdempotencyStore};
use infrastructure::{canonicalize_json, sha256_hex};
use serde::Serialize;

use crate::error::ApiError;

pub(crate) const DEFAULT_IN_PROGRESS_LEASE_SECS: i64 = 60;
pub(crate) const DEFAULT_COMPLETED_TTL_SECS: i64 = 86_400;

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

/// Runs an idempotent operation if `idem_key` is `Some`, otherwise executes `op` directly.
pub async fn run_idempotent<Req, Resp, F, Fut>(
    store: &dyn IdempotencyStore,
    scope: &str,
    idem_key: Option<&str>,
    req: &Req,
    trace_id: &str,
    op: F,
) -> Result<Response, ApiError>
where
    Req: Serialize,
    Resp: Serialize,
    F: FnOnce() -> Fut,
    Fut: Future<Output = Result<Resp, ApiError>>,
{
    let Some(key) = idem_key else {
        let payload = op().await?;
        return Ok((StatusCode::OK, Json(payload)).into_response());
    };

    let req_hash = canonical_request_hash(req, trace_id)?;
    let lease_token = match store
        .begin(scope, key, &req_hash, DEFAULT_IN_PROGRESS_LEASE_SECS)
        .await
        .map_err(|err| ApiError::from(err).with_trace_id(trace_id))?
    {
        IdempotencyBeginResult::Replay {
            response_status,
            response_body,
        } => return Ok(replay_response(response_status, response_body)),
        IdempotencyBeginResult::Acquired { lease_token } => lease_token,
    };

    match op().await {
        Ok(payload) => {
            match serde_json::to_value(&payload) {
                Ok(json_val) => {
                    if let Err(err) = store
                        .complete(
                            scope,
                            key,
                            lease_token,
                            200,
                            json_val,
                            DEFAULT_COMPLETED_TTL_SECS,
                        )
                        .await
                    {
                        tracing::warn!(
                            scope,
                            key,
                            trace_id,
                            error = %err,
                            "failed to persist completed idempotency record"
                        );
                    }
                }
                Err(err) => {
                    tracing::warn!(
                        scope,
                        key,
                        trace_id,
                        error = %err,
                        "failed to serialize idempotent response; releasing key instead of caching null"
                    );
                    if let Err(rel_err) = store.release(scope, key, lease_token).await {
                        tracing::warn!(scope, key, trace_id, error = %rel_err, "failed to release idempotency key");
                    }
                }
            }
            Ok((StatusCode::OK, Json(payload)).into_response())
        }
        Err(err) => {
            if let Err(rel_err) = store.release(scope, key, lease_token).await {
                tracing::warn!(
                    scope,
                    key,
                    trace_id,
                    error = %rel_err,
                    "failed to release idempotency key after handler error"
                );
            }
            Err(err)
        }
    }
}

#[cfg(test)]
mod tests {
    use axum::http::HeaderValue;
    use serde_json::json;

    use super::*;

    #[test]
    fn extract_idempotency_key_trims_and_rejects_missing_or_blank() {
        let mut headers = HeaderMap::new();
        assert_eq!(extract_optional_idempotency_key(&headers), None);
        let missing_err = extract_required_idempotency_key(&headers, "trace-1").unwrap_err();
        assert_eq!(missing_err.status, StatusCode::BAD_REQUEST);
        assert_eq!(missing_err.trace_id.as_deref(), Some("trace-1"));

        headers.insert("idempotency-key", HeaderValue::from_static("   "));
        assert_eq!(extract_optional_idempotency_key(&headers), None);
        assert!(extract_required_idempotency_key(&headers, "trace-1").is_err());

        headers.insert("idempotency-key", HeaderValue::from_static("  key-123  "));
        assert_eq!(
            extract_optional_idempotency_key(&headers),
            Some("key-123".to_owned())
        );
        assert_eq!(
            extract_required_idempotency_key(&headers, "trace-1").unwrap(),
            "key-123"
        );
    }

    #[test]
    fn canonical_request_hash_is_key_order_invariant() {
        let a = json!({ "z": 1, "a": { "y": 2, "x": 3 } });
        let b = json!({ "a": { "x": 3, "y": 2 }, "z": 1 });
        let c = json!({ "a": { "x": 4, "y": 2 }, "z": 1 });

        let hash_a = canonical_request_hash(&a, "t").unwrap();
        let hash_b = canonical_request_hash(&b, "t").unwrap();
        let hash_c = canonical_request_hash(&c, "t").unwrap();
        assert_eq!(hash_a, hash_b);
        assert_ne!(hash_a, hash_c);
    }

    #[tokio::test]
    async fn replay_response_restores_status_and_defaults_invalid_codes() {
        let created = replay_response(201, json!({ "id": "abc" }));
        assert_eq!(created.status(), StatusCode::CREATED);
        let bytes = axum::body::to_bytes(created.into_body(), usize::MAX)
            .await
            .unwrap();
        let parsed: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(parsed, json!({ "id": "abc" }));

        let fallback = replay_response(-1, json!({ "ok": true }));
        assert_eq!(fallback.status(), StatusCode::OK);
    }
}
