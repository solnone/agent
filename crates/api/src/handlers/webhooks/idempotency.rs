//! Webhook idempotency lease management, replay decoding, and retry signaling.

use axum::http::StatusCode;
use domain::IdempotencyBeginResult;
use uuid::Uuid;

use crate::{
    error::{ApiError, ResultExt as _},
    handlers::common::trim_non_empty as common_trim_non_empty,
    idempotency_guard::{DEFAULT_COMPLETED_TTL_SECS, DEFAULT_IN_PROGRESS_LEASE_SECS},
    rate_limiters::RateLimitError,
    state::AppState,
};

use super::IngestedEvent;

const LINE_WEBHOOK_SCOPE: &str = "line:webhook";

pub(super) fn default_workflow_id(customer_line_id: &str) -> String {
    crate::session_router::default_workflow_id(customer_line_id)
}

pub(super) fn trim_non_empty(raw: Option<&str>) -> Option<&str> {
    common_trim_non_empty(raw)
}

/// Acquires the per-customer session lock, resolves the target workflow ID, runs `op`, and
/// deterministically awaits `session_guard.release().await` on both success and error paths.
pub(super) async fn with_customer_session_workflow<T, F, Fut>(
    state: &AppState,
    customer_line_id: &str,
    routing_text: &str,
    trace_id: &str,
    op: F,
) -> Result<T, ApiError>
where
    F: FnOnce(String) -> Fut,
    Fut: std::future::Future<Output = Result<T, ApiError>>,
{
    let session_guard = state
        .session_lock
        .acquire(customer_line_id)
        .await
        .map_api_err(trace_id)?;
    let workflow_res =
        crate::session_router::resolve_workflow_id(state, customer_line_id, routing_text)
            .await
            .map_api_err(trace_id);
    let result = match workflow_res {
        Ok(workflow_id) => op(workflow_id).await,
        Err(err) => Err(err),
    };
    session_guard.release().await;
    result
}

fn parse_replay_event(response_body: &serde_json::Value) -> IngestedEvent {
    let workflow_id = response_body
        .get("workflow_id")
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned);
    let attachment_id = response_body
        .get("attachment_id")
        .and_then(serde_json::Value::as_str)
        .and_then(|s| Uuid::parse_str(s).ok());
    IngestedEvent::Deduplicated {
        workflow_id,
        attachment_id,
    }
}

pub(super) async fn run_webhook_idempotent<F, Fut>(
    state: &AppState,
    trace_id: &str,
    event_id: &str,
    fingerprint: &str,
    rate_limit_customer: Option<&str>,
    require_completion: bool,
    op: F,
) -> Result<IngestedEvent, ApiError>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<(IngestedEvent, serde_json::Value), ApiError>>,
{
    let lease_token =
        match begin_webhook_idempotency(state, trace_id, event_id, fingerprint, require_completion)
            .await?
        {
            WebhookIdempotencyBegin::Replay(dedup) => return Ok(dedup),
            WebhookIdempotencyBegin::Acquired { lease_token } => lease_token,
        };

    // Check per-customer rate limit only for newly acquired events so duplicate LINE
    // retry storms are deduplicated without consuming budget or returning false drops.
    if let Some(customer_line_id) = rate_limit_customer {
        match state
            .webhook_rate_limiter
            .check_and_record_customer(customer_line_id)
            .await
        {
            Ok(()) => {}
            Err(RateLimitError::Limited { retry_after_secs }) => {
                release_webhook_idempotency(state, trace_id, event_id, lease_token).await;
                metrics::counter!("line_webhook_rate_limited_total").increment(1);
                tracing::warn!(
                    trace_id,
                    customer_line_id,
                    webhook_event_id = event_id,
                    retry_after_secs,
                    "LINE webhook event rate-limited for customer"
                );
                return Ok(IngestedEvent::RateLimited { retry_after_secs });
            }
            Err(err @ RateLimitError::StoreUnavailable) => {
                release_webhook_idempotency(state, trace_id, event_id, lease_token).await;
                return Err(err.into_webhook_api_error(trace_id));
            }
        }
    }

    match op().await {
        Ok((event, replay_body)) => {
            complete_webhook_idempotency(state, trace_id, event_id, lease_token, replay_body)
                .await?;
            Ok(event)
        }
        Err(err) => {
            release_webhook_idempotency(state, trace_id, event_id, lease_token).await;
            Err(err)
        }
    }
}

enum WebhookIdempotencyBegin {
    Replay(IngestedEvent),
    Acquired { lease_token: Uuid },
}

async fn begin_webhook_idempotency(
    state: &AppState,
    trace_id: &str,
    event_id: &str,
    fingerprint: &str,
    require_completion: bool,
) -> Result<WebhookIdempotencyBegin, ApiError> {
    match state
        .idempotency
        .begin(
            LINE_WEBHOOK_SCOPE,
            event_id,
            fingerprint,
            DEFAULT_IN_PROGRESS_LEASE_SECS,
        )
        .await
    {
        Ok(IdempotencyBeginResult::Replay { response_body, .. }) => Ok(
            WebhookIdempotencyBegin::Replay(parse_replay_event(&response_body)),
        ),
        // The simulator retains its existing response for concurrent submissions.
        Err(domain::DomainError::IdempotencyInProgress { .. }) if !require_completion => Ok(
            WebhookIdempotencyBegin::Replay(IngestedEvent::Deduplicated {
                workflow_id: None,
                attachment_id: None,
            }),
        ),
        Err(domain::DomainError::IdempotencyInProgress { .. }) => {
            Err(webhook_retry_error(trace_id))
        }
        Ok(IdempotencyBeginResult::Acquired { lease_token }) => {
            Ok(WebhookIdempotencyBegin::Acquired { lease_token })
        }
        Err(err) => Err(ApiError::from(err).with_trace_id(trace_id)),
    }
}

async fn complete_webhook_idempotency(
    state: &AppState,
    trace_id: &str,
    event_id: &str,
    lease_token: Uuid,
    body: serde_json::Value,
) -> Result<(), ApiError> {
    if let Err(err) = state
        .idempotency
        .complete(
            LINE_WEBHOOK_SCOPE,
            event_id,
            lease_token,
            200,
            body,
            DEFAULT_COMPLETED_TTL_SECS,
        )
        .await
    {
        tracing::warn!(event_id, trace_id, error = %err, "failed to complete webhook idempotency record");
        return Err(webhook_retry_error(trace_id));
    }
    Ok(())
}

fn webhook_retry_error(trace_id: &str) -> ApiError {
    ApiError::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "LINE_EVENT_NOT_CONFIRMED",
        "LINE event processing has not been confirmed",
    )
    .with_retry_after(1)
    .with_trace_id(trace_id)
}

async fn release_webhook_idempotency(
    state: &AppState,
    trace_id: &str,
    event_id: &str,
    lease_token: Uuid,
) {
    if let Err(rel_err) = state
        .idempotency
        .release(LINE_WEBHOOK_SCOPE, event_id, lease_token)
        .await
    {
        tracing::warn!(event_id, trace_id, error = %rel_err, "failed to release webhook idempotency key");
    }
}
