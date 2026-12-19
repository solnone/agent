//! LINE Messaging API webhook ingress (HMAC-SHA256 + event dedup) and local simulator.

use axum::{Json, body::Bytes, extract::State, http::HeaderMap};
use domain::{ActorType, IdempotencyBeginResult, NewAuditLog};
use infrastructure::{sha256_hex, verify_line_signature};
use serde::{Deserialize, Serialize};
use serde_json::json;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::{
    error::ApiError, handlers::common::append_audit_logged, middleware::TraceId, state::AppState,
};

const LINE_WEBHOOK_SCOPE: &str = "line:webhook";
const IDEMPOTENCY_TTL_SECS: i64 = 86_400;

#[derive(Debug, Deserialize)]
struct LineWebhookPayload {
    #[serde(default)]
    events: Vec<LineEvent>,
}

#[derive(Debug, Deserialize)]
struct LineEvent {
    #[serde(rename = "type")]
    event_type: String,
    #[serde(rename = "webhookEventId")]
    webhook_event_id: String,
    #[serde(rename = "replyToken")]
    reply_token: Option<String>,
    source: Option<LineSource>,
    message: Option<LineMessage>,
}

#[derive(Debug, Deserialize)]
struct LineSource {
    #[serde(rename = "userId")]
    user_id: Option<String>,
}

#[derive(Debug, Deserialize)]
struct LineMessage {
    #[serde(rename = "type")]
    message_type: String,
    text: Option<String>,
}

/// Summary returned after processing a LINE webhook batch.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct LineWebhookResponse {
    pub processed: usize,
    pub deduplicated: usize,
    pub workflow_ids: Vec<String>,
}

/// Request body for the local development LINE simulator.
#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct LineSimulatorRequest {
    pub customer_line_id: String,
    pub text: String,
    pub event_id: Option<String>,
}

/// Response returned by the local development LINE simulator.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct LineSimulatorResponse {
    pub event_id: String,
    pub workflow_id: String,
    pub deduplicated: bool,
}

/// Receives signed LINE Messaging API webhooks, enforces HMAC-SHA256 and `webhookEventId` deduplication.
#[utoipa::path(
    post,
    path = "/webhooks/line",
    request_body(content = String, content_type = "application/json", description = "Raw LINE webhook JSON payload"),
    responses(
        (status = 200, description = "Webhook batch processed", body = LineWebhookResponse),
        (status = 400, description = "Malformed payload"),
        (status = 401, description = "Missing or invalid X-Line-Signature")
    )
)]
pub async fn line_webhook(
    State(state): State<AppState>,
    TraceId(trace_id): TraceId,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<LineWebhookResponse>, ApiError> {
    let signature = headers
        .get("x-line-signature")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| {
            ApiError::unauthorized("missing X-Line-Signature header").with_trace_id(&trace_id)
        })?;

    if !verify_line_signature(&state.line_channel_secret, &body, signature) {
        return Err(ApiError::unauthorized("invalid X-Line-Signature").with_trace_id(&trace_id));
    }

    let payload: LineWebhookPayload = serde_json::from_slice(&body).map_err(|err| {
        ApiError::bad_request(format!("invalid LINE webhook JSON: {err}")).with_trace_id(&trace_id)
    })?;

    let mut processed = 0usize;
    let mut deduplicated = 0usize;
    let mut workflow_ids = Vec::new();

    for event in payload.events {
        if event.event_type != "message" {
            continue;
        }
        let webhook_event_id = event.webhook_event_id.trim();
        if webhook_event_id.is_empty() {
            continue;
        }
        let Some(text) = event
            .message
            .as_ref()
            .filter(|m| m.message_type == "text")
            .and_then(|m| m.text.as_deref())
            .map(str::trim)
            .filter(|t| !t.is_empty())
        else {
            continue;
        };
        let Some(customer_line_id) = event
            .source
            .as_ref()
            .and_then(|s| s.user_id.as_deref())
            .map(str::trim)
            .filter(|id| !id.is_empty())
        else {
            continue;
        };

        match ingest_line_text_event(
            &state,
            &trace_id,
            webhook_event_id,
            customer_line_id,
            text,
            event.reply_token.as_deref(),
        )
        .await?
        {
            IngestedEvent::Processed { workflow_id } => {
                processed += 1;
                workflow_ids.push(workflow_id);
            }
            IngestedEvent::Deduplicated { .. } => {
                deduplicated += 1;
            }
        }
    }

    Ok(Json(LineWebhookResponse {
        processed,
        deduplicated,
        workflow_ids,
    }))
}

/// Local development simulator endpoint allowing demo walkthroughs without ngrok/LINE OA.
#[utoipa::path(
    post,
    path = "/dev/line-simulator/send",
    request_body = LineSimulatorRequest,
    responses(
        (status = 200, description = "Simulated message dispatched", body = LineSimulatorResponse),
        (status = 400, description = "Invalid input")
    )
)]
pub async fn line_simulator_send(
    State(state): State<AppState>,
    TraceId(trace_id): TraceId,
    Json(req): Json<LineSimulatorRequest>,
) -> Result<Json<LineSimulatorResponse>, ApiError> {
    let customer_line_id = req.customer_line_id.trim();
    let text = req.text.trim();
    if customer_line_id.is_empty() || text.is_empty() {
        return Err(
            ApiError::bad_request("customer_line_id and text must not be empty")
                .with_trace_id(&trace_id),
        );
    }

    let event_id = req
        .event_id
        .as_deref()
        .map(str::trim)
        .filter(|id| !id.is_empty())
        .map_or_else(|| format!("sim-{}", Uuid::new_v4()), str::to_owned);

    match ingest_line_text_event(&state, &trace_id, &event_id, customer_line_id, text, None).await?
    {
        IngestedEvent::Processed { workflow_id } => Ok(Json(LineSimulatorResponse {
            event_id,
            workflow_id,
            deduplicated: false,
        })),
        IngestedEvent::Deduplicated { workflow_id } => Ok(Json(LineSimulatorResponse {
            event_id,
            workflow_id: workflow_id.unwrap_or_else(|| {
                workflows::deterministic_refund_workflow_id(
                    customer_line_id,
                    workflows::DEFAULT_REFUND_SESSION_KEY,
                )
            }),
            deduplicated: true,
        })),
    }
}

enum IngestedEvent {
    Processed { workflow_id: String },
    Deduplicated { workflow_id: Option<String> },
}

async fn ingest_line_text_event(
    state: &AppState,
    trace_id: &str,
    event_id: &str,
    customer_line_id: &str,
    text: &str,
    reply_token: Option<&str>,
) -> Result<IngestedEvent, ApiError> {
    let fingerprint = sha256_hex(format!("{event_id}:{customer_line_id}:{text}").as_bytes());
    match state
        .idempotency
        .begin(
            LINE_WEBHOOK_SCOPE,
            event_id,
            &fingerprint,
            IDEMPOTENCY_TTL_SECS,
        )
        .await
    {
        Ok(IdempotencyBeginResult::Replay { response_body, .. }) => {
            let workflow_id = response_body
                .get("workflow_id")
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned);
            return Ok(IngestedEvent::Deduplicated { workflow_id });
        }
        Err(domain::DomainError::IdempotencyInProgress { .. }) => {
            return Ok(IngestedEvent::Deduplicated { workflow_id: None });
        }
        Ok(IdempotencyBeginResult::Acquired) => {}
        Err(err) => return Err(ApiError::from(err).with_trace_id(trace_id)),
    }

    let workflow_id =
        match crate::session_router::resolve_workflow_id(state, customer_line_id, text).await {
            Ok(wf_id) => wf_id,
            Err(err) => {
                release_webhook_idempotency(state, trace_id, event_id).await;
                return Err(ApiError::from(err).with_trace_id(trace_id));
            }
        };

    let dispatch_res = state
        .workflow_dispatcher
        .dispatch_line_message(&workflow_id, event_id, customer_line_id, text, reply_token)
        .await;

    match dispatch_res {
        Ok(dispatched_workflow_id) => {
            append_audit_logged(
                state,
                NewAuditLog {
                    trace_id: trace_id.to_owned(),
                    workflow_id: Some(dispatched_workflow_id.clone()),
                    entity_type: "line_event".to_owned(),
                    entity_id: event_id.to_owned(),
                    actor_type: ActorType::Customer,
                    actor_id: customer_line_id.to_owned(),
                    action: "LINE_MESSAGE_RECEIVED".to_owned(),
                    payload_json: json!({
                        "event_id": event_id,
                        "text_length": text.chars().count(),
                    }),
                },
            )
            .await;
            if let Err(err) = state
                .idempotency
                .complete(
                    LINE_WEBHOOK_SCOPE,
                    event_id,
                    200,
                    json!({ "workflow_id": dispatched_workflow_id }),
                )
                .await
            {
                tracing::warn!(event_id, trace_id, error = %err, "failed to complete webhook idempotency record");
            }
            Ok(IngestedEvent::Processed {
                workflow_id: dispatched_workflow_id,
            })
        }
        Err(err) => {
            release_webhook_idempotency(state, trace_id, event_id).await;
            Err(ApiError::from(err).with_trace_id(trace_id))
        }
    }
}

async fn release_webhook_idempotency(state: &AppState, trace_id: &str, event_id: &str) {
    if let Err(rel_err) = state
        .idempotency
        .release(LINE_WEBHOOK_SCOPE, event_id)
        .await
    {
        tracing::warn!(event_id, trace_id, error = %rel_err, "failed to release webhook idempotency key");
    }
}
