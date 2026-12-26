//! Signed LINE webhook ingress and text/follow event ingestion.

use axum::{Json, body::Bytes, extract::State, http::HeaderMap};
use domain::{ActorType, NewAuditLog};
use infrastructure::{sha256_hex, verify_line_signature};
use serde::Deserialize;
use serde_json::json;

use crate::{
    error::{ApiError, ErrorEnvelope, ResultExt as _},
    handlers::common::{append_audit_logged, trim_non_empty},
    middleware::TraceId,
    state::AppState,
};

use super::{
    IngestedEvent, LineWebhookResponse,
    idempotency::run_webhook_idempotent,
    image::{ImageEventInput, ingest_line_image_event},
};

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
    id: Option<String>,
    text: Option<String>,
}

/// Receives signed LINE Messaging API webhooks, enforces HMAC-SHA256 and `webhookEventId` deduplication.
#[utoipa::path(
    post,
    path = "/webhooks/line",
    params(("X-Line-Signature" = String, Header, description = "Base64 HMAC-SHA256 webhook signature")),
    request_body(content = String, content_type = "application/json", description = "Raw LINE webhook JSON payload"),
    responses(
        (status = 200, description = "Webhook batch processed", body = LineWebhookResponse),
        (status = 400, description = "Malformed payload", body = ErrorEnvelope),
        (status = 401, description = "Missing or invalid X-Line-Signature", body = ErrorEnvelope),
        (status = 503, description = "Event processing has not been confirmed; retry the batch", body = ErrorEnvelope)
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
    let mut rate_limited = 0usize;
    let mut workflow_ids = Vec::new();

    for event in payload.events {
        let Some(webhook_event_id) = trim_non_empty(Some(&event.webhook_event_id)) else {
            continue;
        };
        let Some(customer_line_id) =
            trim_non_empty(event.source.as_ref().and_then(|s| s.user_id.as_deref()))
        else {
            continue;
        };

        let Some(ingested) = dispatch_line_event(
            &state,
            &trace_id,
            webhook_event_id,
            customer_line_id,
            &event,
        )
        .await?
        else {
            continue;
        };

        match ingested {
            IngestedEvent::Processed { workflow_id, .. } => {
                processed += 1;
                workflow_ids.push(workflow_id);
            }
            IngestedEvent::Followed => {}
            IngestedEvent::Deduplicated { .. } => {
                deduplicated += 1;
            }
            IngestedEvent::RateLimited { .. } => {
                rate_limited += 1;
            }
        }
    }

    Ok(Json(LineWebhookResponse {
        processed,
        deduplicated,
        rate_limited,
        workflow_ids,
    }))
}

async fn dispatch_line_event(
    state: &AppState,
    trace_id: &str,
    webhook_event_id: &str,
    customer_line_id: &str,
    event: &LineEvent,
) -> Result<Option<IngestedEvent>, ApiError> {
    match event.event_type.as_str() {
        "follow" => {
            let res = ingest_line_follow_event(state, trace_id, webhook_event_id, customer_line_id)
                .await?;
            Ok(Some(match res {
                IngestedEvent::RateLimited { retry_after_secs } => {
                    IngestedEvent::RateLimited { retry_after_secs }
                }
                IngestedEvent::Processed { .. }
                | IngestedEvent::Followed
                | IngestedEvent::Deduplicated { .. } => IngestedEvent::Followed,
            }))
        }
        "message" => {
            let Some(message) = event.message.as_ref() else {
                return Ok(None);
            };
            dispatch_line_message_event(
                state,
                trace_id,
                webhook_event_id,
                customer_line_id,
                message,
                event.reply_token.as_deref(),
            )
            .await
        }
        _ => Ok(None),
    }
}

async fn dispatch_line_message_event(
    state: &AppState,
    trace_id: &str,
    webhook_event_id: &str,
    customer_line_id: &str,
    message: &LineMessage,
    reply_token: Option<&str>,
) -> Result<Option<IngestedEvent>, ApiError> {
    match message.message_type.as_str() {
        "text" => {
            let Some(text) = trim_non_empty(message.text.as_deref()) else {
                return Ok(None);
            };
            ingest_line_text_event(
                state,
                trace_id,
                webhook_event_id,
                customer_line_id,
                text,
                reply_token,
                true,
            )
            .await
            .map(Some)
        }
        "image" => {
            let Some(message_id) = trim_non_empty(message.id.as_deref()) else {
                return Ok(None);
            };
            ingest_line_image_event(
                state,
                trace_id,
                ImageEventInput {
                    event_id: webhook_event_id,
                    customer_line_id,
                    message_id,
                    reply_token,
                    inline_content: None,
                    require_completion: true,
                },
            )
            .await
            .map(Some)
        }
        _ => Ok(None),
    }
}

async fn ingest_line_follow_event(
    state: &AppState,
    trace_id: &str,
    event_id: &str,
    customer_line_id: &str,
) -> Result<IngestedEvent, ApiError> {
    let fingerprint = sha256_hex(format!("{event_id}:{customer_line_id}:follow").as_bytes());
    run_webhook_idempotent(
        state,
        trace_id,
        event_id,
        &fingerprint,
        customer_line_id,
        true,
        || async {
            state
                .audit_logs
                .append(NewAuditLog {
                    trace_id: trace_id.to_owned(),
                    workflow_id: None,
                    entity_type: "line_event".to_owned(),
                    entity_id: event_id.to_owned(),
                    actor_type: ActorType::Customer,
                    actor_id: customer_line_id.to_owned(),
                    action: "LINE_USER_FOLLOWED".to_owned(),
                    payload_json: json!({ "event_id": event_id }),
                })
                .await
                .map_api_err(trace_id)?;

            Ok((IngestedEvent::Followed, json!({ "followed": true })))
        },
    )
    .await
}

pub(super) async fn ingest_line_text_event(
    state: &AppState,
    trace_id: &str,
    event_id: &str,
    customer_line_id: &str,
    text: &str,
    reply_token: Option<&str>,
    require_completion: bool,
) -> Result<IngestedEvent, ApiError> {
    let fingerprint = sha256_hex(format!("{event_id}:{customer_line_id}:{text}").as_bytes());
    run_webhook_idempotent(
        state,
        trace_id,
        event_id,
        &fingerprint,
        customer_line_id,
        require_completion,
        || async {
            let dispatched_workflow_id = super::idempotency::with_customer_session_workflow(
                state,
                customer_line_id,
                text,
                trace_id,
                |workflow_id| async move {
                    state
                        .workflow_dispatcher
                        .dispatch_line_message(
                            &workflow_id,
                            event_id,
                            customer_line_id,
                            text,
                            reply_token,
                        )
                        .await
                        .map_api_err(trace_id)
                },
            )
            .await?;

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

            let replay_body = json!({ "workflow_id": dispatched_workflow_id });
            Ok((
                IngestedEvent::Processed {
                    workflow_id: dispatched_workflow_id,
                    attachment_id: None,
                },
                replay_body,
            ))
        },
    )
    .await
}
