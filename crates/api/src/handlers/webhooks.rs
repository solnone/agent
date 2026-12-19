//! LINE Messaging API webhook ingress (HMAC-SHA256 + event dedup) and local simulator.

use axum::{Json, body::Bytes, extract::State, http::HeaderMap};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
use domain::{
    ActorType, CaseAttachment, CreateCaseAttachment, DownloadedLineContent, IdempotencyBeginResult,
    NewAuditLog, validate_image_attachment,
};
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
    id: Option<String>,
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

/// Request body for uploading a simulated image evidence message in development mode.
#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct LineSimulatorImageRequest {
    pub customer_line_id: String,
    pub content_type: String,
    pub content_base64: String,
    pub message_id: Option<String>,
    pub event_id: Option<String>,
}

/// Response returned after ingesting a simulated LINE image message.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct LineSimulatorImageResponse {
    pub event_id: String,
    pub workflow_id: String,
    pub attachment_id: Option<Uuid>,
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
        let Some(message) = event.message.as_ref() else {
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

        let ingested = match message.message_type.as_str() {
            "text" => {
                let Some(text) = message
                    .text
                    .as_deref()
                    .map(str::trim)
                    .filter(|t| !t.is_empty())
                else {
                    continue;
                };
                ingest_line_text_event(
                    &state,
                    &trace_id,
                    webhook_event_id,
                    customer_line_id,
                    text,
                    event.reply_token.as_deref(),
                )
                .await?
            }
            "image" => {
                let Some(message_id) = message
                    .id
                    .as_deref()
                    .map(str::trim)
                    .filter(|id| !id.is_empty())
                else {
                    continue;
                };
                ingest_line_image_event(
                    &state,
                    &trace_id,
                    &ImageEventInput {
                        event_id: webhook_event_id,
                        customer_line_id,
                        message_id,
                        reply_token: event.reply_token.as_deref(),
                        inline_content: None,
                    },
                )
                .await?
            }
            _ => continue,
        };

        match ingested {
            IngestedEvent::Processed { workflow_id, .. } => {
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

    let event_id = resolve_sim_id(req.event_id.as_deref(), "sim");

    match ingest_line_text_event(&state, &trace_id, &event_id, customer_line_id, text, None).await?
    {
        IngestedEvent::Processed { workflow_id, .. } => Ok(Json(LineSimulatorResponse {
            event_id,
            workflow_id,
            deduplicated: false,
        })),
        IngestedEvent::Deduplicated { workflow_id, .. } => Ok(Json(LineSimulatorResponse {
            event_id,
            workflow_id: workflow_id.unwrap_or_else(|| default_workflow_id(customer_line_id)),
            deduplicated: true,
        })),
    }
}

/// Local development simulator endpoint for uploading an image evidence attachment without LINE OA.
#[utoipa::path(
    post,
    path = "/dev/line-simulator/send-image",
    request_body = LineSimulatorImageRequest,
    responses(
        (status = 200, description = "Simulated image evidence ingested", body = LineSimulatorImageResponse),
        (status = 400, description = "Invalid input or image payload")
    )
)]
pub async fn line_simulator_send_image(
    State(state): State<AppState>,
    TraceId(trace_id): TraceId,
    Json(req): Json<LineSimulatorImageRequest>,
) -> Result<Json<LineSimulatorImageResponse>, ApiError> {
    let customer_line_id = req.customer_line_id.trim();
    if customer_line_id.is_empty() {
        return Err(
            ApiError::bad_request("customer_line_id must not be empty").with_trace_id(&trace_id)
        );
    }

    let bytes = BASE64_STANDARD
        .decode(req.content_base64.trim())
        .map_err(|err| {
            ApiError::bad_request(format!("invalid base64 image payload: {err}"))
                .with_trace_id(&trace_id)
        })?;

    let event_id = resolve_sim_id(req.event_id.as_deref(), "sim-img");
    let message_id = resolve_sim_id(req.message_id.as_deref(), "sim-msg");

    match ingest_line_image_event(
        &state,
        &trace_id,
        &ImageEventInput {
            event_id: &event_id,
            customer_line_id,
            message_id: &message_id,
            reply_token: None,
            inline_content: Some(DownloadedLineContent {
                content_type: req.content_type,
                bytes,
            }),
        },
    )
    .await?
    {
        IngestedEvent::Processed {
            workflow_id,
            attachment_id,
        } => Ok(Json(LineSimulatorImageResponse {
            event_id,
            workflow_id,
            attachment_id,
            deduplicated: false,
        })),
        IngestedEvent::Deduplicated {
            workflow_id,
            attachment_id,
        } => Ok(Json(LineSimulatorImageResponse {
            event_id,
            workflow_id: workflow_id.unwrap_or_else(|| default_workflow_id(customer_line_id)),
            attachment_id,
            deduplicated: true,
        })),
    }
}

struct ImageEventInput<'a> {
    event_id: &'a str,
    customer_line_id: &'a str,
    message_id: &'a str,
    reply_token: Option<&'a str>,
    inline_content: Option<DownloadedLineContent>,
}

enum IngestedEvent {
    Processed {
        workflow_id: String,
        attachment_id: Option<Uuid>,
    },
    Deduplicated {
        workflow_id: Option<String>,
        attachment_id: Option<Uuid>,
    },
}

fn resolve_sim_id(provided: Option<&str>, prefix: &str) -> String {
    provided
        .map(str::trim)
        .filter(|id| !id.is_empty())
        .map_or_else(|| format!("{prefix}-{}", Uuid::new_v4()), str::to_owned)
}

fn default_workflow_id(customer_line_id: &str) -> String {
    workflows::deterministic_refund_workflow_id(
        customer_line_id,
        workflows::DEFAULT_REFUND_SESSION_KEY,
    )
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

fn sanitize_key_segment(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .take(64)
        .collect();
    if cleaned.is_empty() {
        "unknown".to_owned()
    } else {
        cleaned
    }
}

async fn store_or_reuse_image_attachment(
    state: &AppState,
    workflow_id: &str,
    case_id: Option<Uuid>,
    customer_line_id: &str,
    message_id: &str,
    downloaded: DownloadedLineContent,
) -> Result<CaseAttachment, domain::DomainError> {
    let (canonical_mime, ext) =
        validate_image_attachment(&downloaded.content_type, &downloaded.bytes)?;

    if let Some(existing) = state
        .attachments
        .find_by_line_message_id(message_id)
        .await?
    {
        return Ok(existing);
    }

    let size_bytes = i64::try_from(downloaded.bytes.len()).map_err(|_| {
        domain::DomainError::Validation("image attachment size exceeds i64 range".to_owned())
    })?;
    let sha256 = sha256_hex(&downloaded.bytes);
    let storage_key = format!(
        "evidence/{}/{}.{ext}",
        sanitize_key_segment(customer_line_id),
        Uuid::now_v7()
    );
    state
        .attachment_storage
        .put(&storage_key, canonical_mime, downloaded.bytes)
        .await?;

    match state
        .attachments
        .create(CreateCaseAttachment {
            case_id,
            workflow_id: workflow_id.to_owned(),
            customer_line_id: customer_line_id.to_owned(),
            line_message_id: message_id.to_owned(),
            content_type: canonical_mime.to_owned(),
            size_bytes,
            sha256,
            storage_key,
        })
        .await
    {
        Ok(created) => Ok(created),
        Err(domain::DomainError::Conflict(_)) => {
            if let Some(existing) = state
                .attachments
                .find_by_line_message_id(message_id)
                .await?
            {
                return Ok(existing);
            }
            Err(domain::DomainError::Conflict(format!(
                "attachment conflict for LINE message '{message_id}'"
            )))
        }
        Err(err) => Err(err),
    }
}

async fn ingest_line_image_event(
    state: &AppState,
    trace_id: &str,
    input: &ImageEventInput<'_>,
) -> Result<IngestedEvent, ApiError> {
    let fingerprint = sha256_hex(
        format!(
            "{}:{}:image:{}",
            input.event_id, input.customer_line_id, input.message_id
        )
        .as_bytes(),
    );
    if let Some(dedup) =
        begin_webhook_idempotency(state, trace_id, input.event_id, &fingerprint).await?
    {
        return Ok(dedup);
    }

    let res = process_acquired_image_event(state, trace_id, input).await;
    if res.is_err() {
        release_webhook_idempotency(state, trace_id, input.event_id).await;
    }
    res
}

async fn process_acquired_image_event(
    state: &AppState,
    trace_id: &str,
    input: &ImageEventInput<'_>,
) -> Result<IngestedEvent, ApiError> {
    let downloaded = match input.inline_content.clone() {
        Some(inline) => inline,
        None => state
            .line_content_fetcher
            .fetch_message_content(input.message_id)
            .await
            .map_err(|err| ApiError::from(err).with_trace_id(trace_id))?,
    };

    let workflow_id = crate::session_router::resolve_workflow_id(state, input.customer_line_id, "")
        .await
        .map_err(|err| ApiError::from(err).with_trace_id(trace_id))?;
    let case_id = state
        .cases
        .find_by_workflow_id(&workflow_id)
        .await
        .map_err(|err| ApiError::from(err).with_trace_id(trace_id))?
        .filter(|c| !c.status.is_terminal())
        .map(|c| c.id);

    let attachment = store_or_reuse_image_attachment(
        state,
        &workflow_id,
        case_id,
        input.customer_line_id,
        input.message_id,
        downloaded,
    )
    .await
    .map_err(|err| ApiError::from(err).with_trace_id(trace_id))?;

    let summary_text = format!(
        "[顧客已上傳佐證圖片] attachment_id={} content_type={} size_bytes={}",
        attachment.id, attachment.content_type, attachment.size_bytes
    );
    let dispatched_workflow_id = state
        .workflow_dispatcher
        .dispatch_line_message(
            &workflow_id,
            input.event_id,
            input.customer_line_id,
            &summary_text,
            input.reply_token,
        )
        .await
        .map_err(|err| ApiError::from(err).with_trace_id(trace_id))?;

    append_audit_logged(
        state,
        NewAuditLog {
            trace_id: trace_id.to_owned(),
            workflow_id: Some(dispatched_workflow_id.clone()),
            entity_type: "case_attachment".to_owned(),
            entity_id: attachment.id.to_string(),
            actor_type: ActorType::Customer,
            actor_id: input.customer_line_id.to_owned(),
            action: "LINE_IMAGE_ATTACHMENT_RECEIVED".to_owned(),
            payload_json: json!({
                "event_id": input.event_id,
                "line_message_id": input.message_id,
                "case_id": attachment.case_id,
                "content_type": attachment.content_type,
                "size_bytes": attachment.size_bytes,
                "sha256": attachment.sha256,
            }),
        },
    )
    .await;

    complete_webhook_idempotency(
        state,
        trace_id,
        input.event_id,
        json!({
            "workflow_id": dispatched_workflow_id,
            "attachment_id": attachment.id,
        }),
    )
    .await;

    Ok(IngestedEvent::Processed {
        workflow_id: dispatched_workflow_id,
        attachment_id: Some(attachment.id),
    })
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
    if let Some(dedup) = begin_webhook_idempotency(state, trace_id, event_id, &fingerprint).await? {
        return Ok(dedup);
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
            complete_webhook_idempotency(
                state,
                trace_id,
                event_id,
                json!({ "workflow_id": dispatched_workflow_id }),
            )
            .await;
            Ok(IngestedEvent::Processed {
                workflow_id: dispatched_workflow_id,
                attachment_id: None,
            })
        }
        Err(err) => {
            release_webhook_idempotency(state, trace_id, event_id).await;
            Err(ApiError::from(err).with_trace_id(trace_id))
        }
    }
}

async fn begin_webhook_idempotency(
    state: &AppState,
    trace_id: &str,
    event_id: &str,
    fingerprint: &str,
) -> Result<Option<IngestedEvent>, ApiError> {
    match state
        .idempotency
        .begin(
            LINE_WEBHOOK_SCOPE,
            event_id,
            fingerprint,
            IDEMPOTENCY_TTL_SECS,
        )
        .await
    {
        Ok(IdempotencyBeginResult::Replay { response_body, .. }) => {
            Ok(Some(parse_replay_event(&response_body)))
        }
        Err(domain::DomainError::IdempotencyInProgress { .. }) => {
            Ok(Some(IngestedEvent::Deduplicated {
                workflow_id: None,
                attachment_id: None,
            }))
        }
        Ok(IdempotencyBeginResult::Acquired) => Ok(None),
        Err(err) => Err(ApiError::from(err).with_trace_id(trace_id)),
    }
}

async fn complete_webhook_idempotency(
    state: &AppState,
    trace_id: &str,
    event_id: &str,
    body: serde_json::Value,
) {
    if let Err(err) = state
        .idempotency
        .complete(LINE_WEBHOOK_SCOPE, event_id, 200, body)
        .await
    {
        tracing::warn!(event_id, trace_id, error = %err, "failed to complete webhook idempotency record");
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
