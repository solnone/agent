//! LINE Messaging API webhook ingress (HMAC-SHA256 + event dedup) and local simulator.

use std::sync::Arc;

use axum::{
    Json,
    body::Bytes,
    extract::State,
    http::{HeaderMap, StatusCode},
};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
use domain::{ActorType, DownloadedLineContent, IdempotencyBeginResult, NewAuditLog};
use infrastructure::{
    AttachmentIngestionService, IngestImageCommand, format_image_evidence_summary, sha256_hex,
    verify_line_signature,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::{
    error::{ApiError, ErrorEnvelope},
    handlers::common::append_audit_logged,
    middleware::TraceId,
    rate_limiters::RateLimitError,
    state::AppState,
};

const LINE_WEBHOOK_SCOPE: &str = "line:webhook";
const WEBHOOK_IN_PROGRESS_LEASE_SECS: i64 = 60;
const WEBHOOK_COMPLETED_TTL_SECS: i64 = 86_400;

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
    #[serde(default)]
    pub rate_limited: usize,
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

        let ingested = match event.event_type.as_str() {
            "follow" => {
                ingest_line_follow_event(&state, &trace_id, webhook_event_id, customer_line_id)
                    .await?;
                continue;
            }
            "message" => {
                let Some(message) = event.message.as_ref() else {
                    continue;
                };
                match dispatch_line_message_event(
                    &state,
                    &trace_id,
                    webhook_event_id,
                    customer_line_id,
                    message,
                    event.reply_token.as_deref(),
                )
                .await?
                {
                    Some(res) => res,
                    None => continue,
                }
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
            IngestedEvent::RateLimited => {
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

    state
        .webhook_rate_limiter
        .check_and_record_customer(customer_line_id)
        .await
        .map_err(|err| err.into_webhook_api_error(&trace_id))?;

    let event_id = resolve_sim_id(req.event_id.as_deref(), "sim");

    match ingest_line_text_event(
        &state,
        &trace_id,
        &event_id,
        customer_line_id,
        text,
        None,
        false,
    )
    .await?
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
        IngestedEvent::RateLimited => Err(RateLimitError::Limited {
            retry_after_secs: 60,
        }
        .into_webhook_api_error(&trace_id)),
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

    state
        .webhook_rate_limiter
        .check_and_record_customer(customer_line_id)
        .await
        .map_err(|err| err.into_webhook_api_error(&trace_id))?;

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
            apply_rate_limit: false,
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
        IngestedEvent::RateLimited => Err(RateLimitError::Limited {
            retry_after_secs: 60,
        }
        .into_webhook_api_error(&trace_id)),
    }
}

struct ImageEventInput<'a> {
    event_id: &'a str,
    customer_line_id: &'a str,
    message_id: &'a str,
    reply_token: Option<&'a str>,
    inline_content: Option<DownloadedLineContent>,
    apply_rate_limit: bool,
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
    RateLimited,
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

fn trim_non_empty(raw: Option<&str>) -> Option<&str> {
    raw.map(str::trim).filter(|s| !s.is_empty())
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
                &ImageEventInput {
                    event_id: webhook_event_id,
                    customer_line_id,
                    message_id,
                    reply_token,
                    inline_content: None,
                    apply_rate_limit: true,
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
) -> Result<(), ApiError> {
    let fingerprint = sha256_hex(format!("{event_id}:{customer_line_id}:follow").as_bytes());
    let _ = run_webhook_idempotent(
        state,
        trace_id,
        event_id,
        &fingerprint,
        None,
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
                .map_err(|err| ApiError::from(err).with_trace_id(trace_id))?;

            Ok((
                IngestedEvent::Processed {
                    workflow_id: String::new(),
                    attachment_id: None,
                },
                json!({ "followed": true }),
            ))
        },
    )
    .await?;
    Ok(())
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
    run_webhook_idempotent(
        state,
        trace_id,
        input.event_id,
        &fingerprint,
        input.apply_rate_limit.then_some(input.customer_line_id),
        input.apply_rate_limit,
        || process_acquired_image_event(state, trace_id, input),
    )
    .await
}

async fn process_acquired_image_event(
    state: &AppState,
    trace_id: &str,
    input: &ImageEventInput<'_>,
) -> Result<(IngestedEvent, serde_json::Value), ApiError> {
    // Offload LINE media download and storage to the durable Temporal worker activity
    // so webhook ingress responds immediately without risking LINE retry timeouts.
    if input.inline_content.is_none() && state.workflow_dispatcher.supports_async_image_ingestion()
    {
        process_async_image_event(state, trace_id, input).await
    } else {
        process_sync_image_event(state, trace_id, input).await
    }
}

async fn process_async_image_event(
    state: &AppState,
    trace_id: &str,
    input: &ImageEventInput<'_>,
) -> Result<(IngestedEvent, serde_json::Value), ApiError> {
    let session_guard = state
        .session_lock
        .acquire(input.customer_line_id)
        .await
        .map_err(|err| ApiError::from(err).with_trace_id(trace_id))?;

    let workflow_id = crate::session_router::resolve_workflow_id(state, input.customer_line_id, "")
        .await
        .map_err(|err| ApiError::from(err).with_trace_id(trace_id))?;

    let dispatched_workflow_id = state
        .workflow_dispatcher
        .dispatch_line_image_message(
            &workflow_id,
            input.event_id,
            input.customer_line_id,
            input.message_id,
            input.reply_token,
        )
        .await
        .map_err(|err| ApiError::from(err).with_trace_id(trace_id))?;
    session_guard.release().await;

    let replay_body = json!({ "workflow_id": dispatched_workflow_id });
    Ok((
        IngestedEvent::Processed {
            workflow_id: dispatched_workflow_id,
            attachment_id: None,
        },
        replay_body,
    ))
}

async fn process_sync_image_event(
    state: &AppState,
    trace_id: &str,
    input: &ImageEventInput<'_>,
) -> Result<(IngestedEvent, serde_json::Value), ApiError> {
    // Download media before acquiring the DB advisory lock so external HTTP I/O
    // never holds a PostgreSQL transaction open.
    let downloaded = match input.inline_content.clone() {
        Some(inline) => inline,
        None => state
            .line_content_fetcher
            .fetch_message_content(input.message_id)
            .await
            .map_err(|err| ApiError::from(err).with_trace_id(trace_id))?,
    };

    let session_guard = state
        .session_lock
        .acquire(input.customer_line_id)
        .await
        .map_err(|err| ApiError::from(err).with_trace_id(trace_id))?;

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

    let ingestion = AttachmentIngestionService::new(
        Arc::clone(&state.attachments),
        Arc::clone(&state.attachment_storage),
        Arc::clone(&state.audit_logs),
    );
    let attachment = ingestion
        .store_or_reuse_image(IngestImageCommand {
            trace_id,
            event_id: input.event_id,
            workflow_id: &workflow_id,
            case_id,
            customer_line_id: input.customer_line_id,
            message_id: input.message_id,
            downloaded,
        })
        .await
        .map_err(|err| ApiError::from(err).with_trace_id(trace_id))?;

    let summary_text = format_image_evidence_summary(&attachment);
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
    session_guard.release().await;

    let replay_body = json!({
        "workflow_id": dispatched_workflow_id,
        "attachment_id": attachment.id,
    });
    Ok((
        IngestedEvent::Processed {
            workflow_id: dispatched_workflow_id,
            attachment_id: Some(attachment.id),
        },
        replay_body,
    ))
}

async fn ingest_line_text_event(
    state: &AppState,
    trace_id: &str,
    event_id: &str,
    customer_line_id: &str,
    text: &str,
    reply_token: Option<&str>,
    apply_rate_limit: bool,
) -> Result<IngestedEvent, ApiError> {
    let fingerprint = sha256_hex(format!("{event_id}:{customer_line_id}:{text}").as_bytes());
    run_webhook_idempotent(
        state,
        trace_id,
        event_id,
        &fingerprint,
        apply_rate_limit.then_some(customer_line_id),
        apply_rate_limit,
        || async {
            let session_guard = state
                .session_lock
                .acquire(customer_line_id)
                .await
                .map_err(|err| ApiError::from(err).with_trace_id(trace_id))?;

            let workflow_id =
                crate::session_router::resolve_workflow_id(state, customer_line_id, text)
                    .await
                    .map_err(|err| ApiError::from(err).with_trace_id(trace_id))?;

            let dispatched_workflow_id = state
                .workflow_dispatcher
                .dispatch_line_message(&workflow_id, event_id, customer_line_id, text, reply_token)
                .await
                .map_err(|err| ApiError::from(err).with_trace_id(trace_id))?;
            session_guard.release().await;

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

async fn run_webhook_idempotent<F, Fut>(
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
                return Ok(IngestedEvent::RateLimited);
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
            WEBHOOK_IN_PROGRESS_LEASE_SECS,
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
            WEBHOOK_COMPLETED_TTL_SECS,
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
