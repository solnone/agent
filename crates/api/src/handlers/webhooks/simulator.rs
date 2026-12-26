//! Local development LINE simulator endpoints for text and image uploads.

use axum::{Json, extract::State};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
use domain::DownloadedLineContent;
use uuid::Uuid;

use crate::{error::ApiError, middleware::TraceId, rate_limiters::RateLimitError, state::AppState};

use super::{
    IngestedEvent, LineSimulatorImageRequest, LineSimulatorImageResponse, LineSimulatorRequest,
    LineSimulatorResponse,
    idempotency::default_workflow_id,
    image::{ImageEventInput, ingest_line_image_event},
    line::ingest_line_text_event,
};

fn resolve_sim_id(provided: Option<&str>, prefix: &str) -> String {
    provided
        .map(str::trim)
        .filter(|id| !id.is_empty())
        .map_or_else(|| format!("{prefix}-{}", Uuid::new_v4()), str::to_owned)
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
