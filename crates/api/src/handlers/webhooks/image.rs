//! LINE image evidence ingestion (async worker offload and synchronous fallback).

use std::sync::Arc;

use domain::DownloadedLineContent;
use infrastructure::{
    AttachmentIngestionService, IngestImageCommand, format_image_evidence_summary, sha256_hex,
};
use serde_json::json;

use crate::{error::ApiError, state::AppState};

use super::{IngestedEvent, idempotency::run_webhook_idempotent};

pub(super) struct ImageEventInput<'a> {
    pub(super) event_id: &'a str,
    pub(super) customer_line_id: &'a str,
    pub(super) message_id: &'a str,
    pub(super) reply_token: Option<&'a str>,
    pub(super) inline_content: Option<DownloadedLineContent>,
    pub(super) apply_rate_limit: bool,
}

pub(super) async fn ingest_line_image_event(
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
