//! Customer image ingestion and LLM intent analysis activity implementations.

use std::{sync::Arc, time::Duration};

use agent::{AgentAnalysisProgress, AgentProgressCallback};
use domain::DomainError;
use infrastructure::{
    AttachmentIngestionService, IngestImageCommand, format_image_evidence_summary,
};
use temporalio_sdk::activities::{ActivityContext, ActivityError};
use tracing::warn;

use crate::types::{
    AnalyzeMessageInput, AnalyzeMessageOutput, IngestLineImageInput, IngestLineImageOutput,
};

use super::{
    RefundActivities,
    errors::{map_agent_error, map_domain_error},
};

const LLM_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(15);

pub(super) async fn run_ingest_line_image(
    activities: &RefundActivities,
    input: IngestLineImageInput,
) -> Result<IngestLineImageOutput, ActivityError> {
    let downloaded = match activities
        .line_content_fetcher
        .fetch_message_content(&input.message_id)
        .await
    {
        Ok(content) => content,
        Err(DomainError::Validation(reason)) => {
            return Ok(IngestLineImageOutput::Rejected { reason });
        }
        Err(err) => return Err(map_domain_error(err)),
    };

    let ingestion = AttachmentIngestionService::new(
        Arc::clone(&activities.attachments),
        Arc::clone(&activities.attachment_storage),
        Arc::clone(&activities.audit_logs),
    );
    match ingestion
        .store_or_reuse_image(IngestImageCommand {
            trace_id: &input.trace_id,
            event_id: &input.event_id,
            workflow_id: &input.workflow_id,
            case_id: input.case_id,
            customer_line_id: &input.customer_line_id,
            message_id: &input.message_id,
            downloaded,
        })
        .await
    {
        Ok(attachment) => Ok(IngestLineImageOutput::Stored {
            attachment_id: attachment.id,
            summary_text: format_image_evidence_summary(&attachment),
        }),
        Err(DomainError::Validation(reason)) => Ok(IngestLineImageOutput::Rejected { reason }),
        Err(err) => Err(map_domain_error(err)),
    }
}

pub(super) async fn run_analyze_customer_message(
    activities: &RefundActivities,
    ctx: &ActivityContext,
    input: AnalyzeMessageInput,
) -> Result<AnalyzeMessageOutput, ActivityError> {
    if ctx.is_cancelled() {
        return Err(ActivityError::cancelled());
    }

    let (progress_tx, mut progress_rx) = tokio::sync::watch::channel(AgentAnalysisProgress {
        stage: "starting".to_owned(),
        turn: 0,
    });
    let on_progress: AgentProgressCallback = Arc::new(move |progress| {
        let _ = progress_tx.send(progress);
    });

    let initial_snapshot = progress_rx.borrow().clone();
    send_llm_heartbeat(ctx, initial_snapshot, "initial").await;

    let analysis_fut = activities
        .agent
        .analyze_with_progress(input.analysis_input, Some(on_progress));
    tokio::pin!(analysis_fut);

    let mut ticker = tokio::time::interval(LLM_HEARTBEAT_INTERVAL);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    ticker.tick().await;

    let mut progress_open = true;
    loop {
        tokio::select! {
            biased;
            () = ctx.cancelled() => {
                warn!("analyze_customer_message activity cancelled by Temporal");
                return Err(ActivityError::cancelled());
            }
            res = &mut analysis_fut => {
                let output = res.map_err(map_agent_error)?;
                return Ok(AnalyzeMessageOutput { output });
            }
            changed = progress_rx.changed(), if progress_open => {
                if changed.is_ok() {
                    let snapshot = progress_rx.borrow_and_update().clone();
                    send_llm_heartbeat(ctx, snapshot, "progress").await;
                } else {
                    progress_open = false;
                }
            }
            _ = ticker.tick() => {
                let snapshot = progress_rx.borrow().clone();
                send_llm_heartbeat(ctx, snapshot, "periodic").await;
            }
        }
    }
}

async fn send_llm_heartbeat(
    ctx: &ActivityContext,
    snapshot: AgentAnalysisProgress,
    kind: &'static str,
) {
    if let Err(err) = ctx.record_heartbeat(snapshot).await {
        warn!(kind, error = %err, "failed to record LLM activity heartbeat");
    }
}
