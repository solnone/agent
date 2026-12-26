//! Role 2 Temporal Activities bridging `RefundWorkflow` to Role 1 (`agent`) and Role 3 (`domain`/`infrastructure`).

mod errors;
mod evaluation;
mod payment;

use std::{sync::Arc, time::Duration};

use agent::{AgentAnalysisProgress, AgentProgressCallback, RefundAgent};
use chrono::Utc;
use domain::{
    ActorType, ApprovalTaskRepository, AttachmentStorage, AuditLogRepository,
    CaseAttachmentRepository, DomainError, LineContentFetcher, LineNotifier, NewAuditLog,
    NewNotificationOutbox, NotificationChannel, NotificationOutboxRepository, OrderRepository,
    PaymentGateway, RefundCase, RefundCaseRepository, RefundPolicyConfig,
    RefundSettlementRepository, RefundTransactionRepository,
};
use infrastructure::{
    AttachmentIngestionService, DeliveryAttemptResult, IngestImageCommand,
    NotificationOutboxConfig, NotificationOutboxService, format_image_evidence_summary,
};
use temporalio_macros::activities;
use temporalio_sdk::activities::{ActivityContext, ActivityError};
use tracing::{Instrument as _, info_span, warn};
use uuid::Uuid;

use crate::types::{
    AnalyzeMessageInput, AnalyzeMessageOutput, ApplyHumanDecisionInput, EscalateApprovalInput,
    EvaluateCaseInput, EvaluateCaseOutput, ExecuteRefundActivityInput, ExecuteRefundActivityOutput,
    IngestLineImageInput, IngestLineImageOutput, MarkCaseTerminalInput, NotifyCustomerInput,
    ReconcileCasePaymentInput, ReconcileRefundActivityInput, ReconcileRefundActivityOutput,
};

use errors::{map_agent_error, map_domain_error, non_retryable};

const LLM_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(15);

/// Dependency container implementing `Temporal` activities for refund orchestration.
#[derive(Clone)]
pub struct RefundActivities {
    pub agent: Arc<dyn RefundAgent>,
    pub orders: Arc<dyn OrderRepository>,
    pub cases: Arc<dyn RefundCaseRepository>,
    pub approvals: Arc<dyn ApprovalTaskRepository>,
    pub refund_txs: Arc<dyn RefundTransactionRepository>,
    pub settlement: Arc<dyn RefundSettlementRepository>,
    pub audit_logs: Arc<dyn AuditLogRepository>,
    pub attachments: Arc<dyn CaseAttachmentRepository>,
    pub attachment_storage: Arc<dyn AttachmentStorage>,
    pub line_content_fetcher: Arc<dyn LineContentFetcher>,
    pub payment_gateway: Arc<dyn PaymentGateway>,
    pub line_notifier: Arc<dyn LineNotifier>,
    pub notification_outbox: Arc<dyn NotificationOutboxRepository>,
    pub notification_config: NotificationOutboxConfig,
    pub policy: RefundPolicyConfig,
}

#[activities]
impl RefundActivities {
    /// Downloads, validates, stores, and audits a customer-uploaded `LINE` image evidence message.
    #[activity]
    pub async fn ingest_line_image_attachment(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: IngestLineImageInput,
    ) -> Result<IngestLineImageOutput, ActivityError> {
        let span = info_span!(
            "activity.ingest_line_image_attachment",
            workflow_id = %input.workflow_id,
            trace_id = %input.trace_id,
            case_id = ?input.case_id,
        );
        infrastructure::attach_parent_traceparent(&span, input.traceparent.as_deref());
        async move {
            let downloaded = match self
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
                Arc::clone(&self.attachments),
                Arc::clone(&self.attachment_storage),
                Arc::clone(&self.audit_logs),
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
                Err(DomainError::Validation(reason)) => {
                    Ok(IngestLineImageOutput::Rejected { reason })
                }
                Err(err) => Err(map_domain_error(err)),
            }
        }
        .instrument(span)
        .await
    }

    /// Invokes Role 1 (`RefundAgent`) to interpret customer intent with read-only tools.
    #[activity]
    pub async fn analyze_customer_message(
        self: Arc<Self>,
        ctx: ActivityContext,
        input: AnalyzeMessageInput,
    ) -> Result<AnalyzeMessageOutput, ActivityError> {
        let span = info_span!(
            "activity.analyze_customer_message",
            workflow_id = ?input.analysis_input.workflow_id,
            trace_id = %input.analysis_input.trace_id,
        );
        infrastructure::attach_parent_traceparent(&span, input.traceparent.as_deref());
        async move {
            if ctx.is_cancelled() {
                return Err(ActivityError::cancelled());
            }

            let (progress_tx, mut progress_rx) =
                tokio::sync::watch::channel(AgentAnalysisProgress {
                    stage: "starting".to_owned(),
                    turn: 0,
                });
            let on_progress: AgentProgressCallback = Arc::new(move |progress| {
                let _ = progress_tx.send(progress);
            });

            let initial_snapshot = progress_rx.borrow().clone();
            send_llm_heartbeat(&ctx, initial_snapshot, "initial").await;

            let analysis_fut = self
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
                            send_llm_heartbeat(&ctx, snapshot, "progress").await;
                        } else {
                            progress_open = false;
                        }
                    }
                    _ = ticker.tick() => {
                        let snapshot = progress_rx.borrow().clone();
                        send_llm_heartbeat(&ctx, snapshot, "periodic").await;
                    }
                }
            }
        }
        .instrument(span)
        .await
    }

    /// Runs deterministic eligibility & risk policy evaluation and persists case/approval records.
    #[activity]
    pub async fn evaluate_eligibility_and_prepare_case(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: EvaluateCaseInput,
    ) -> Result<EvaluateCaseOutput, ActivityError> {
        let span = info_span!(
            "activity.evaluate_eligibility_and_prepare_case",
            workflow_id = %input.workflow_id,
            trace_id = %input.trace_id,
            order_no = %input.order_no,
        );
        infrastructure::attach_parent_traceparent(&span, input.traceparent.as_deref());
        evaluation::run_evaluate_and_prepare(&self, &input)
            .instrument(span)
            .await
    }

    /// Escalates a pending human approval task and case when the SLA deadline elapses.
    #[activity]
    pub async fn escalate_approval_task(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: EscalateApprovalInput,
    ) -> Result<(), ActivityError> {
        let span = info_span!(
            "activity.escalate_approval_task",
            workflow_id = %input.workflow_id,
            trace_id = %input.trace_id,
            case_id = %input.case_id,
        );
        infrastructure::attach_parent_traceparent(&span, input.traceparent.as_deref());
        evaluation::run_escalate_approval(&self, &input)
            .instrument(span)
            .await
    }

    /// Persists a validated human decision on the task/case idempotently.
    #[activity]
    pub async fn apply_human_decision(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: ApplyHumanDecisionInput,
    ) -> Result<(), ActivityError> {
        let span = info_span!(
            "activity.apply_human_decision",
            workflow_id = %input.workflow_id,
            trace_id = %input.trace_id,
            case_id = %input.case_id,
            decision = input.decision.as_str(),
        );
        infrastructure::attach_parent_traceparent(&span, input.traceparent.as_deref());
        evaluation::run_apply_human_decision(&self, &input)
            .instrument(span)
            .await
    }

    /// Executes a two-phase payment refund; returns `TimeoutUnknown` instead of throwing so workflow reconciles first.
    #[activity]
    pub async fn execute_refund_payment(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: ExecuteRefundActivityInput,
    ) -> Result<ExecuteRefundActivityOutput, ActivityError> {
        let span = info_span!(
            "activity.execute_refund_payment",
            workflow_id = %input.workflow_id,
            trace_id = %input.trace_id,
            case_id = %input.case_id,
            order_no = %input.order_no,
        );
        infrastructure::attach_parent_traceparent(&span, input.traceparent.as_deref());
        payment::run_execute_refund_payment(&self, &input)
            .instrument(span)
            .await
    }

    /// Queries the payment gateway by `provider_idempotency_key` after an uncertain timeout.
    #[activity]
    pub async fn reconcile_refund_payment(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: ReconcileRefundActivityInput,
    ) -> Result<ReconcileRefundActivityOutput, ActivityError> {
        let span = info_span!(
            "activity.reconcile_refund_payment",
            workflow_id = %input.workflow_id,
            trace_id = %input.trace_id,
            case_id = %input.case_id,
            order_no = %input.order_no,
        );
        infrastructure::attach_parent_traceparent(&span, input.traceparent.as_deref());
        payment::run_reconcile_refund_payment(&self, &input)
            .instrument(span)
            .await
    }

    /// Reconciles the latest balance-holding transaction for a case after payment retries exhaust.
    #[activity]
    pub async fn reconcile_case_payment_on_exhaustion(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: ReconcileCasePaymentInput,
    ) -> Result<Option<ReconcileRefundActivityOutput>, ActivityError> {
        let span = info_span!(
            "activity.reconcile_case_payment_on_exhaustion",
            workflow_id = %input.workflow_id,
            trace_id = %input.trace_id,
            case_id = %input.case_id,
            order_no = %input.order_no,
        );
        infrastructure::attach_parent_traceparent(&span, input.traceparent.as_deref());
        payment::run_reconcile_case_payment_on_exhaustion(&self, &input)
            .instrument(span)
            .await
    }

    /// Sends a `LINE` reply (or falls back to push notification) to the customer.
    ///
    /// When `input.outbox` is present, routes through the persistent `notification_outbox`
    /// so failures are retained for asynchronous relay retry and delivery status tracking.
    #[activity]
    pub async fn notify_line_customer(
        self: Arc<Self>,
        ctx: ActivityContext,
        input: NotifyCustomerInput,
    ) -> Result<(), ActivityError> {
        let span = info_span!(
            "activity.notify_line_customer",
            workflow_id = ?input.outbox.as_ref().map(|m| m.workflow_id.as_str()),
            trace_id = ?input.outbox.as_ref().map(|m| m.trace_id.as_str()),
            case_id = ?input.outbox.as_ref().and_then(|m| m.case_id),
        );
        infrastructure::attach_parent_traceparent(&span, input.traceparent.as_deref());
        async move {
            let Some(meta) = input.outbox else {
                let info = ctx.info();
                let retry_key = infrastructure::line_retry_key_from_seed(&format!(
                    "ephemeral:{}:{}:{}",
                    info.workflow_id.as_deref().unwrap_or(""),
                    info.workflow_run_id.as_deref().unwrap_or(""),
                    info.activity_id
                ));
                return send_line_ephemeral(
                    self.line_notifier.as_ref(),
                    input.reply_token.as_deref(),
                    &input.customer_line_id,
                    &input.message,
                    &retry_key,
                )
                .await;
            };

            let outbox_service = NotificationOutboxService::new(
                Arc::clone(&self.notification_outbox),
                Arc::clone(&self.line_notifier),
                Arc::clone(&self.audit_logs),
                format!("temporal-notify-activity-{}", Uuid::now_v7()),
                self.notification_config,
            );
            let new_entry = NewNotificationOutbox {
                dedupe_key: meta.dedupe_key,
                case_id: meta.case_id,
                workflow_id: Some(meta.workflow_id),
                trace_id: meta.trace_id,
                channel: NotificationChannel::Line,
                event_kind: meta.event_kind,
                recipient_id: input.customer_line_id,
                message: input.message,
                max_attempts: self.notification_config.max_attempts,
                next_attempt_at: Utc::now(),
            };

            match outbox_service
                .enqueue_and_deliver_now(new_entry, input.reply_token.as_deref(), true)
                .await
                .map_err(map_domain_error)?
            {
                DeliveryAttemptResult::Sent(_)
                | DeliveryAttemptResult::AlreadySent(_)
                | DeliveryAttemptResult::Deferred(_) => Ok(()),
                DeliveryAttemptResult::FailedRetryable { error, .. } => {
                    // Row is already persisted in notification_outbox with exponential backoff
                    // (`next_attempt_at`); returning Ok prevents Temporal from immediately
                    // burning retry attempts against the already-persisted outbox row.
                    warn!(error = %error, "durable LINE notification failed transiently; left in notification_outbox for async relay");
                    Ok(())
                }
                DeliveryAttemptResult::DeadLettered { error, .. } => Err(non_retryable(format!(
                    "durable LINE notification dead-lettered: {error}"
                ))),
            }
        }
        .instrument(span)
        .await
    }

    /// Transitions a persisted `RefundCase` to a terminal state (`Expired`, `FailedManualReview`, etc.) idempotently.
    #[activity]
    pub async fn mark_case_terminal(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: MarkCaseTerminalInput,
    ) -> Result<(), ActivityError> {
        let span = info_span!(
            "activity.mark_case_terminal",
            trace_id = %input.trace_id,
            case_id = %input.case_id,
            target_status = input.target_status.as_str(),
        );
        infrastructure::attach_parent_traceparent(&span, input.traceparent.as_deref());
        async move {
            let case = load_case(&self.cases, input.case_id).await?;
            if case.status == input.target_status || case.status.is_terminal() {
                if case.status != input.target_status {
                    warn!(
                        case_id = %case.id,
                        from = %case.status,
                        to = %input.target_status,
                        "case already in terminal state; skipping transition"
                    );
                }
                if case.status.is_terminal() {
                    self.approvals
                        .expire_open_by_case_id(case.id)
                        .await
                        .map_err(map_domain_error)?;
                }
                return Ok(());
            }
            if !case.status.can_transition_to(input.target_status) {
                return Err(non_retryable(format!(
                    "cannot transition non-terminal case {} from {} to {}",
                    case.id, case.status, input.target_status
                )));
            }
            let updated = self
                .cases
                .update_status_optimistic(case.id, case.version, input.target_status, None)
                .await
                .map_err(map_domain_error)?;

            append_case_audit(
                &self.audit_logs,
                &input.trace_id,
                &updated,
                "CASE_MARKED_TERMINAL",
                serde_json::json!({
                    "target_status": input.target_status.as_str(),
                    "reason": input.reason,
                }),
            )
            .await;
            if input.target_status.is_terminal() {
                self.approvals
                    .expire_open_by_case_id(case.id)
                    .await
                    .map_err(map_domain_error)?;
            }
            Ok(())
        }
        .instrument(span)
        .await
    }
}

async fn send_line_ephemeral(
    line_notifier: &dyn LineNotifier,
    reply_token: Option<&str>,
    customer_line_id: &str,
    message: &str,
    retry_key: &str,
) -> Result<(), ActivityError> {
    if let Some(token) = reply_token {
        match line_notifier.reply_text(token, message).await {
            Ok(()) => return Ok(()),
            Err(err) => {
                warn!(error = %err, "LINE reply_token expired or failed; falling back to push_text");
            }
        }
    }
    line_notifier
        .push_text_with_retry_key(customer_line_id, message, Some(retry_key))
        .await
        .map_err(map_domain_error)
}

pub(super) async fn send_llm_heartbeat(
    ctx: &ActivityContext,
    snapshot: AgentAnalysisProgress,
    kind: &'static str,
) {
    if let Err(err) = ctx.record_heartbeat(snapshot).await {
        warn!(kind, error = %err, "failed to record LLM activity heartbeat");
    }
}

pub(super) async fn load_case(
    cases: &Arc<dyn RefundCaseRepository>,
    case_id: Uuid,
) -> Result<RefundCase, ActivityError> {
    cases
        .find_by_id(case_id)
        .await
        .map_err(map_domain_error)?
        .ok_or_else(|| non_retryable(format!("refund case {case_id} not found")))
}

pub(super) async fn append_case_audit(
    audit_logs: &Arc<dyn AuditLogRepository>,
    trace_id: &str,
    case: &RefundCase,
    action: &str,
    payload_json: serde_json::Value,
) {
    if let Err(err) = audit_logs
        .append(NewAuditLog {
            trace_id: trace_id.to_owned(),
            workflow_id: Some(case.workflow_id.clone()),
            entity_type: "refund_case".to_owned(),
            entity_id: case.id.to_string(),
            actor_type: ActorType::Workflow,
            actor_id: "temporal-refund-worker".to_owned(),
            action: action.to_owned(),
            payload_json,
        })
        .await
    {
        warn!(case_id = %case.id, action, error = %err, "failed to append workflow case audit log");
    }
}
