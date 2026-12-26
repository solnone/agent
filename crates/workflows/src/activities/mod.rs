//! Role 2 Temporal Activities bridging `RefundWorkflow` to Role 1 (`agent`) and Role 3 (`domain`/`infrastructure`).

mod approval;
mod errors;
mod evaluation;
mod intake;
mod lifecycle;
mod payment;

use std::{future::Future, sync::Arc};

use agent::RefundAgent;
use domain::{
    ActorType, ApprovalTaskRepository, AttachmentStorage, AuditLogRepository,
    CaseAttachmentRepository, LineContentFetcher, LineNotifier, NewAuditLog,
    NotificationOutboxRepository, OrderRepository, PaymentGateway, RefundCase,
    RefundCaseRepository, RefundPolicyConfig, RefundSettlementRepository,
    RefundTransactionRepository,
};
use infrastructure::NotificationOutboxConfig;
use temporalio_macros::activities;
use temporalio_sdk::activities::{ActivityContext, ActivityError};
use tracing::{Instrument as _, Span, info_span, warn};
use uuid::Uuid;

use crate::types::{
    AnalyzeMessageInput, AnalyzeMessageOutput, ApplyHumanDecisionInput, EscalateApprovalInput,
    EvaluateCaseInput, EvaluateCaseOutput, ExecuteRefundActivityInput, ExecuteRefundActivityOutput,
    IngestLineImageInput, IngestLineImageOutput, MarkCaseTerminalInput, NotifyCustomerInput,
    ReconcileCasePaymentInput, ReconcileRefundActivityInput, ReconcileRefundActivityOutput,
};

use errors::{map_domain_error, non_retryable};

pub(super) const WORKFLOW_ACTOR_ID: &str = "temporal-refund-worker";

fn instrument_traced<F: Future>(
    span: Span,
    traceparent: Option<&str>,
    fut: F,
) -> tracing::instrument::Instrumented<F> {
    infrastructure::attach_parent_traceparent(&span, traceparent);
    fut.instrument(span)
}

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

impl RefundActivities {
    pub(super) fn attachment_ingestion_service(
        &self,
    ) -> infrastructure::AttachmentIngestionService {
        infrastructure::AttachmentIngestionService::new(
            Arc::clone(&self.attachments),
            Arc::clone(&self.attachment_storage),
            Arc::clone(&self.audit_logs),
        )
    }

    pub(super) fn refund_execution_service(&self) -> infrastructure::RefundExecutionService {
        infrastructure::RefundExecutionService::new(
            Arc::clone(&self.orders),
            Arc::clone(&self.cases),
            Arc::clone(&self.refund_txs),
            Arc::clone(&self.settlement),
            Arc::clone(&self.audit_logs),
            Arc::clone(&self.payment_gateway),
        )
        .with_notification_max_attempts(self.notification_config.max_attempts)
    }

    pub(super) fn notification_outbox_service(
        &self,
        worker_id: String,
    ) -> infrastructure::NotificationOutboxService {
        infrastructure::NotificationOutboxService::new(
            Arc::clone(&self.notification_outbox),
            Arc::clone(&self.line_notifier),
            Arc::clone(&self.audit_logs),
            worker_id,
            self.notification_config,
        )
    }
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
        let tp = input.traceparent.as_deref();
        instrument_traced(span, tp, intake::run_ingest_line_image(&self, &input)).await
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
        intake::run_analyze_customer_message(&self, &ctx, input)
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
        instrument_traced(
            span,
            input.traceparent.as_deref(),
            evaluation::run_evaluate_and_prepare(&self, &input),
        )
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
        instrument_traced(
            span,
            input.traceparent.as_deref(),
            approval::run_escalate_approval(&self, &input),
        )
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
        instrument_traced(
            span,
            input.traceparent.as_deref(),
            approval::run_apply_human_decision(&self, &input),
        )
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
        instrument_traced(
            span,
            input.traceparent.as_deref(),
            payment::run_execute_refund_payment(&self, &input),
        )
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
        instrument_traced(
            span,
            input.traceparent.as_deref(),
            payment::run_reconcile_refund_payment(&self, &input),
        )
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
        instrument_traced(
            span,
            input.traceparent.as_deref(),
            payment::run_reconcile_case_payment_on_exhaustion(&self, &input),
        )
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
        lifecycle::run_notify_line_customer(&self, &ctx, input)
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
        instrument_traced(
            span,
            input.traceparent.as_deref(),
            lifecycle::run_mark_case_terminal(&self, &input),
        )
        .await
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

pub(super) async fn transition_case_status(
    cases: &Arc<dyn RefundCaseRepository>,
    case: &RefundCase,
    target: domain::RefundCaseStatus,
    risk_level: Option<domain::RiskLevel>,
) -> Result<RefundCase, ActivityError> {
    cases
        .update_status_optimistic(case.id, case.version, target, risk_level)
        .await
        .map_err(map_domain_error)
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
            actor_id: WORKFLOW_ACTOR_ID.to_owned(),
            action: action.to_owned(),
            payload_json,
        })
        .await
    {
        warn!(case_id = %case.id, action, error = %err, "failed to append workflow case audit log");
    }
}
