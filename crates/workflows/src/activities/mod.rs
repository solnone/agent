//! Role 2 Temporal Activities bridging `RefundWorkflow` to Role 1 (`agent`) and Role 3 (`domain`/`infrastructure`).

mod errors;
mod evaluation;
mod payment;

use std::sync::Arc;

use agent::RefundAgent;
use domain::{
    ActorType, ApprovalTaskRepository, AuditLogRepository, LineNotifier, NewAuditLog, Order,
    OrderRepository, PaymentGateway, RefundCase, RefundCaseRepository, RefundCaseStatus,
    RefundPolicyConfig, RefundTransactionRepository,
};
use temporalio_macros::activities;
use temporalio_sdk::activities::{ActivityContext, ActivityError};
use tracing::warn;
use uuid::Uuid;

use crate::types::{
    AnalyzeMessageInput, AnalyzeMessageOutput, ApplyHumanDecisionInput, EscalateApprovalInput,
    EvaluateCaseInput, EvaluateCaseOutput, ExecuteRefundActivityInput, ExecuteRefundActivityOutput,
    MarkCaseTerminalInput, NotifyCustomerInput, ReconcileRefundActivityInput,
    ReconcileRefundActivityOutput,
};

use errors::{map_agent_error, map_domain_error, non_retryable};

/// Dependency container implementing `Temporal` activities for refund orchestration.
#[derive(Clone)]
pub struct RefundActivities {
    pub agent: Arc<dyn RefundAgent>,
    pub orders: Arc<dyn OrderRepository>,
    pub cases: Arc<dyn RefundCaseRepository>,
    pub approvals: Arc<dyn ApprovalTaskRepository>,
    pub refund_txs: Arc<dyn RefundTransactionRepository>,
    pub audit_logs: Arc<dyn AuditLogRepository>,
    pub payment_gateway: Arc<dyn PaymentGateway>,
    pub line_notifier: Arc<dyn LineNotifier>,
    pub policy: RefundPolicyConfig,
}

#[activities]
impl RefundActivities {
    /// Invokes Role 1 (`RefundAgent`) to interpret customer intent with read-only tools.
    #[activity]
    pub async fn analyze_customer_message(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: AnalyzeMessageInput,
    ) -> Result<AnalyzeMessageOutput, ActivityError> {
        let output = self
            .agent
            .analyze(input.analysis_input)
            .await
            .map_err(map_agent_error)?;
        Ok(AnalyzeMessageOutput { output })
    }

    /// Runs deterministic eligibility & risk policy evaluation and persists case/approval records.
    #[activity]
    pub async fn evaluate_eligibility_and_prepare_case(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: EvaluateCaseInput,
    ) -> Result<EvaluateCaseOutput, ActivityError> {
        evaluation::run_evaluate_and_prepare(&self, &input).await
    }

    /// Escalates a pending human approval task and case when the SLA deadline elapses.
    #[activity]
    pub async fn escalate_approval_task(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: EscalateApprovalInput,
    ) -> Result<(), ActivityError> {
        evaluation::run_escalate_approval(&self, &input).await
    }

    /// Persists a validated human decision on the task/case idempotently.
    #[activity]
    pub async fn apply_human_decision(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: ApplyHumanDecisionInput,
    ) -> Result<(), ActivityError> {
        evaluation::run_apply_human_decision(&self, &input).await
    }

    /// Executes a two-phase payment refund; returns `TimeoutUnknown` instead of throwing so workflow reconciles first.
    #[activity]
    pub async fn execute_refund_payment(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: ExecuteRefundActivityInput,
    ) -> Result<ExecuteRefundActivityOutput, ActivityError> {
        payment::run_execute_refund_payment(&self, &input).await
    }

    /// Queries the payment gateway by `provider_idempotency_key` after an uncertain timeout.
    #[activity]
    pub async fn reconcile_refund_payment(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: ReconcileRefundActivityInput,
    ) -> Result<ReconcileRefundActivityOutput, ActivityError> {
        payment::run_reconcile_refund_payment(&self, &input).await
    }

    /// Sends a `LINE` reply (or falls back to push notification) to the customer.
    #[activity]
    pub async fn notify_line_customer(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: NotifyCustomerInput,
    ) -> Result<(), ActivityError> {
        if let Some(token) = input.reply_token.as_deref() {
            match self.line_notifier.reply_text(token, &input.message).await {
                Ok(()) => return Ok(()),
                Err(err) => {
                    warn!(error = %err, "LINE reply_token expired or failed; falling back to push_text");
                }
            }
        }
        self.line_notifier
            .push_text(&input.customer_line_id, &input.message)
            .await
            .map_err(map_domain_error)
    }

    /// Transitions a persisted `RefundCase` to a terminal state (`Expired`, `FailedManualReview`, etc.) idempotently.
    #[activity]
    pub async fn mark_case_terminal(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: MarkCaseTerminalInput,
    ) -> Result<(), ActivityError> {
        let case = load_case(&self.cases, input.case_id).await?;
        if case.status == input.target_status {
            return Ok(());
        }
        if !case.status.can_transition_to(input.target_status) {
            warn!(
                case_id = %case.id,
                from = %case.status,
                to = %input.target_status,
                "skipping disallowed terminal case transition"
            );
            return Ok(());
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
        Ok(())
    }
}

pub(super) async fn load_order_by_no(
    orders: &Arc<dyn OrderRepository>,
    order_no: &str,
) -> Result<Order, ActivityError> {
    orders
        .find_by_order_no(order_no)
        .await
        .map_err(map_domain_error)?
        .ok_or_else(|| non_retryable(format!("order '{order_no}' not found")))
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

pub(super) async fn transition_case_if_allowed(
    cases: &Arc<dyn RefundCaseRepository>,
    case: &RefundCase,
    next: RefundCaseStatus,
) -> Result<(), ActivityError> {
    if case.status == next {
        return Ok(());
    }
    if case.status.can_transition_to(next) {
        cases
            .update_status_optimistic(case.id, case.version, next, None)
            .await
            .map_err(map_domain_error)?;
    } else {
        warn!(
            case_id = %case.id,
            from = %case.status,
            to = %next,
            "skipping disallowed refund case state transition"
        );
    }
    Ok(())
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
