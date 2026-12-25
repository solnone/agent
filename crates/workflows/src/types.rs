//! Serializable workflow, signal, update, query, and activity DTOs for Role 2.

use agent::{AgentAnalysisInput, AgentAnalysisOutput};
use chrono::{DateTime, Utc};
pub use domain::RefundWorkflowTimings;
use domain::{
    ApprovalDecisionKind, Currency, EligibilityOutcome, Money, NotificationEventKind,
    RefundCaseStatus,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Initial payload passed when starting a `RefundWorkflow`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefundWorkflowInput {
    pub customer_line_id: String,
    pub trace_id: String,
    #[serde(default)]
    pub timings: RefundWorkflowTimings,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub traceparent: Option<String>,
}

/// Temporal signal sent whenever the customer posts a LINE message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomerMessageSignal {
    pub event_id: String,
    pub text: String,
    pub reply_token: Option<String>,
    #[serde(default)]
    pub image_message_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub traceparent: Option<String>,
}

/// Temporal update payload sent when a human reviewer submits a decision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HumanDecisionUpdate {
    pub task_id: Uuid,
    pub actor_id: Uuid,
    pub decision: ApprovalDecisionKind,
    pub note: Option<String>,
    /// Correlation trace ID propagated from the approving HTTP request.
    #[serde(default)]
    pub trace_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub traceparent: Option<String>,
}

/// Synchronous acknowledgment returned to the caller of `submit_human_decision`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HumanDecisionAck {
    pub accepted: bool,
    pub workflow_phase: RefundCaseStatus,
    pub message: String,
}

/// Read-only point-in-time status returned by `#[query] get_status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkflowStatusSnapshot {
    pub workflow_id: String,
    pub customer_line_id: String,
    pub phase: RefundCaseStatus,
    pub case_id: Option<Uuid>,
    pub approval_task_id: Option<Uuid>,
    pub order_no: Option<String>,
    pub requested_amount_minor: Option<i64>,
    pub currency: Option<Currency>,
    pub sla_escalated: bool,
    pub clarification_turns: u32,
    pub reconcile_attempts: u32,
    #[serde(default)]
    pub pending_message_count: usize,
    pub last_message: Option<String>,
}

/// Final result returned when `RefundWorkflow` reaches a terminal state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefundWorkflowOutput {
    pub final_status: RefundCaseStatus,
    pub case_id: Option<Uuid>,
    pub order_no: Option<String>,
    pub provider_tx_id: Option<String>,
    pub summary: String,
}

/// Input for `RefundActivities::ingest_line_image_attachment`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IngestLineImageInput {
    pub trace_id: String,
    pub event_id: String,
    pub workflow_id: String,
    pub case_id: Option<Uuid>,
    pub customer_line_id: String,
    pub message_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub traceparent: Option<String>,
}

/// Outcome of asynchronously downloading, validating, and persisting a LINE image attachment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum IngestLineImageOutput {
    /// Image passed validation and was persisted (or reused idempotently).
    Stored {
        attachment_id: Uuid,
        summary_text: String,
    },
    /// Image failed deterministic validation (MIME, magic bytes, or size limit).
    Rejected { reason: String },
}

/// Input for `RefundActivities::analyze_customer_message`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalyzeMessageInput {
    pub analysis_input: AgentAnalysisInput,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub traceparent: Option<String>,
}

/// Output from `RefundActivities::analyze_customer_message`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalyzeMessageOutput {
    pub output: AgentAnalysisOutput,
}

/// Input for `RefundActivities::evaluate_eligibility_and_prepare_case`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvaluateCaseInput {
    pub workflow_id: String,
    pub run_id: String,
    pub trace_id: String,
    pub customer_line_id: String,
    pub existing_case_id: Option<Uuid>,
    pub order_no: String,
    pub requested_minor: Option<i64>,
    pub reason: String,
    pub customer_summary: String,
    pub approval_sla_secs: u64,
    /// Deterministic workflow timestamp captured when scheduling evaluation.
    #[serde(default)]
    pub evaluated_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub traceparent: Option<String>,
}

/// Output from `RefundActivities::evaluate_eligibility_and_prepare_case`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvaluateCaseOutput {
    pub case_id: Uuid,
    pub order_no: String,
    pub requested_amount: Money,
    pub eligibility: EligibilityOutcome,
    pub approval_task_id: Option<Uuid>,
    pub customer_message: String,
}

/// Input for `RefundActivities::escalate_approval_task`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EscalateApprovalInput {
    pub workflow_id: String,
    pub trace_id: String,
    pub case_id: Uuid,
    pub approval_task_id: Uuid,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub traceparent: Option<String>,
}

/// Input for `RefundActivities::apply_human_decision`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplyHumanDecisionInput {
    pub workflow_id: String,
    pub trace_id: String,
    pub case_id: Uuid,
    pub approval_task_id: Uuid,
    pub actor_id: Uuid,
    pub decision: ApprovalDecisionKind,
    pub note: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub traceparent: Option<String>,
}

/// Input for `RefundActivities::execute_refund_payment`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecuteRefundActivityInput {
    pub workflow_id: String,
    pub trace_id: String,
    pub case_id: Uuid,
    pub order_no: String,
    pub amount: Money,
    pub reason: String,
    pub provider_idempotency_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub traceparent: Option<String>,
}

/// Structured outcome of payment execution; distinguishes timeouts requiring reconciliation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExecuteRefundActivityOutput {
    /// Gateway confirmed immediate refund completion.
    Succeeded {
        tx_id: Uuid,
        provider_tx_id: String,
        settled_at: DateTime<Utc>,
    },
    /// Gateway timed out or connection dropped; outcome unknown and MUST be reconciled.
    TimeoutUnknown {
        tx_id: Uuid,
        provider_idempotency_key: String,
    },
    /// Gateway permanently rejected the refund.
    HardDeclined { tx_id: Uuid, reason: String },
}

/// Input for `RefundActivities::reconcile_refund_payment`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconcileRefundActivityInput {
    pub workflow_id: String,
    pub trace_id: String,
    pub case_id: Uuid,
    pub order_no: String,
    pub tx_id: Uuid,
    /// Marks `NotFound` transactions `Failed` and moves the case to `FailedManualReview`
    /// on the final workflow payment attempt so reserved balance is released cleanly.
    #[serde(default)]
    pub fail_on_not_found: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub traceparent: Option<String>,
}

/// Input for `RefundActivities::reconcile_case_payment_on_exhaustion`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconcileCasePaymentInput {
    pub workflow_id: String,
    pub trace_id: String,
    pub case_id: Uuid,
    pub order_no: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub traceparent: Option<String>,
}

/// Outcome from querying the payment gateway by `provider_idempotency_key`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReconcileRefundActivityOutput {
    /// Gateway already committed the refund; ledger finalized without retrying.
    ConfirmedSucceeded { provider_tx_id: String },
    /// Gateway has no record of the timed-out attempt; safe to retry with same key.
    NotFoundSafeToRetry,
    /// Gateway confirmed permanent failure; manual review required.
    ConfirmedFailed { reason: String },
}

/// Durable outbox metadata attached to milestone notifications for idempotent persistence and retry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotifyOutboxMeta {
    pub dedupe_key: String,
    pub case_id: Option<Uuid>,
    pub workflow_id: String,
    pub trace_id: String,
    pub event_kind: NotificationEventKind,
}

/// Input for `RefundActivities::notify_line_customer`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotifyCustomerInput {
    pub customer_line_id: String,
    pub reply_token: Option<String>,
    pub message: String,
    #[serde(default)]
    pub outbox: Option<NotifyOutboxMeta>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub traceparent: Option<String>,
}

/// Input for `RefundActivities::mark_case_terminal`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MarkCaseTerminalInput {
    pub trace_id: String,
    pub case_id: Uuid,
    pub target_status: RefundCaseStatus,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub traceparent: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn workflow_timings_defaults_escalated_timeout_when_omitted_in_json() {
        let legacy_json = r#"{
            "clarification_timeout_secs": 100,
            "approval_sla_secs": 200,
            "reconcile_backoff_secs": 5,
            "max_clarification_turns": 3,
            "max_payment_attempts": 2
        }"#;
        let parsed: RefundWorkflowTimings = serde_json::from_str(legacy_json).unwrap();
        assert_eq!(parsed.escalated_approval_timeout_secs, 86_400);
        assert_eq!(parsed.max_request_info_rounds, 5);
        assert_eq!(parsed.approval_sla_secs, 200);
    }

    #[test]
    fn human_decision_update_defaults_trace_id_for_legacy_json() {
        let task_id = Uuid::new_v4();
        let actor_id = Uuid::new_v4();
        let legacy = serde_json::json!({
            "task_id": task_id,
            "actor_id": actor_id,
            "decision": "APPROVE",
            "note": "legacy"
        });
        let decoded: HumanDecisionUpdate = serde_json::from_value(legacy).unwrap();
        assert_eq!(decoded.trace_id, None);
        assert_eq!(decoded.task_id, task_id);

        let with_trace = serde_json::json!({
            "task_id": task_id,
            "actor_id": actor_id,
            "decision": "APPROVE",
            "note": "traced",
            "trace_id": "req-approval-trace-42"
        });
        let decoded_traced: HumanDecisionUpdate = serde_json::from_value(with_trace).unwrap();
        assert_eq!(
            decoded_traced.trace_id.as_deref(),
            Some("req-approval-trace-42")
        );
    }
}
