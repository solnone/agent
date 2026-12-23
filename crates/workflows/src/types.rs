//! Serializable workflow, signal, update, query, and activity DTOs for Role 2.

use agent::{AgentAnalysisInput, AgentAnalysisOutput};
use chrono::{DateTime, Utc};
use domain::{
    ApprovalDecisionKind, Currency, EligibilityOutcome, Money, NotificationEventKind,
    RefundCaseStatus,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

const fn default_escalated_approval_timeout_secs() -> u64 {
    86_400
}

const fn default_max_request_info_rounds() -> u32 {
    5
}

/// Configurable durable workflow timers and retry bounds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefundWorkflowTimings {
    /// How long to wait for customer follow-up clarification before expiring.
    pub clarification_timeout_secs: u64,
    /// SLA window before a pending human approval task is escalated.
    pub approval_sla_secs: u64,
    /// Final timeout window after SLA escalation before moving to manual review.
    #[serde(default = "default_escalated_approval_timeout_secs")]
    pub escalated_approval_timeout_secs: u64,
    /// Backoff before querying payment gateway reconciliation after a timeout.
    pub reconcile_backoff_secs: u64,
    /// Maximum conversational clarification turns before expiring.
    pub max_clarification_turns: u32,
    /// Maximum times a human reviewer may send a case back for `REQUEST_INFO`.
    #[serde(default = "default_max_request_info_rounds")]
    pub max_request_info_rounds: u32,
    /// Maximum payment execution / reconciliation cycles before escalating to manual review.
    pub max_payment_attempts: u32,
}

impl Default for RefundWorkflowTimings {
    fn default() -> Self {
        Self {
            clarification_timeout_secs: 86_400,
            approval_sla_secs: 14_400,
            escalated_approval_timeout_secs: default_escalated_approval_timeout_secs(),
            reconcile_backoff_secs: 5,
            max_clarification_turns: 5,
            max_request_info_rounds: default_max_request_info_rounds(),
            max_payment_attempts: 3,
        }
    }
}

impl RefundWorkflowTimings {
    /// Short timer durations suitable for fast integration and end-to-end tests.
    #[must_use]
    pub const fn fast_for_test() -> Self {
        Self {
            clarification_timeout_secs: 15,
            approval_sla_secs: 2,
            escalated_approval_timeout_secs: 30,
            reconcile_backoff_secs: 1,
            max_clarification_turns: 5,
            max_request_info_rounds: default_max_request_info_rounds(),
            max_payment_attempts: 3,
        }
    }
}

/// Initial payload passed when starting a `RefundWorkflow`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefundWorkflowInput {
    pub customer_line_id: String,
    pub trace_id: String,
    #[serde(default)]
    pub timings: RefundWorkflowTimings,
}

/// Temporal signal sent whenever the customer posts a LINE message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomerMessageSignal {
    pub event_id: String,
    pub text: String,
    pub reply_token: Option<String>,
    #[serde(default)]
    pub image_message_id: Option<String>,
}

/// Temporal update payload sent when a human reviewer submits a decision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HumanDecisionUpdate {
    pub task_id: Uuid,
    pub actor_id: Uuid,
    pub decision: ApprovalDecisionKind,
    pub note: Option<String>,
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
}

/// Input for `RefundActivities::mark_case_terminal`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MarkCaseTerminalInput {
    pub trace_id: String,
    pub case_id: Uuid,
    pub target_status: RefundCaseStatus,
    pub reason: String,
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
}
