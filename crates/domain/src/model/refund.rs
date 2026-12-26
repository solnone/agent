//! Refund case, approval task, risk level, and gateway transaction entities.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{error::DomainError, money::Money};

use super::user::UserRole;

/// Lifecycle state of a refund case orchestrated by Temporal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RefundCaseStatus {
    Analyzing,
    WaitingCustomerInfo,
    EvaluatingEligibility,
    AutoRejected,
    PendingHumanApproval,
    EscalatedApproval,
    HumanRejected,
    RefundExecuting,
    Reconciling,
    Refunded,
    FailedManualReview,
    Expired,
}

impl_str_enum!(RefundCaseStatus, "refund case status", {
    Analyzing => "ANALYZING",
    WaitingCustomerInfo => "WAITING_CUSTOMER_INFO",
    EvaluatingEligibility => "EVALUATING_ELIGIBILITY",
    AutoRejected => "AUTO_REJECTED",
    PendingHumanApproval => "PENDING_HUMAN_APPROVAL",
    EscalatedApproval => "ESCALATED_APPROVAL",
    HumanRejected => "HUMAN_REJECTED",
    RefundExecuting => "REFUND_EXECUTING",
    Reconciling => "RECONCILING",
    Refunded => "REFUNDED",
    FailedManualReview => "FAILED_MANUAL_REVIEW",
    Expired => "EXPIRED",
});

impl RefundCaseStatus {
    /// Status strings excluded from the rolling recent-refund risk count.
    pub const EXCLUDED_FROM_RECENT_REFUND_COUNT_STRS: &'static [&'static str] =
        &["AUTO_REJECTED", "HUMAN_REJECTED", "EXPIRED"];

    /// Terminal status strings that accept no further workflow transitions.
    pub const TERMINAL_STATUS_STRS: &'static [&'static str] = &[
        "AUTO_REJECTED",
        "HUMAN_REJECTED",
        "REFUNDED",
        "FAILED_MANUAL_REVIEW",
        "EXPIRED",
    ];

    /// Returns `true` if the case is currently awaiting or analyzing customer input.
    pub const fn is_awaiting_customer_input(self) -> bool {
        matches!(self, Self::Analyzing | Self::WaitingCustomerInfo)
    }

    /// Returns `true` if the case counts toward the customer's recent refund frequency check.
    pub const fn counts_toward_recent_refunds(self) -> bool {
        !matches!(
            self,
            Self::AutoRejected | Self::HumanRejected | Self::Expired
        )
    }

    /// Returns `true` if this state is terminal and accepts no further transitions.
    pub const fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::AutoRejected
                | Self::HumanRejected
                | Self::Refunded
                | Self::FailedManualReview
                | Self::Expired
        )
    }
}

/// Risk classification produced by deterministic business policy rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RiskLevel {
    Low,
    Medium,
    High,
    Critical,
}

impl_str_enum!(RiskLevel, "risk level", {
    Low => "LOW",
    Medium => "MEDIUM",
    High => "HIGH",
    Critical => "CRITICAL",
});

/// Human reviewer decision action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ApprovalDecisionKind {
    Approve,
    Reject,
    RequestInfo,
}

impl_str_enum!(ApprovalDecisionKind, "approval decision", {
    Approve => "APPROVE",
    Reject => "REJECT",
    RequestInfo => "REQUEST_INFO",
});

impl ApprovalDecisionKind {
    /// Maps a decision kind to the resulting `ApprovalStatus`.
    pub const fn resulting_status(self) -> ApprovalStatus {
        match self {
            Self::Approve => ApprovalStatus::Approved,
            Self::Reject => ApprovalStatus::Rejected,
            Self::RequestInfo => ApprovalStatus::InfoRequested,
        }
    }
}

/// Finance/Admin manual resolution action permitted only for `FailedManualReview` cases.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ManualResolutionKind {
    MarkRefunded,
    CloseRejected,
}

impl_str_enum!(ManualResolutionKind, "manual resolution kind", {
    MarkRefunded => "MARK_REFUNDED",
    CloseRejected => "CLOSE_REJECTED",
});

impl ManualResolutionKind {
    /// Resulting case status when this manual resolution is applied.
    pub const fn target_status(self) -> RefundCaseStatus {
        match self {
            Self::MarkRefunded => RefundCaseStatus::Refunded,
            Self::CloseRejected => RefundCaseStatus::HumanRejected,
        }
    }
}

/// Current status of a human-in-the-loop approval task.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ApprovalStatus {
    Pending,
    Approved,
    Rejected,
    InfoRequested,
    Escalated,
    Expired,
}

impl_str_enum!(ApprovalStatus, "approval status", {
    Pending => "PENDING",
    Approved => "APPROVED",
    Rejected => "REJECTED",
    InfoRequested => "INFO_REQUESTED",
    Escalated => "ESCALATED",
    Expired => "EXPIRED",
});

impl ApprovalStatus {
    /// Status strings representing open tasks awaiting a human decision.
    pub const OPEN_STATUS_STRS: &'static [&'static str] = &["PENDING", "ESCALATED"];

    /// Returns `true` when the task is still open and awaiting a human decision.
    pub const fn is_open(self) -> bool {
        matches!(self, Self::Pending | Self::Escalated)
    }

    /// Rejects decisions on already-finalized approval tasks.
    pub fn ensure_open(self, task_id: Uuid) -> Result<(), DomainError> {
        if self.is_open() {
            Ok(())
        } else {
            Err(DomainError::Conflict(format!(
                "approval task {task_id} is already finalized with status {self}"
            )))
        }
    }

    /// Validates SLA escalation from `self`.
    ///
    /// Returns `Ok(true)` when transitioning `Pending -> Escalated`, `Ok(false)` when already
    /// `Escalated` (idempotent no-op), or `Err(Conflict)` from any finalized status.
    pub fn escalate(self, task_id: Uuid) -> Result<bool, DomainError> {
        match self {
            Self::Pending => Ok(true),
            Self::Escalated => Ok(false),
            other => Err(DomainError::Conflict(format!(
                "approval task {task_id} cannot be escalated from status {other}"
            ))),
        }
    }
}

/// Two-phase payment gateway refund transaction status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RefundTxStatus {
    Pending,
    UnknownTimeout,
    Succeeded,
    Failed,
}

impl_str_enum!(RefundTxStatus, "refund transaction status", {
    Pending => "PENDING",
    UnknownTimeout => "UNKNOWN_TIMEOUT",
    Succeeded => "SUCCEEDED",
    Failed => "FAILED",
});

impl RefundTxStatus {
    /// Returns `true` when the refund transaction has reached a final state.
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Succeeded | Self::Failed)
    }
}

/// Refund case tracking the end-to-end customer refund workflow.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefundCase {
    pub id: Uuid,
    pub case_no: String,
    pub order_id: Option<Uuid>,
    pub workflow_id: String,
    pub customer_line_id: String,
    pub requested_amount: Option<Money>,
    pub reason: Option<String>,
    pub status: RefundCaseStatus,
    pub risk_level: RiskLevel,
    pub initiator_user_id: Option<Uuid>,
    pub version: i32,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl RefundCase {
    /// Validates and returns the `(order_id, requested_amount)` required to manually settle a case
    /// as refunded.
    pub fn manual_refund_target(&self) -> Result<(Uuid, Money), DomainError> {
        let amount = self.requested_amount.ok_or_else(|| {
            DomainError::Validation("refund case has no requested amount to settle".to_owned())
        })?;
        let order_id = self.order_id.ok_or_else(|| {
            DomainError::Validation("refund case is not linked to an order".to_owned())
        })?;
        Ok((order_id, amount))
    }
}

/// Human-in-the-loop approval task associated with a refund case.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalTask {
    pub id: Uuid,
    pub case_id: Uuid,
    pub required_role: UserRole,
    pub status: ApprovalStatus,
    pub decided_by: Option<Uuid>,
    pub decision: Option<ApprovalDecisionKind>,
    pub decision_note: Option<String>,
    pub decided_at: Option<DateTime<Utc>>,
    pub sla_due_at: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
}

/// Two-phase payment gateway refund transaction ledger entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefundTransaction {
    pub id: Uuid,
    pub case_id: Uuid,
    pub provider_idempotency_key: String,
    pub amount: Money,
    pub status: RefundTxStatus,
    pub provider_tx_id: Option<String>,
    pub failure_reason: Option<String>,
    pub attempt_count: i32,
    pub last_reconciled_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Builds the single canonical payment gateway idempotency key for a refund case,
/// ensuring API and Temporal worker paths share the exact same key.
pub fn canonical_provider_idempotency_key(case_id: Uuid) -> String {
    format!("refund-case-{case_id}")
}
