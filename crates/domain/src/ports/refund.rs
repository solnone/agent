//! Persistence and atomic settlement ports for refund cases, approvals, and transactions.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use uuid::Uuid;

use crate::{
    error::DomainError,
    model::{
        ApprovalDecisionKind, ApprovalTask, ManualResolutionKind, NewAuditLog,
        NewNotificationOutbox, NotificationOutboxEntry, Order, RefundCase, RefundCaseStatus,
        RefundTransaction, RefundTxStatus, RiskLevel, UserRole,
    },
    money::Money,
};

/// Input parameters for creating a refund case.
#[derive(Debug, Clone)]
pub struct CreateRefundCase {
    pub case_no: String,
    pub order_id: Option<Uuid>,
    pub workflow_id: String,
    pub customer_line_id: String,
    pub requested_amount: Option<Money>,
    pub reason: Option<String>,
    pub status: RefundCaseStatus,
    pub risk_level: RiskLevel,
    pub initiator_user_id: Option<Uuid>,
}

/// Filter and pagination options for listing refund cases.
#[derive(Debug, Clone, Default)]
pub struct CaseListFilter {
    pub status: Option<RefundCaseStatus>,
    pub customer_line_id: Option<String>,
    pub limit: u64,
    pub offset: u64,
}

/// Persistence port for refund cases.
#[async_trait]
pub trait RefundCaseRepository: Send + Sync {
    async fn create(&self, input: CreateRefundCase) -> Result<RefundCase, DomainError>;
    async fn find_by_id(&self, id: Uuid) -> Result<Option<RefundCase>, DomainError>;
    /// Batch-loads refund cases matching `ids` (missing IDs are omitted).
    async fn find_by_ids(&self, ids: &[Uuid]) -> Result<Vec<RefundCase>, DomainError>;
    async fn find_by_case_no(&self, case_no: &str) -> Result<Option<RefundCase>, DomainError>;
    async fn find_by_workflow_id(
        &self,
        workflow_id: &str,
    ) -> Result<Option<RefundCase>, DomainError>;
    /// Lists all non-terminal refund cases for `customer_line_id`, ordered most recently updated first.
    async fn list_active_by_customer(
        &self,
        customer_line_id: &str,
    ) -> Result<Vec<RefundCase>, DomainError>;
    /// Lists refund cases matching optional status and customer filters, ordered most recently updated first.
    async fn list_filtered(&self, filter: CaseListFilter) -> Result<Vec<RefundCase>, DomainError>;
    async fn update_status_optimistic(
        &self,
        id: Uuid,
        expected_version: i32,
        next_status: RefundCaseStatus,
        risk_level: Option<RiskLevel>,
    ) -> Result<RefundCase, DomainError>;
    async fn update_request_details(
        &self,
        id: Uuid,
        order_id: Option<Uuid>,
        requested_amount: Option<Money>,
        reason: Option<String>,
    ) -> Result<RefundCase, DomainError>;
    async fn count_recent_by_customer(
        &self,
        customer_line_id: &str,
        since: DateTime<Utc>,
        exclude_case_id: Option<Uuid>,
    ) -> Result<u32, DomainError>;
    /// Counts refund cases currently in the specified lifecycle `status`.
    async fn count_by_status(&self, status: RefundCaseStatus) -> Result<u64, DomainError>;
}

/// Persistence port for human-in-the-loop approval tasks.
#[async_trait]
pub trait ApprovalTaskRepository: Send + Sync {
    async fn create(
        &self,
        case_id: Uuid,
        required_role: UserRole,
        sla_due_at: DateTime<Utc>,
    ) -> Result<ApprovalTask, DomainError>;
    async fn find_by_id(&self, id: Uuid) -> Result<Option<ApprovalTask>, DomainError>;
    async fn find_open_by_case_id(
        &self,
        case_id: Uuid,
    ) -> Result<Option<ApprovalTask>, DomainError>;
    async fn list_pending(&self) -> Result<Vec<ApprovalTask>, DomainError>;
    /// Lists open approval tasks ordered by SLA deadline ascending with offset pagination.
    async fn list_pending_paginated(
        &self,
        limit: u64,
        offset: u64,
    ) -> Result<Vec<ApprovalTask>, DomainError>;
    async fn mark_escalated(&self, id: Uuid) -> Result<ApprovalTask, DomainError>;
    async fn record_decision(
        &self,
        id: Uuid,
        decided_by: Uuid,
        decision: ApprovalDecisionKind,
        note: Option<String>,
    ) -> Result<ApprovalTask, DomainError>;
    /// Transitions any open (`PENDING` / `ESCALATED`) approval tasks for `case_id` to `EXPIRED`.
    async fn expire_open_by_case_id(&self, case_id: Uuid) -> Result<u64, DomainError>;
}

/// Persistence port for two-phase payment gateway refund transactions.
#[async_trait]
pub trait RefundTransactionRepository: Send + Sync {
    async fn create_pending(
        &self,
        case_id: Uuid,
        provider_idempotency_key: &str,
        amount: Money,
    ) -> Result<RefundTransaction, DomainError>;
    async fn find_by_id(&self, id: Uuid) -> Result<Option<RefundTransaction>, DomainError>;
    async fn find_by_idempotency_key(
        &self,
        provider_idempotency_key: &str,
    ) -> Result<Option<RefundTransaction>, DomainError>;
    /// Lists all refund transactions belonging to `case_id`, ordered oldest first.
    async fn list_by_case(&self, case_id: Uuid) -> Result<Vec<RefundTransaction>, DomainError>;
    async fn update_status(
        &self,
        id: Uuid,
        status: RefundTxStatus,
        provider_tx_id: Option<String>,
        failure_reason: Option<String>,
        increment_attempt: bool,
        reconciled_at: Option<DateTime<Utc>>,
    ) -> Result<RefundTransaction, DomainError>;
}

/// Identifies the payment attempt and the order whose refundable balance it reserves.
#[derive(Debug, Clone)]
pub struct ReserveRefundCommand {
    pub case_id: Uuid,
    pub order_id: Uuid,
    pub provider_idempotency_key: String,
    pub amount: Money,
}

impl ReserveRefundCommand {
    pub fn ensure_order_matches(&self, case: &RefundCase) -> Result<(), DomainError> {
        if case
            .order_id
            .is_some_and(|order_id| order_id != self.order_id)
        {
            return Err(DomainError::Validation(
                "refund case must be linked to the requested order".to_owned(),
            ));
        }
        Ok(())
    }

    /// An unlinked case may be bound only to an order owned by its customer.
    pub fn ensure_order_owner(&self, case: &RefundCase, order: &Order) -> Result<(), DomainError> {
        if case.order_id.is_none() && case.customer_line_id != order.customer_line_id {
            return Err(DomainError::Validation(
                "refund case customer does not own the requested order".to_owned(),
            ));
        }
        Ok(())
    }

    /// Checks replay ownership and whether a pending payment can be sent again.
    pub fn should_resume(
        &self,
        case: &RefundCase,
        tx: &RefundTransaction,
    ) -> Result<bool, DomainError> {
        if tx.case_id != self.case_id {
            return Err(DomainError::Conflict(
                "payment idempotency key belongs to another refund case".to_owned(),
            ));
        }
        if tx.status != RefundTxStatus::Pending {
            return Ok(false);
        }
        if case.order_id.is_none() {
            return Err(DomainError::Conflict(
                "existing refund transaction has no linked order; reconcile before retry"
                    .to_owned(),
            ));
        }
        if tx.amount != self.amount {
            return Err(DomainError::Conflict(format!(
                "pending refund transaction {} amount ({}) does not match requested ({})",
                tx.id, tx.amount, self.amount
            )));
        }
        Ok(true)
    }
}

/// Command for atomically settling a confirmed gateway refund and optionally writing its audit entry.
#[derive(Debug, Clone)]
pub struct SettleRefundCommand {
    pub tx_id: Uuid,
    pub case_id: Uuid,
    pub provider_tx_id: String,
    pub reconciled_at: Option<DateTime<Utc>>,
    /// Allows settling a terminal `FailedManualReview` case when reconciliation explicitly
    /// confirms the gateway already completed this refund.
    pub allow_failed_manual_review_resolution: bool,
    pub audit_entry: Option<NewAuditLog>,
    pub outbox_notification: Option<NewNotificationOutbox>,
}

/// Result of atomically settling a confirmed gateway refund across transaction, order, and case.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SettleRefundOutcome {
    pub tx: RefundTransaction,
    pub order: Option<Order>,
    pub case: RefundCase,
    pub already_settled: bool,
    pub outbox_notification: Option<NotificationOutboxEntry>,
}

/// Command for atomically updating a refund transaction, its parent case status, and an audit entry.
#[derive(Debug, Clone)]
pub struct TransitionRefundTxCommand {
    pub tx_id: Uuid,
    pub case_id: Uuid,
    pub next_tx_status: RefundTxStatus,
    pub failure_reason: Option<String>,
    pub increment_attempt: bool,
    pub reconciled_at: Option<DateTime<Utc>>,
    pub next_case_status: RefundCaseStatus,
    pub audit_entry: Option<NewAuditLog>,
    pub outbox_notification: Option<NewNotificationOutbox>,
}

/// Result of atomically transitioning a refund transaction and its parent case.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransitionRefundTxOutcome {
    pub tx: RefundTransaction,
    pub case: RefundCase,
    pub outbox_notification: Option<NotificationOutboxEntry>,
}

/// Command for atomically resolving a `FailedManualReview` case via finance/admin intervention.
#[derive(Debug, Clone)]
pub struct ManualResolveCaseCommand {
    pub case_id: Uuid,
    pub resolution: ManualResolutionKind,
    pub audit_entry: Option<NewAuditLog>,
    pub outbox_notification: Option<NewNotificationOutbox>,
}

/// Outcome of atomically resolving a `FailedManualReview` case.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManualResolveCaseOutcome {
    pub case: RefundCase,
    pub order: Option<Order>,
    pub outbox_notification: Option<NotificationOutboxEntry>,
}

/// Atomic multi-table persistence port preventing partial-refund double-deduction on retries.
#[async_trait]
pub trait RefundSettlementRepository: Send + Sync {
    /// Atomically reserves order balance and moves the case to `RefundExecuting`.
    /// Pending and unknown transactions hold their amount until settlement or confirmed failure.
    /// Repeated calls with the same payment key return the existing transaction.
    async fn reserve_refund(
        &self,
        cmd: ReserveRefundCommand,
    ) -> Result<RefundTransaction, DomainError>;

    /// Atomically marks `tx_id` as `SUCCEEDED`, deducts order refundable balance once,
    /// transitions `case_id` to `REFUNDED` (with explicit reconciliation override allowed for a
    /// `FailedManualReview` case), and appends `audit_entry` (when provided and not a replay)
    /// within a single transaction boundary.
    async fn settle_succeeded_refund(
        &self,
        cmd: SettleRefundCommand,
    ) -> Result<SettleRefundOutcome, DomainError>;

    /// Atomically transitions `tx_id` and `case_id` (enforcing both state machines) and appends
    /// `audit_entry` within a single transaction boundary.
    async fn transition_tx_and_case(
        &self,
        cmd: TransitionRefundTxCommand,
    ) -> Result<TransitionRefundTxOutcome, DomainError>;

    /// Atomically resolves a `FailedManualReview` case (deducting order balance on `MarkRefunded`),
    /// rejecting cases that have any gateway transaction that is not `Failed` (`Pending`,
    /// `UnknownTimeout`, or `Succeeded` must be reconciled or settled first), and appends `audit_entry`.
    async fn resolve_manual_review(
        &self,
        cmd: ManualResolveCaseCommand,
    ) -> Result<ManualResolveCaseOutcome, DomainError>;
}
