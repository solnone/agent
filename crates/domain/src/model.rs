//! Core domain entities, role enums, status types, and audit/idempotency records.

use std::{fmt, str::FromStr};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    error::DomainError,
    money::{Currency, Money},
};

/// Identifies the four architectural roles in the refund processing system.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SystemRole {
    /// Role 1: LLM intent understanding, clarification, and read-only tool selection.
    LlmAgent,
    /// Role 2: Durable workflow orchestration, pause/resume, timers, and retries.
    WorkflowEngine,
    /// Role 3: Deterministic business rules, idempotency, and payment execution.
    BusinessApi,
    /// Role 4: Human-in-the-loop approval for high-risk or escalated refunds.
    HumanReviewer,
}

/// Application RBAC roles for human operators and internal services.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum UserRole {
    CustomerSupport,
    RefundReviewer,
    FinanceApprover,
    Auditor,
    Admin,
    ServiceAccount,
}

impl UserRole {
    /// Canonical uppercase string representation stored in the database and JWT claims.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CustomerSupport => "CUSTOMER_SUPPORT",
            Self::RefundReviewer => "REFUND_REVIEWER",
            Self::FinanceApprover => "FINANCE_APPROVER",
            Self::Auditor => "AUDITOR",
            Self::Admin => "ADMIN",
            Self::ServiceAccount => "SERVICE_ACCOUNT",
        }
    }

    /// Checks whether a principal holding `self` satisfies the `required` approval role.
    pub const fn can_approve(self, required: Self) -> bool {
        matches!(
            (self, required),
            (Self::Admin, _)
                | (
                    Self::FinanceApprover,
                    Self::FinanceApprover | Self::RefundReviewer
                )
                | (Self::RefundReviewer, Self::RefundReviewer)
        )
    }
}

impl fmt::Display for UserRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for UserRole {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_uppercase().as_str() {
            "CUSTOMER_SUPPORT" => Ok(Self::CustomerSupport),
            "REFUND_REVIEWER" => Ok(Self::RefundReviewer),
            "FINANCE_APPROVER" => Ok(Self::FinanceApprover),
            "AUDITOR" => Ok(Self::Auditor),
            "ADMIN" => Ok(Self::Admin),
            "SERVICE_ACCOUNT" => Ok(Self::ServiceAccount),
            other => Err(DomainError::Validation(format!(
                "unknown user role '{other}'"
            ))),
        }
    }
}

/// Lifecycle state of an e-commerce order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum OrderStatus {
    PendingPayment,
    Paid,
    Shipping,
    Shipped,
    Delivered,
    PartiallyRefunded,
    Refunded,
    Cancelled,
}

impl OrderStatus {
    /// Canonical string representation stored in the database.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PendingPayment => "PENDING_PAYMENT",
            Self::Paid => "PAID",
            Self::Shipping => "SHIPPING",
            Self::Shipped => "SHIPPED",
            Self::Delivered => "DELIVERED",
            Self::PartiallyRefunded => "PARTIALLY_REFUNDED",
            Self::Refunded => "REFUNDED",
            Self::Cancelled => "CANCELLED",
        }
    }

    /// Returns `true` if the order status allows initiating or applying a refund.
    pub const fn is_refundable(self) -> bool {
        !matches!(
            self,
            Self::PendingPayment | Self::Cancelled | Self::Refunded
        )
    }
}

impl fmt::Display for OrderStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for OrderStatus {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_uppercase().as_str() {
            "PENDING_PAYMENT" => Ok(Self::PendingPayment),
            "PAID" => Ok(Self::Paid),
            "SHIPPING" => Ok(Self::Shipping),
            "SHIPPED" => Ok(Self::Shipped),
            "DELIVERED" => Ok(Self::Delivered),
            "PARTIALLY_REFUNDED" => Ok(Self::PartiallyRefunded),
            "REFUNDED" => Ok(Self::Refunded),
            "CANCELLED" => Ok(Self::Cancelled),
            other => Err(DomainError::Validation(format!(
                "unknown order status '{other}'"
            ))),
        }
    }
}

/// Customer order record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Order {
    pub id: Uuid,
    pub order_no: String,
    pub customer_line_id: String,
    pub amount: Money,
    pub refunded: Money,
    pub status: OrderStatus,
    pub shipped_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl Order {
    /// Computes remaining refundable balance (`amount - refunded`).
    pub fn remaining_refundable(&self) -> Result<Money, DomainError> {
        self.amount.checked_sub(self.refunded)
    }

    /// Currency of this order.
    pub const fn currency(&self) -> Currency {
        self.amount.currency()
    }

    /// Validates and computes `(new_refunded, next_status)` when applying `refund_amount`.
    pub fn apply_refund(&self, refund_amount: Money) -> Result<(Money, OrderStatus), DomainError> {
        if refund_amount.is_zero() {
            return Err(DomainError::InvalidMoney(
                "refund amount must be greater than zero".to_owned(),
            ));
        }

        if !self.status.is_refundable() {
            return Err(DomainError::Conflict(format!(
                "order status '{}' is not eligible for refund",
                self.status
            )));
        }

        if refund_amount.currency() != self.currency() {
            return Err(DomainError::InvalidMoney(format!(
                "currency mismatch: {} vs {}",
                refund_amount.currency(),
                self.currency()
            )));
        }

        let remaining = self.remaining_refundable()?;
        if refund_amount.minor() > remaining.minor() {
            return Err(DomainError::Conflict(format!(
                "refund amount {refund_amount} exceeds remaining refundable {remaining}"
            )));
        }

        let new_refunded = self.refunded.checked_add(refund_amount)?;
        let next_status = if new_refunded.minor() == self.amount.minor() {
            OrderStatus::Refunded
        } else {
            OrderStatus::PartiallyRefunded
        };

        Ok((new_refunded, next_status))
    }
}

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

impl RefundCaseStatus {
    /// Canonical string representation stored in the database.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Analyzing => "ANALYZING",
            Self::WaitingCustomerInfo => "WAITING_CUSTOMER_INFO",
            Self::EvaluatingEligibility => "EVALUATING_ELIGIBILITY",
            Self::AutoRejected => "AUTO_REJECTED",
            Self::PendingHumanApproval => "PENDING_HUMAN_APPROVAL",
            Self::EscalatedApproval => "ESCALATED_APPROVAL",
            Self::HumanRejected => "HUMAN_REJECTED",
            Self::RefundExecuting => "REFUND_EXECUTING",
            Self::Reconciling => "RECONCILING",
            Self::Refunded => "REFUNDED",
            Self::FailedManualReview => "FAILED_MANUAL_REVIEW",
            Self::Expired => "EXPIRED",
        }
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

impl fmt::Display for RefundCaseStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for RefundCaseStatus {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_uppercase().as_str() {
            "ANALYZING" => Ok(Self::Analyzing),
            "WAITING_CUSTOMER_INFO" => Ok(Self::WaitingCustomerInfo),
            "EVALUATING_ELIGIBILITY" => Ok(Self::EvaluatingEligibility),
            "AUTO_REJECTED" => Ok(Self::AutoRejected),
            "PENDING_HUMAN_APPROVAL" => Ok(Self::PendingHumanApproval),
            "ESCALATED_APPROVAL" => Ok(Self::EscalatedApproval),
            "HUMAN_REJECTED" => Ok(Self::HumanRejected),
            "REFUND_EXECUTING" => Ok(Self::RefundExecuting),
            "RECONCILING" => Ok(Self::Reconciling),
            "REFUNDED" => Ok(Self::Refunded),
            "FAILED_MANUAL_REVIEW" => Ok(Self::FailedManualReview),
            "EXPIRED" => Ok(Self::Expired),
            other => Err(DomainError::Validation(format!(
                "unknown refund case status '{other}'"
            ))),
        }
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

impl RiskLevel {
    /// Canonical string representation stored in the database.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "LOW",
            Self::Medium => "MEDIUM",
            Self::High => "HIGH",
            Self::Critical => "CRITICAL",
        }
    }
}

impl fmt::Display for RiskLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for RiskLevel {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_uppercase().as_str() {
            "LOW" => Ok(Self::Low),
            "MEDIUM" => Ok(Self::Medium),
            "HIGH" => Ok(Self::High),
            "CRITICAL" => Ok(Self::Critical),
            other => Err(DomainError::Validation(format!(
                "unknown risk level '{other}'"
            ))),
        }
    }
}

/// Human reviewer decision action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ApprovalDecisionKind {
    Approve,
    Reject,
    RequestInfo,
}

impl ApprovalDecisionKind {
    /// Canonical uppercase representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Approve => "APPROVE",
            Self::Reject => "REJECT",
            Self::RequestInfo => "REQUEST_INFO",
        }
    }

    /// Maps a decision kind to the resulting `ApprovalStatus`.
    pub const fn resulting_status(self) -> ApprovalStatus {
        match self {
            Self::Approve => ApprovalStatus::Approved,
            Self::Reject => ApprovalStatus::Rejected,
            Self::RequestInfo => ApprovalStatus::InfoRequested,
        }
    }
}

impl fmt::Display for ApprovalDecisionKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ApprovalDecisionKind {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_uppercase().as_str() {
            "APPROVE" => Ok(Self::Approve),
            "REJECT" => Ok(Self::Reject),
            "REQUEST_INFO" => Ok(Self::RequestInfo),
            other => Err(DomainError::Validation(format!(
                "unknown approval decision '{other}'"
            ))),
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
}

impl ApprovalStatus {
    /// Canonical string representation stored in the database.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "PENDING",
            Self::Approved => "APPROVED",
            Self::Rejected => "REJECTED",
            Self::InfoRequested => "INFO_REQUESTED",
            Self::Escalated => "ESCALATED",
        }
    }
}

impl fmt::Display for ApprovalStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ApprovalStatus {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_uppercase().as_str() {
            "PENDING" => Ok(Self::Pending),
            "APPROVED" => Ok(Self::Approved),
            "REJECTED" => Ok(Self::Rejected),
            "INFO_REQUESTED" => Ok(Self::InfoRequested),
            "ESCALATED" => Ok(Self::Escalated),
            other => Err(DomainError::Validation(format!(
                "unknown approval status '{other}'"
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

impl RefundTxStatus {
    /// Canonical string representation stored in the database.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "PENDING",
            Self::UnknownTimeout => "UNKNOWN_TIMEOUT",
            Self::Succeeded => "SUCCEEDED",
            Self::Failed => "FAILED",
        }
    }
}

impl fmt::Display for RefundTxStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for RefundTxStatus {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_uppercase().as_str() {
            "PENDING" => Ok(Self::Pending),
            "UNKNOWN_TIMEOUT" => Ok(Self::UnknownTimeout),
            "SUCCEEDED" => Ok(Self::Succeeded),
            "FAILED" => Ok(Self::Failed),
            other => Err(DomainError::Validation(format!(
                "unknown refund transaction status '{other}'"
            ))),
        }
    }
}

/// Principal category recorded on audit log entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ActorType {
    Customer,
    LlmAgent,
    Workflow,
    System,
    Human,
}

impl ActorType {
    /// Canonical uppercase representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Customer => "CUSTOMER",
            Self::LlmAgent => "LLM_AGENT",
            Self::Workflow => "WORKFLOW",
            Self::System => "SYSTEM",
            Self::Human => "HUMAN",
        }
    }
}

impl fmt::Display for ActorType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ActorType {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_uppercase().as_str() {
            "CUSTOMER" => Ok(Self::Customer),
            "LLM_AGENT" => Ok(Self::LlmAgent),
            "WORKFLOW" => Ok(Self::Workflow),
            "SYSTEM" => Ok(Self::System),
            "HUMAN" => Ok(Self::Human),
            other => Err(DomainError::Validation(format!(
                "unknown actor type '{other}'"
            ))),
        }
    }
}

/// Authenticated internal user or reviewer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct User {
    pub id: Uuid,
    pub email: String,
    pub password_hash: String,
    pub role: UserRole,
    pub is_active: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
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

/// Persisted immutable hash-chained audit entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditLogEntry {
    pub id: i64,
    pub trace_id: String,
    pub workflow_id: Option<String>,
    pub entity_type: String,
    pub entity_id: String,
    pub actor_type: ActorType,
    pub actor_id: String,
    pub action: String,
    pub payload_json: serde_json::Value,
    pub prev_hash: String,
    pub entry_hash: String,
    pub created_at: DateTime<Utc>,
}

/// Input payload for appending a new audit entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewAuditLog {
    pub trace_id: String,
    pub workflow_id: Option<String>,
    pub entity_type: String,
    pub entity_id: String,
    pub actor_type: ActorType,
    pub actor_id: String,
    pub action: String,
    pub payload_json: serde_json::Value,
}

/// Execution state of an idempotency key entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum IdempotencyStatus {
    InProgress,
    Completed,
}

impl IdempotencyStatus {
    /// Canonical string representation stored in the database.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InProgress => "IN_PROGRESS",
            Self::Completed => "COMPLETED",
        }
    }
}

impl fmt::Display for IdempotencyStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for IdempotencyStatus {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_uppercase().as_str() {
            "IN_PROGRESS" => Ok(Self::InProgress),
            "COMPLETED" => Ok(Self::Completed),
            other => Err(DomainError::Validation(format!(
                "unknown idempotency status '{other}'"
            ))),
        }
    }
}

/// Stored idempotency record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdempotencyRecord {
    pub scope: String,
    pub idempotency_key: String,
    pub request_hash: String,
    pub status: IdempotencyStatus,
    pub response_status: Option<i16>,
    pub response_body: Option<serde_json::Value>,
    pub expires_at: DateTime<Utc>,
}
