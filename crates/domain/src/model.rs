//! Core domain entities, role enums, status types, and audit/idempotency records.

use std::{fmt, str::FromStr};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    error::DomainError,
    money::{Currency, Money},
};

macro_rules! impl_str_enum {
    ($ty:ty, $err_label:literal, { $($variant:ident => $str_val:literal),+ $(,)? }) => {
        impl $ty {
            /// Canonical uppercase string representation.
            pub const fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $str_val,)+
                }
            }
        }

        impl fmt::Display for $ty {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.as_str())
            }
        }

        impl FromStr for $ty {
            type Err = DomainError;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                let trimmed = s.trim();
                $(
                    if trimmed.eq_ignore_ascii_case($str_val) {
                        return Ok(Self::$variant);
                    }
                )+
                Err(DomainError::Validation(format!(
                    concat!("unknown ", $err_label, " '{}'"),
                    trimmed.to_ascii_uppercase()
                )))
            }
        }
    };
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

impl_str_enum!(UserRole, "user role", {
    CustomerSupport => "CUSTOMER_SUPPORT",
    RefundReviewer => "REFUND_REVIEWER",
    FinanceApprover => "FINANCE_APPROVER",
    Auditor => "AUDITOR",
    Admin => "ADMIN",
    ServiceAccount => "SERVICE_ACCOUNT",
});

impl UserRole {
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

    /// Returns `true` for privileged human operator roles subject to optional MFA enforcement.
    pub const fn is_privileged_human(self) -> bool {
        matches!(
            self,
            Self::Admin | Self::FinanceApprover | Self::RefundReviewer
        )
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

impl_str_enum!(OrderStatus, "order status", {
    PendingPayment => "PENDING_PAYMENT",
    Paid => "PAID",
    Shipping => "SHIPPING",
    Shipped => "SHIPPED",
    Delivered => "DELIVERED",
    PartiallyRefunded => "PARTIALLY_REFUNDED",
    Refunded => "REFUNDED",
    Cancelled => "CANCELLED",
});

impl OrderStatus {
    /// Returns `true` if the order status allows initiating or applying a refund.
    pub const fn is_refundable(self) -> bool {
        !matches!(
            self,
            Self::PendingPayment | Self::Cancelled | Self::Refunded
        )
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

    /// Validates a refund against both settled amounts and other outstanding reservations.
    pub fn ensure_refund_capacity(
        &self,
        refund_amount: Money,
        reserved_minor: i64,
    ) -> Result<(), DomainError> {
        if reserved_minor < 0 {
            return Err(DomainError::InvalidMoney(
                "reserved refund amount must not be negative".to_owned(),
            ));
        }
        self.apply_refund(refund_amount)?;
        let available = self
            .remaining_refundable()?
            .minor()
            .saturating_sub(reserved_minor);
        if refund_amount.minor() > available {
            return Err(DomainError::Conflict(
                "insufficient refundable balance after outstanding refund reservations".to_owned(),
            ));
        }
        Ok(())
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
    /// Returns `true` if the case is currently awaiting or analyzing customer input.
    pub const fn is_awaiting_customer_input(self) -> bool {
        matches!(self, Self::Analyzing | Self::WaitingCustomerInfo)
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
    /// Returns `true` when the task is still open and awaiting a human decision.
    pub const fn is_open(self) -> bool {
        matches!(self, Self::Pending | Self::Escalated)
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

impl_str_enum!(ActorType, "actor type", {
    Customer => "CUSTOMER",
    LlmAgent => "LLM_AGENT",
    Workflow => "WORKFLOW",
    System => "SYSTEM",
    Human => "HUMAN",
});

const fn default_token_version() -> i32 {
    1
}

/// Authenticated internal user or reviewer.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct User {
    pub id: Uuid,
    pub email: String,
    #[serde(skip_serializing)]
    pub password_hash: String,
    pub role: UserRole,
    pub is_active: bool,
    #[serde(default = "default_token_version")]
    pub token_version: i32,
    #[serde(default)]
    pub mfa_enabled: bool,
    #[serde(skip_serializing, default)]
    pub mfa_totp_secret_enc: Option<String>,
    #[serde(skip_serializing, default)]
    pub mfa_last_used_step: Option<i64>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl fmt::Debug for User {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("User")
            .field("id", &self.id)
            .field("email", &self.email)
            .field("password_hash", &"[REDACTED]")
            .field("role", &self.role)
            .field("is_active", &self.is_active)
            .field("token_version", &self.token_version)
            .field("mfa_enabled", &self.mfa_enabled)
            .field(
                "mfa_totp_secret_enc",
                &self.mfa_totp_secret_enc.as_ref().map(|_| "[REDACTED]"),
            )
            .field("mfa_last_used_step", &self.mfa_last_used_step)
            .field("created_at", &self.created_at)
            .field("updated_at", &self.updated_at)
            .finish()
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

/// Persisted immutable hash-chained audit entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditLogEntry {
    pub id: i64,
    #[serde(default)]
    pub shard_id: i16,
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

impl_str_enum!(IdempotencyStatus, "idempotency status", {
    InProgress => "IN_PROGRESS",
    Completed => "COMPLETED",
});

/// Stored idempotency record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdempotencyRecord {
    pub scope: String,
    pub idempotency_key: String,
    pub request_hash: String,
    pub status: IdempotencyStatus,
    pub response_status: Option<i16>,
    pub response_body: Option<serde_json::Value>,
    pub lease_token: Option<Uuid>,
    pub expires_at: DateTime<Utc>,
}

const ORDER_NO_PREFIX: &str = "ORD-";
const MIN_ORDER_NO_LEN: usize = 8;
const MAX_ORDER_NO_LEN: usize = 64;

/// Extracts the first canonical `ORD-...` order number from free-form text.
///
/// Enforces a left ASCII word boundary (rejecting false prefixes such as `RECORD-2026-001`
/// while preserving adjacent CJK text such as `訂單ORD-2026-002`), trims trailing hyphens,
/// requires length in `[8, 64]`, and requires at least one ASCII digit after `ORD-`.
pub fn extract_order_no(text: &str) -> Option<String> {
    let upper = text.to_ascii_uppercase();
    let mut cursor = 0;

    while let Some(rel) = upper[cursor..].find(ORDER_NO_PREFIX) {
        let idx = cursor + rel;
        cursor = idx + ORDER_NO_PREFIX.len();

        if idx > 0 && upper.as_bytes()[idx - 1].is_ascii_alphanumeric() {
            continue;
        }

        let end_rel = upper[idx..]
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || *b == b'-')
            .count();
        let token = upper[idx..idx + end_rel].trim_end_matches('-');

        if token.len() >= MIN_ORDER_NO_LEN
            && token.len() <= MAX_ORDER_NO_LEN
            && token[ORDER_NO_PREFIX.len()..]
                .bytes()
                .any(|b| b.is_ascii_digit())
        {
            return Some(token.to_owned());
        }
    }

    None
}

/// Maximum accepted image evidence attachment size (5 MiB).
pub const MAX_ATTACHMENT_BYTES: usize = 5 * 1024 * 1024;

/// Outcome of checking and recording a rate-limit window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RateLimitDecision {
    Allowed,
    Limited { retry_after_secs: u64 },
}

/// Metadata record for a customer-uploaded evidence attachment linked to a workflow/case.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaseAttachment {
    pub id: Uuid,
    pub case_id: Option<Uuid>,
    pub workflow_id: String,
    pub customer_line_id: String,
    pub line_message_id: String,
    pub content_type: String,
    pub size_bytes: i64,
    pub sha256: String,
    pub storage_key: String,
    pub created_at: DateTime<Utc>,
}

/// Input parameters for creating a [`CaseAttachment`] metadata record.
#[derive(Debug, Clone)]
pub struct CreateCaseAttachment {
    pub case_id: Option<Uuid>,
    pub workflow_id: String,
    pub customer_line_id: String,
    pub line_message_id: String,
    pub content_type: String,
    pub size_bytes: i64,
    pub sha256: String,
    pub storage_key: String,
}

/// Binary content downloaded from the LINE Messaging API content endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DownloadedLineContent {
    pub content_type: String,
    pub bytes: Vec<u8>,
}

/// Validates image attachment bytes against size limits, magic bytes, and declared MIME type.
///
/// Returns `(canonical_mime_type, file_extension)`.
pub fn validate_image_attachment(
    declared_content_type: &str,
    bytes: &[u8],
) -> Result<(&'static str, &'static str), DomainError> {
    if bytes.is_empty() {
        return Err(DomainError::Validation(
            "image attachment must not be empty".to_owned(),
        ));
    }
    if bytes.len() > MAX_ATTACHMENT_BYTES {
        return Err(DomainError::Validation(format!(
            "image attachment exceeds maximum size of {MAX_ATTACHMENT_BYTES} bytes"
        )));
    }

    let (detected_mime, ext) = detect_image_magic(bytes).ok_or_else(|| {
        DomainError::Validation("unsupported or invalid image binary format".to_owned())
    })?;

    let normalized_declared = declared_content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();

    if !normalized_declared.is_empty() && normalized_declared != "application/octet-stream" {
        let canonical_declared = if normalized_declared == "image/jpg" {
            "image/jpeg"
        } else {
            normalized_declared.as_str()
        };
        if canonical_declared != detected_mime {
            return Err(DomainError::Validation(format!(
                "declared content type '{normalized_declared}' does not match detected '{detected_mime}'"
            )));
        }
    }

    Ok((detected_mime, ext))
}

fn detect_image_magic(bytes: &[u8]) -> Option<(&'static str, &'static str)> {
    if bytes.len() >= 3 && bytes[0..3] == [0xFF, 0xD8, 0xFF] {
        return Some(("image/jpeg", "jpg"));
    }
    if bytes.len() >= 8 && &bytes[0..8] == b"\x89PNG\r\n\x1A\n" {
        return Some(("image/png", "png"));
    }
    if bytes.len() >= 6 && (&bytes[0..6] == b"GIF87a" || &bytes[0..6] == b"GIF89a") {
        return Some(("image/gif", "gif"));
    }
    if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        return Some(("image/webp", "webp"));
    }
    None
}

/// Default maximum delivery attempts for durable customer notification outbox records.
pub const DEFAULT_NOTIFICATION_MAX_ATTEMPTS: i32 = 10;

/// Delivery lifecycle status of a persisted notification outbox record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum NotificationStatus {
    Pending,
    Processing,
    Sent,
    DeadLetter,
}

impl_str_enum!(NotificationStatus, "notification status", {
    Pending => "PENDING",
    Processing => "PROCESSING",
    Sent => "SENT",
    DeadLetter => "DEAD_LETTER",
});

impl NotificationStatus {
    /// Returns `true` when the notification has reached a terminal state (`SENT` or `DEAD_LETTER`).
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Sent | Self::DeadLetter)
    }

    /// Returns `true` when an operator may explicitly requeue the notification for delivery.
    pub const fn can_manual_retry(self) -> bool {
        matches!(self, Self::Pending | Self::DeadLetter)
    }
}

/// Outbound delivery channel for customer notifications.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum NotificationChannel {
    Line,
}

impl_str_enum!(NotificationChannel, "notification channel", {
    Line => "LINE",
});

/// Business event category represented by a durable customer notification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum NotificationEventKind {
    RefundSucceeded,
    RefundFailedManualReview,
    ManualResolutionRefunded,
    ManualResolutionRejected,
    AutoRejected,
    HumanRejected,
    PendingHumanReview,
    ApprovalInfoRequested,
    CaseExpired,
    WorkflowUpdate,
}

impl_str_enum!(NotificationEventKind, "notification event kind", {
    RefundSucceeded => "REFUND_SUCCEEDED",
    RefundFailedManualReview => "REFUND_FAILED_MANUAL_REVIEW",
    ManualResolutionRefunded => "MANUAL_RESOLUTION_REFUNDED",
    ManualResolutionRejected => "MANUAL_RESOLUTION_REJECTED",
    AutoRejected => "AUTO_REJECTED",
    HumanRejected => "HUMAN_REJECTED",
    PendingHumanReview => "PENDING_HUMAN_REVIEW",
    ApprovalInfoRequested => "APPROVAL_INFO_REQUESTED",
    CaseExpired => "CASE_EXPIRED",
    WorkflowUpdate => "WORKFLOW_UPDATE",
});

/// Builds the canonical idempotent deduplication key for a case milestone notification.
pub fn canonical_case_notification_dedupe_key(
    case_id: Uuid,
    event_kind: NotificationEventKind,
) -> String {
    format!("case:{case_id}:{}", event_kind.as_str())
}

/// Persisted transactional outbox record for reliable asynchronous customer notification delivery.
///
/// Short-lived LINE `reply_token` values are intentionally never persisted here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotificationOutboxEntry {
    pub id: Uuid,
    pub dedupe_key: String,
    pub case_id: Option<Uuid>,
    pub workflow_id: Option<String>,
    pub trace_id: String,
    pub channel: NotificationChannel,
    pub event_kind: NotificationEventKind,
    pub recipient_id: String,
    pub message: String,
    pub status: NotificationStatus,
    pub attempt_count: i32,
    pub max_attempts: i32,
    pub next_attempt_at: DateTime<Utc>,
    pub locked_until: Option<DateTime<Utc>>,
    pub locked_by: Option<String>,
    pub last_error: Option<String>,
    pub delivered_via: Option<String>,
    pub sent_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Input payload for atomically enqueueing a new customer notification outbox record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewNotificationOutbox {
    pub dedupe_key: String,
    pub case_id: Option<Uuid>,
    pub workflow_id: Option<String>,
    pub trace_id: String,
    pub channel: NotificationChannel,
    pub event_kind: NotificationEventKind,
    pub recipient_id: String,
    pub message: String,
    pub max_attempts: i32,
    pub next_attempt_at: DateTime<Utc>,
}

/// Filter and pagination options for querying notification outbox records.
#[derive(Debug, Clone, Default)]
pub struct NotificationListFilter {
    pub status: Option<NotificationStatus>,
    pub case_id: Option<Uuid>,
    pub recipient_id: Option<String>,
    pub limit: u64,
    pub offset: u64,
}

/// Aggregate queue counts per [`NotificationStatus`] for operational metrics.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotificationStatusCounts {
    pub pending: u64,
    pub processing: u64,
    pub sent: u64,
    pub dead_letter: u64,
}
