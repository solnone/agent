//! Durable notification outbox models, channels, event kinds, and queue summaries.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::DomainError;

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

    /// Returns `true` when an operator may explicitly requeue the notification based on status alone.
    ///
    /// For lease-aware requeue checks (including expired `Processing` leases), use
    /// [`NotificationOutboxEntry::plan_requeue`].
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

impl NotificationOutboxEntry {
    /// Validates whether this entry may be manually requeued at `now` and returns the updated
    /// `max_attempts` budget allowing at least `extra_attempts.max(1)` further deliveries.
    pub fn plan_requeue(
        &self,
        now: DateTime<Utc>,
        extra_attempts: i32,
    ) -> Result<i32, DomainError> {
        if self.status == NotificationStatus::Sent {
            return Err(DomainError::Conflict(format!(
                "notification {} has already been delivered",
                self.id
            )));
        }
        if self.status == NotificationStatus::Processing
            && self.locked_until.is_some_and(|until| until > now)
        {
            return Err(DomainError::Conflict(format!(
                "notification {} is currently being delivered by another worker",
                self.id
            )));
        }
        Ok(self
            .max_attempts
            .max(self.attempt_count.saturating_add(extra_attempts.max(1))))
    }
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
