//! Port traits defining boundaries between pure domain logic and infrastructure adapters.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

use crate::{
    error::DomainError,
    model::{
        ApprovalDecisionKind, ApprovalTask, AuditLogEntry, ManualResolutionKind, NewAuditLog,
        NewNotificationOutbox, NotificationListFilter, NotificationOutboxEntry,
        NotificationStatusCounts, Order, OrderStatus, RefundCase, RefundCaseStatus,
        RefundTransaction, RefundTxStatus, RiskLevel, User, UserRole,
    },
    money::Money,
};

/// Request sent to an external payment gateway for executing a refund.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatewayRefundRequest {
    pub provider_idempotency_key: String,
    pub order_no: String,
    pub amount: Money,
    pub reason: String,
}

/// Confirmed response returned by a payment gateway after executing a refund.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatewayRefundResponse {
    pub provider_tx_id: String,
    pub settled_at: DateTime<Utc>,
}

/// Status returned when querying a payment gateway by `provider_idempotency_key`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum GatewayQueryResult {
    /// Gateway confirmed the refund completed under this idempotency key.
    FoundSucceeded {
        provider_tx_id: String,
        amount_minor: i64,
    },
    /// Gateway recorded a permanent failure for this idempotency key.
    FoundFailed { reason: String },
    /// Gateway has no record of this idempotency key (safe to retry).
    NotFound,
}

/// Errors emitted by payment gateway adapters, distinguishing unknown timeout outcomes.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum GatewayError {
    /// Network timeout or truncated response; gateway state is unknown and MUST be reconciled.
    #[error("gateway timeout with unknown outcome: {0}")]
    TimeoutUnknownOutcome(String),

    /// Gateway explicitly reported transient unavailability (e.g. HTTP 503).
    #[error("gateway transiently unavailable: {0}")]
    TransientUnavailable(String),

    /// Gateway permanently rejected the refund request.
    #[error("gateway permanently declined refund: {0}")]
    PermanentDecline(String),
}

/// Result of attempting to acquire an idempotency slot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdempotencyBeginResult {
    /// Caller owns the in-progress lock fenced by `lease_token` and must either
    /// `complete` or `release` it using that token.
    Acquired { lease_token: Uuid },
    /// Request with matching key and payload hash already completed; replay cached response.
    Replay {
        response_status: i16,
        response_body: serde_json::Value,
    },
}

/// Partial update fields for modifying an internal user account.
#[derive(Debug, Clone, Default)]
pub struct UpdateUserCommand {
    pub role: Option<UserRole>,
    pub is_active: Option<bool>,
    pub password_hash: Option<String>,
    pub mfa_reset: bool,
}

/// Persistence port for internal user accounts.
#[async_trait]
pub trait UserRepository: Send + Sync {
    async fn find_by_email(&self, email: &str) -> Result<Option<User>, DomainError>;
    async fn find_by_id(&self, id: Uuid) -> Result<Option<User>, DomainError>;
    async fn list(&self, limit: u64, offset: u64) -> Result<Vec<User>, DomainError>;
    async fn create(
        &self,
        email: &str,
        password_hash: &str,
        role: UserRole,
    ) -> Result<User, DomainError>;
    async fn update(&self, id: Uuid, patch: UpdateUserCommand) -> Result<User, DomainError>;
    /// Stores an encrypted pending TOTP secret for an account that has not yet enabled MFA.
    async fn set_pending_mfa_secret(
        &self,
        id: Uuid,
        encrypted_secret: String,
    ) -> Result<User, DomainError>;
    /// Activates MFA using the previously stored pending secret, records `verified_step`,
    /// and bumps `token_version` to invalidate pre-MFA JWTs.
    async fn enable_mfa(&self, id: Uuid, verified_step: i64) -> Result<User, DomainError>;
    /// Disables MFA, wipes the encrypted secret and last-used step, and bumps `token_version`.
    async fn disable_mfa(&self, id: Uuid) -> Result<User, DomainError>;
    /// Atomically advances `mfa_last_used_step` to `step` when `step` is strictly newer than the
    /// previously accepted step. Returns `Ok(false)` on replay or disabled MFA.
    async fn consume_mfa_step(&self, id: Uuid, step: i64) -> Result<bool, DomainError>;
}

/// Persistence port for customer orders.
#[async_trait]
pub trait OrderRepository: Send + Sync {
    async fn find_by_id(&self, id: Uuid) -> Result<Option<Order>, DomainError>;
    async fn find_by_order_no(&self, order_no: &str) -> Result<Option<Order>, DomainError>;
    async fn find_by_order_no_for_customer(
        &self,
        order_no: &str,
        customer_line_id: &str,
    ) -> Result<Option<Order>, DomainError>;
    async fn list_by_customer(&self, customer_line_id: &str) -> Result<Vec<Order>, DomainError>;
    /// Lists orders for `customer_line_id`, ordered newest first by `(created_at DESC, id DESC)`,
    /// with SQL-level offset pagination.
    async fn list_by_customer_paginated(
        &self,
        customer_line_id: &str,
        limit: u64,
        offset: u64,
    ) -> Result<Vec<Order>, DomainError>;
    async fn create(
        &self,
        order_no: &str,
        customer_line_id: &str,
        amount: Money,
        status: OrderStatus,
        shipped_at: Option<DateTime<Utc>>,
    ) -> Result<Order, DomainError>;
    /// Atomically locks the order row (`SELECT ... FOR UPDATE`), verifies balance, and applies refund.
    async fn apply_refund_locked(
        &self,
        order_id: Uuid,
        refund_amount: Money,
    ) -> Result<Order, DomainError>;
}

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

/// Distributed/DB-backed idempotency store port.
#[async_trait]
pub trait IdempotencyStore: Send + Sync {
    /// Reserves `(scope, key)` in `InProgress` state with a short `lease_secs` duration
    /// so crashed workers cannot lock out retries for the full completed cache TTL.
    async fn begin(
        &self,
        scope: &str,
        key: &str,
        request_hash: &str,
        lease_secs: i64,
    ) -> Result<IdempotencyBeginResult, DomainError>;

    /// Marks `(scope, key)` as `Completed` if `lease_token` still owns the `InProgress` slot,
    /// promoting its expiration to `ttl_secs` from now.
    async fn complete(
        &self,
        scope: &str,
        key: &str,
        lease_token: Uuid,
        response_status: i16,
        response_body: serde_json::Value,
        ttl_secs: i64,
    ) -> Result<(), DomainError>;

    /// Releases `(scope, key)` if `lease_token` still owns the `InProgress` slot.
    async fn release(&self, scope: &str, key: &str, lease_token: Uuid) -> Result<(), DomainError>;

    /// Deletes up to `batch_limit` expired idempotency entries (`expires_at <= now`).
    async fn purge_expired(&self, now: DateTime<Utc>, batch_limit: u64)
    -> Result<u64, DomainError>;
}

/// Append-only tamper-evident audit log repository port.
#[async_trait]
pub trait AuditLogRepository: Send + Sync {
    async fn append(&self, entry: NewAuditLog) -> Result<AuditLogEntry, DomainError>;
    async fn list_by_entity(
        &self,
        entity_type: &str,
        entity_id: &str,
    ) -> Result<Vec<AuditLogEntry>, DomainError>;
    /// Lists up to `limit` audit entries for `(entity_type, entity_id)` with `id > after_id` ordered ascending.
    async fn list_by_entity_after_id(
        &self,
        entity_type: &str,
        entity_id: &str,
        after_id: i64,
        limit: u64,
    ) -> Result<Vec<AuditLogEntry>, DomainError>;
    async fn list_all_ordered(&self, limit: u64) -> Result<Vec<AuditLogEntry>, DomainError>;
    /// Lists up to `limit` audit entries with `id > after_id` ordered by ascending `id`.
    async fn list_after_id(
        &self,
        after_id: i64,
        limit: u64,
    ) -> Result<Vec<AuditLogEntry>, DomainError>;
    /// Returns the latest `entry_hash` per `shard_id` among entries with `id <= up_to_id`.
    async fn latest_hashes_up_to(
        &self,
        up_to_id: i64,
    ) -> Result<std::collections::HashMap<i16, String>, DomainError>;
    /// Lists distinct `shard_id` values currently present in the audit log, ordered ascending.
    async fn distinct_shard_ids(&self) -> Result<Vec<i16>, DomainError>;
    /// Lists up to `limit` audit entries matching any action in `actions`,
    /// optionally bounded by `after_id` (`id > after_id` when `> 0`) and `before_id` (`id < before_id`),
    /// ordered newest first when `descending` is `true` or oldest first otherwise.
    async fn list_by_actions(
        &self,
        actions: &[String],
        after_id: i64,
        before_id: Option<i64>,
        descending: bool,
        limit: u64,
    ) -> Result<Vec<AuditLogEntry>, DomainError>;
    /// Lists up to `limit` audit entries on `shard_id` with `id > after_id` ordered by ascending `id`.
    async fn list_shard_after_id(
        &self,
        shard_id: i16,
        after_id: i64,
        limit: u64,
    ) -> Result<Vec<AuditLogEntry>, DomainError>;
}

/// External payment gateway port supporting both execution and timeout reconciliation.
#[async_trait]
pub trait PaymentGateway: Send + Sync {
    async fn execute_refund(
        &self,
        req: GatewayRefundRequest,
    ) -> Result<GatewayRefundResponse, GatewayError>;

    async fn query_refund_by_idempotency_key(
        &self,
        provider_idempotency_key: &str,
    ) -> Result<GatewayQueryResult, GatewayError>;
}

/// LINE Messaging API notification port.
#[async_trait]
pub trait LineNotifier: Send + Sync {
    async fn reply_text(&self, reply_token: &str, text: &str) -> Result<(), DomainError>;
    async fn push_text(&self, customer_line_id: &str, text: &str) -> Result<(), DomainError>;

    /// Pushes a text message with an optional `X-Line-Retry-Key` `UUIDv4` for idempotency.
    async fn push_text_with_retry_key(
        &self,
        customer_line_id: &str,
        text: &str,
        _retry_key: Option<&str>,
    ) -> Result<(), DomainError> {
        self.push_text(customer_line_id, text).await
    }
}

/// LINE Messaging API binary content retrieval port.
#[async_trait]
pub trait LineContentFetcher: Send + Sync {
    async fn fetch_message_content(
        &self,
        message_id: &str,
    ) -> Result<crate::model::DownloadedLineContent, DomainError>;
}

/// Persistence port for customer-uploaded case evidence attachments.
#[async_trait]
pub trait CaseAttachmentRepository: Send + Sync {
    async fn create(
        &self,
        input: crate::model::CreateCaseAttachment,
    ) -> Result<crate::model::CaseAttachment, DomainError>;
    async fn find_by_id(
        &self,
        id: Uuid,
    ) -> Result<Option<crate::model::CaseAttachment>, DomainError>;
    async fn find_by_line_message_id(
        &self,
        line_message_id: &str,
    ) -> Result<Option<crate::model::CaseAttachment>, DomainError>;
    async fn list_by_case(
        &self,
        case_id: Uuid,
    ) -> Result<Vec<crate::model::CaseAttachment>, DomainError>;
    /// Batch-loads attachments linked to any of `case_ids`.
    async fn list_by_case_ids(
        &self,
        case_ids: &[Uuid],
    ) -> Result<Vec<crate::model::CaseAttachment>, DomainError>;
    async fn list_by_workflow(
        &self,
        workflow_id: &str,
    ) -> Result<Vec<crate::model::CaseAttachment>, DomainError>;
    /// Batch-loads attachments associated with any of `workflow_ids`.
    async fn list_by_workflow_ids(
        &self,
        workflow_ids: &[String],
    ) -> Result<Vec<crate::model::CaseAttachment>, DomainError>;
    async fn link_workflow_attachments_to_case(
        &self,
        workflow_id: &str,
        case_id: Uuid,
    ) -> Result<u64, DomainError>;

    /// Lists up to `batch_limit` unlinked attachments (`case_id IS NULL`) created at or before `cutoff`.
    async fn list_orphans_older_than(
        &self,
        cutoff: DateTime<Utc>,
        batch_limit: u64,
    ) -> Result<Vec<crate::model::CaseAttachment>, DomainError>;

    /// Deletes an unlinked (`case_id IS NULL`) attachment record by ID.
    /// Returns `Ok(false)` if absent or already linked to a case.
    async fn delete_unlinked_by_id(&self, id: Uuid) -> Result<bool, DomainError>;
}

/// Pluggable binary object storage port for case evidence attachments.
#[async_trait]
pub trait AttachmentStorage: Send + Sync {
    async fn put(
        &self,
        storage_key: &str,
        content_type: &str,
        bytes: Vec<u8>,
    ) -> Result<(), DomainError>;
    async fn get(&self, storage_key: &str) -> Result<Option<Vec<u8>>, DomainError>;
    /// Deletes `storage_key` idempotently; returns `Ok(true)` if removed or `Ok(false)` if absent.
    async fn delete(&self, storage_key: &str) -> Result<bool, DomainError>;
}

/// Distributed/DB-backed store tracking explicitly revoked JWT IDs (`jti`) until expiration.
#[async_trait]
pub trait TokenRevocationStore: Send + Sync {
    /// Records `jti` as revoked until `expires_at` (idempotent).
    async fn revoke(&self, jti: Uuid, expires_at: DateTime<Utc>) -> Result<(), DomainError>;
    /// Returns `true` when `jti` is currently revoked and not yet expired.
    async fn is_revoked(&self, jti: Uuid) -> Result<bool, DomainError>;
    /// Deletes up to `batch_limit` expired revocation entries (`expires_at <= now`).
    async fn purge_expired(&self, now: DateTime<Utc>, batch_limit: u64)
    -> Result<u64, DomainError>;
}

/// Pluggable distributed rate-limit store (`PostgreSQL` for multi-replica, in-memory for tests).
#[async_trait]
pub trait RateLimitStore: Send + Sync {
    /// Atomically checks and increments all `(bucket_key, max_attempts)` entries for `window_secs`.
    /// If any bucket is at or above its limit, none of the buckets are incremented.
    async fn check_and_record_many(
        &self,
        buckets: &[(&str, u32)],
        window_secs: u64,
    ) -> Result<crate::model::RateLimitDecision, DomainError>;

    /// Purges expired rate-limit buckets in bounded batches.
    async fn purge_expired(&self, now: DateTime<Utc>, batch_limit: u64)
    -> Result<u64, DomainError>;
}

/// Guard holding a per-customer distributed routing lock until released or dropped.
#[async_trait]
pub trait SessionLockGuard: Send + Sync {
    /// Explicitly releases the underlying lock cleanly (for example rolling back a PG advisory-lock tx).
    async fn release(self: Box<Self>);
}

/// Pluggable per-customer distributed mutex serializing `session_router` + workflow dispatch
/// across replicas so concurrent LINE messages for the same customer do not split workflows.
#[async_trait]
pub trait CustomerSessionLock: Send + Sync {
    /// Acquires an exclusive lock scoped to `customer_line_id`.
    async fn acquire(
        &self,
        customer_line_id: &str,
    ) -> Result<Box<dyn SessionLockGuard>, DomainError>;
}

/// Persistent transactional outbox port for reliable asynchronous customer notification delivery.
#[async_trait]
pub trait NotificationOutboxRepository: Send + Sync {
    /// Inserts a notification idempotently by `dedupe_key`.
    /// Returns `(entry, true)` when inserted or `(existing, false)` when already present.
    async fn enqueue_idempotent(
        &self,
        input: NewNotificationOutbox,
    ) -> Result<(NotificationOutboxEntry, bool), DomainError>;

    async fn find_by_id(&self, id: Uuid) -> Result<Option<NotificationOutboxEntry>, DomainError>;

    async fn find_by_dedupe_key(
        &self,
        dedupe_key: &str,
    ) -> Result<Option<NotificationOutboxEntry>, DomainError>;

    async fn list_filtered(
        &self,
        filter: NotificationListFilter,
    ) -> Result<Vec<NotificationOutboxEntry>, DomainError>;

    async fn list_by_case(
        &self,
        case_id: Uuid,
    ) -> Result<Vec<NotificationOutboxEntry>, DomainError>;

    /// Atomically leases up to `batch_size` due `PENDING` or expired `PROCESSING` entries.
    async fn claim_due_batch(
        &self,
        worker_id: &str,
        now: DateTime<Utc>,
        lease_secs: i64,
        batch_size: u64,
    ) -> Result<Vec<NotificationOutboxEntry>, DomainError>;

    /// Atomically leases a single `PENDING` or lease-expired `PROCESSING` entry for fast-path delivery.
    /// When `updated_message` is `Some` and `attempt_count == 0`, updates the stored message text.
    async fn claim_by_id_for_immediate_delivery(
        &self,
        id: Uuid,
        worker_id: &str,
        now: DateTime<Utc>,
        lease_secs: i64,
        updated_message: Option<&str>,
    ) -> Result<Option<NotificationOutboxEntry>, DomainError>;

    /// Marks a leased entry `SENT` using `worker_id` lease fencing.
    async fn mark_sent(
        &self,
        id: Uuid,
        worker_id: &str,
        delivered_via: &str,
        sent_at: DateTime<Utc>,
    ) -> Result<NotificationOutboxEntry, DomainError>;

    /// Records a failed delivery attempt using `worker_id` lease fencing.
    /// Moves to `DEAD_LETTER` when `permanent` or `attempt_count + 1 >= max_attempts`.
    async fn mark_attempt_failed(
        &self,
        id: Uuid,
        worker_id: &str,
        error_message: &str,
        next_attempt_at: DateTime<Utc>,
        permanent: bool,
        failed_at: DateTime<Utc>,
    ) -> Result<NotificationOutboxEntry, DomainError>;

    /// Requeues a `PENDING`, `DEAD_LETTER`, or lease-expired `PROCESSING` notification for immediate retry.
    async fn requeue_for_retry(
        &self,
        id: Uuid,
        now: DateTime<Utc>,
        extra_attempts: i32,
    ) -> Result<NotificationOutboxEntry, DomainError>;

    /// Returns aggregate counts of outbox entries per lifecycle status.
    async fn count_by_status(&self) -> Result<NotificationStatusCounts, DomainError>;

    /// Deletes up to `batch_limit` terminal (`SENT` / `DEAD_LETTER`) rows updated at or before `cutoff`.
    async fn purge_terminal_before(
        &self,
        cutoff: DateTime<Utc>,
        batch_limit: u64,
    ) -> Result<u64, DomainError>;
}
