//! Idempotency, audit, revocation, rate-limit, session-lock, and outbox ports.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use uuid::Uuid;

use crate::{
    error::DomainError,
    model::{
        AuditLogEntry, NewAuditLog, NewNotificationOutbox, NotificationListFilter,
        NotificationOutboxEntry, NotificationStatusCounts,
    },
};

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
