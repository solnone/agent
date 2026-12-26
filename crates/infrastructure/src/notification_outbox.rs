//! Asynchronous notification outbox delivery service and background relay loop.

use std::sync::Arc;

use chrono::{Duration, Utc};
use domain::{
    ActorType, AuditLogRepository, DomainError, LineNotifier, NewAuditLog, NewNotificationOutbox,
    NotificationOutboxEntry, NotificationOutboxRepository, NotificationStatus,
};
use serde_json::json;
use tokio::sync::watch;
use tracing::{info, warn};
use uuid::Uuid;

use crate::config::NotificationOutboxConfig;

const MAX_ERROR_CHARS: usize = 1_024;
const MAX_BATCHES_PER_TICK: usize = 5;

/// Conditionally starts the background notification outbox relay loop when `config.enabled` is true.
pub fn spawn_notification_outbox_relay(
    config: NotificationOutboxConfig,
    service_label: &str,
    outbox: Arc<dyn NotificationOutboxRepository>,
    notifier: Arc<dyn LineNotifier>,
    audit_logs: Arc<dyn AuditLogRepository>,
    shutdown_rx: watch::Receiver<bool>,
) -> Option<tokio::task::JoinHandle<()>> {
    if !config.enabled {
        info!(
            service = service_label,
            "NOTIFICATION_OUTBOX_ENABLED=false; skipping notification outbox relay"
        );
        return None;
    }
    let relay_service = Arc::new(NotificationOutboxService::new(
        outbox,
        notifier,
        audit_logs,
        format!("{service_label}-outbox-relay-{}", Uuid::now_v7()),
        config,
    ));
    info!(
        service = service_label,
        poll_interval_secs = config.poll_interval_secs,
        batch_size = config.batch_size,
        max_attempts = config.max_attempts,
        "starting notification outbox relay loop"
    );
    Some(relay_service.spawn_relay_loop(shutdown_rx))
}

/// Outcome of a single immediate delivery attempt against an outbox record.
#[derive(Debug, Clone)]
pub enum DeliveryAttemptResult {
    /// Entry was successfully delivered and transitioned to `SENT`.
    Sent(NotificationOutboxEntry),
    /// Entry had already been delivered previously (`SENT`).
    AlreadySent(NotificationOutboxEntry),
    /// Entry is currently leased by another worker and was left untouched.
    Deferred(NotificationOutboxEntry),
    /// Delivery failed transiently and was rescheduled for asynchronous retry.
    FailedRetryable {
        entry: NotificationOutboxEntry,
        error: String,
    },
    /// Dead-lettered after permanent failure or exhausting `max_attempts`.
    DeadLettered {
        entry: NotificationOutboxEntry,
        error: String,
    },
}

impl DeliveryAttemptResult {
    /// Consumes this attempt outcome and returns the underlying outbox record.
    pub fn into_entry(self) -> NotificationOutboxEntry {
        match self {
            Self::Sent(entry)
            | Self::AlreadySent(entry)
            | Self::Deferred(entry)
            | Self::FailedRetryable { entry, .. }
            | Self::DeadLettered { entry, .. } => entry,
        }
    }
}

/// Summary metrics for one relay batch execution.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OutboxBatchSummary {
    pub claimed: usize,
    pub sent: usize,
    pub failed_retryable: usize,
    pub dead_lettered: usize,
}

fn format_uuid_v4_from_bytes(mut bytes: [u8; 16]) -> String {
    // Set version nibble to 4 and RFC 4122 variant bits (10xx).
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Uuid::from_bytes(bytes).hyphenated().to_string()
}

/// Derives a deterministic RFC 4122 `UUIDv4` string suitable for LINE's `X-Line-Retry-Key`
/// header from a persistent notification outbox entry ID.
pub fn line_retry_key_for_notification(notification_id: Uuid) -> String {
    format_uuid_v4_from_bytes(*notification_id.as_bytes())
}

/// Derives a deterministic RFC 4122 `UUIDv4` string suitable for LINE's `X-Line-Retry-Key`
/// header from an arbitrary stable seed (such as a workflow/activity identifier).
pub fn line_retry_key_from_seed(seed: &str) -> String {
    use sha2::{Digest as _, Sha256};

    let digest = Sha256::digest(seed.as_bytes());
    let mut bytes = [0_u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    format_uuid_v4_from_bytes(bytes)
}

/// Computes bounded exponential retry backoff in seconds for the given failed `attempt_count`.
///
/// `attempt_count == 1` returns `base_secs`, doubling each attempt up to `max_secs`.
pub fn compute_retry_backoff_secs(attempt_count: i32, base_secs: u64, max_secs: u64) -> u64 {
    let base = base_secs.max(1);
    let max = max_secs.max(base);
    let shift = u32::try_from(attempt_count.saturating_sub(1).max(0)).unwrap_or(0);
    let capped_shift = shift.min(31);
    base.saturating_mul(1_u64 << capped_shift).min(max)
}

/// Truncates `raw` after PII redaction to at most `MAX_ERROR_CHARS` Unicode scalar values.
fn sanitize_error_message(raw: &str) -> String {
    let redacted = domain::redact_pii_string(raw);
    if redacted.chars().count() <= MAX_ERROR_CHARS {
        redacted
    } else {
        redacted.chars().take(MAX_ERROR_CHARS).collect()
    }
}

/// Service handling fast-path notification delivery, retries, dead-lettering, and relay polling.
#[derive(Clone)]
pub struct NotificationOutboxService {
    repo: Arc<dyn NotificationOutboxRepository>,
    line_notifier: Arc<dyn LineNotifier>,
    audit_logs: Arc<dyn AuditLogRepository>,
    worker_id: String,
    config: NotificationOutboxConfig,
}

impl NotificationOutboxService {
    /// Creates a new [`NotificationOutboxService`].
    pub fn new(
        repo: Arc<dyn NotificationOutboxRepository>,
        line_notifier: Arc<dyn LineNotifier>,
        audit_logs: Arc<dyn AuditLogRepository>,
        worker_id: impl Into<String>,
        config: NotificationOutboxConfig,
    ) -> Self {
        Self {
            repo,
            line_notifier,
            audit_logs,
            worker_id: worker_id.into(),
            config,
        }
    }

    /// Attempts immediate leased delivery for an existing outbox entry ID.
    pub async fn deliver_now(
        &self,
        id: Uuid,
        reply_token: Option<&str>,
    ) -> Result<DeliveryAttemptResult, DomainError> {
        self.deliver_by_id_inner(id, reply_token, None, None).await
    }

    /// Idempotently persists an outbox notification and immediately attempts leased delivery.
    pub async fn enqueue_and_deliver_now(
        &self,
        input: NewNotificationOutbox,
        reply_token: Option<&str>,
        allow_message_override: bool,
    ) -> Result<DeliveryAttemptResult, DomainError> {
        let message_override = allow_message_override.then(|| input.message.clone());
        let (entry, _) = self.repo.enqueue_idempotent(input).await?;
        let entry_id = entry.id;
        self.deliver_by_id_inner(
            entry_id,
            reply_token,
            message_override.as_deref(),
            Some(entry),
        )
        .await
    }

    fn next_lease_owner(&self) -> String {
        format!("{}:{}", self.worker_id, Uuid::now_v7())
    }

    async fn deliver_by_id_inner(
        &self,
        id: Uuid,
        reply_token: Option<&str>,
        updated_message: Option<&str>,
        fallback: Option<NotificationOutboxEntry>,
    ) -> Result<DeliveryAttemptResult, DomainError> {
        let now = Utc::now();
        let lease_owner = self.next_lease_owner();
        let Some(claimed) = self
            .repo
            .claim_by_id_for_immediate_delivery(
                id,
                &lease_owner,
                now,
                self.config.lease_secs,
                updated_message,
            )
            .await?
        else {
            let current = self
                .repo
                .find_by_id(id)
                .await?
                .or(fallback)
                .ok_or_else(|| DomainError::NotFound(format!("notification {id} not found")))?;
            return Ok(if current.status == NotificationStatus::Sent {
                DeliveryAttemptResult::AlreadySent(current)
            } else {
                DeliveryAttemptResult::Deferred(current)
            });
        };

        self.deliver_claimed(claimed, &lease_owner, reply_token)
            .await
    }

    /// Claims and processes one batch of due pending or lease-expired notifications
    /// with bounded concurrency (`OUTBOX_DELIVERY_CONCURRENCY`).
    pub async fn process_due_batch(&self) -> Result<OutboxBatchSummary, DomainError> {
        use futures::StreamExt as _;

        const OUTBOX_DELIVERY_CONCURRENCY: usize = 8;

        let now = Utc::now();
        let lease_owner = self.next_lease_owner();
        let batch = self
            .repo
            .claim_due_batch(
                &lease_owner,
                now,
                self.config.lease_secs,
                self.config.batch_size,
            )
            .await?;

        let mut summary = OutboxBatchSummary {
            claimed: batch.len(),
            ..OutboxBatchSummary::default()
        };

        let lease_owner_ref = lease_owner.as_str();
        let outcomes = futures::stream::iter(batch)
            .map(|entry| async move {
                if entry.locked_until.is_some_and(|until| until <= Utc::now()) {
                    warn!(
                        worker_id = %self.worker_id,
                        outbox_id = %entry.id,
                        "skipping notification outbox entry whose lease expired before delivery started"
                    );
                    return None;
                }
                Some(self.deliver_claimed(entry, lease_owner_ref, None).await)
            })
            .buffer_unordered(OUTBOX_DELIVERY_CONCURRENCY)
            .collect::<Vec<_>>()
            .await;

        for result in outcomes.into_iter().flatten() {
            match result {
                Ok(DeliveryAttemptResult::Sent(_) | DeliveryAttemptResult::AlreadySent(_)) => {
                    summary.sent += 1;
                }
                Ok(DeliveryAttemptResult::FailedRetryable { .. }) => {
                    summary.failed_retryable += 1;
                }
                Ok(DeliveryAttemptResult::DeadLettered { .. }) => {
                    summary.dead_lettered += 1;
                }
                Ok(DeliveryAttemptResult::Deferred(_)) => {}
                Err(err) => {
                    warn!(
                        worker_id = %self.worker_id,
                        error = %err,
                        "failed to finalize notification outbox delivery state"
                    );
                }
            }
        }

        Ok(summary)
    }

    /// Refreshes Prometheus queue depth gauges for all notification outbox statuses.
    async fn refresh_queue_metrics(&self) -> Result<(), DomainError> {
        let counts = self.repo.count_by_status().await?;
        #[allow(clippy::cast_precision_loss)]
        {
            metrics::gauge!("notification_outbox_queue_depth", "status" => "pending")
                .set(counts.pending as f64);
            metrics::gauge!("notification_outbox_queue_depth", "status" => "processing")
                .set(counts.processing as f64);
            metrics::gauge!("notification_outbox_queue_depth", "status" => "sent")
                .set(counts.sent as f64);
            metrics::gauge!("notification_outbox_queue_depth", "status" => "dead_letter")
                .set(counts.dead_letter as f64);
        }
        Ok(())
    }

    /// Spawns a graceful background relay loop draining due notifications until `shutdown_rx` changes.
    pub fn spawn_relay_loop(
        self: Arc<Self>,
        mut shutdown_rx: watch::Receiver<bool>,
    ) -> tokio::task::JoinHandle<()> {
        const METRICS_REFRESH_INTERVAL: std::time::Duration = std::time::Duration::from_secs(30);

        let poll_interval = std::time::Duration::from_secs(self.config.poll_interval_secs.max(1));
        let batch_size = usize::try_from(self.config.batch_size.max(1)).unwrap_or(usize::MAX);

        tokio::spawn(async move {
            let mut interval = tokio::time::interval(poll_interval);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            // Skip immediate startup tick to let DB pools settle on boot.
            interval.tick().await;
            let mut last_metrics_refresh: Option<std::time::Instant> = None;
            loop {
                tokio::select! {
                    _ = interval.tick() => {
                        for _ in 0..MAX_BATCHES_PER_TICK {
                            match self.process_due_batch().await {
                                Ok(summary) => {
                                    if summary.claimed > 0 {
                                        info!(
                                            worker_id = %self.worker_id,
                                            claimed = summary.claimed,
                                            sent = summary.sent,
                                            failed_retryable = summary.failed_retryable,
                                            dead_lettered = summary.dead_lettered,
                                            "processed notification outbox batch"
                                        );
                                    }
                                    if summary.claimed < batch_size {
                                        break;
                                    }
                                }
                                Err(err) => {
                                    warn!(
                                        worker_id = %self.worker_id,
                                        error = %err,
                                        "notification outbox relay batch failed"
                                    );
                                    break;
                                }
                            }
                        }
                        let should_refresh = last_metrics_refresh
                            .is_none_or(|t| t.elapsed() >= METRICS_REFRESH_INTERVAL);
                        if should_refresh {
                            last_metrics_refresh = Some(std::time::Instant::now());
                            if let Err(err) = self.refresh_queue_metrics().await {
                                warn!(
                                    worker_id = %self.worker_id,
                                    error = %err,
                                    "failed to refresh notification outbox metrics"
                                );
                            }
                        }
                    }
                    _ = shutdown_rx.changed() => {
                        break;
                    }
                }
            }
        })
    }

    async fn deliver_claimed(
        &self,
        entry: NotificationOutboxEntry,
        lease_owner: &str,
        reply_token: Option<&str>,
    ) -> Result<DeliveryAttemptResult, DomainError> {
        match self.send_via_line(&entry, reply_token).await {
            Ok(delivered_via) => {
                self.handle_delivery_success(entry.id, lease_owner, delivered_via)
                    .await
            }
            Err(err) => {
                self.handle_delivery_failure(&entry, lease_owner, &err)
                    .await
            }
        }
    }

    async fn handle_delivery_success(
        &self,
        entry_id: Uuid,
        lease_owner: &str,
        delivered_via: &str,
    ) -> Result<DeliveryAttemptResult, DomainError> {
        let updated = self
            .repo
            .mark_sent(entry_id, lease_owner, delivered_via, Utc::now())
            .await?;
        metrics::counter!(
            "notification_outbox_deliveries_total",
            "outcome" => "sent",
            "event_kind" => updated.event_kind.as_str(),
        )
        .increment(1);
        self.append_delivery_audit(
            &updated,
            "CUSTOMER_NOTIFICATION_DELIVERED",
            json!({
                "notification_id": updated.id,
                "dedupe_key": updated.dedupe_key,
                "event_kind": updated.event_kind.as_str(),
                "delivered_via": delivered_via,
                "attempt_count": updated.attempt_count,
            }),
        )
        .await;
        Ok(DeliveryAttemptResult::Sent(updated))
    }

    async fn handle_delivery_failure(
        &self,
        entry: &NotificationOutboxEntry,
        lease_owner: &str,
        err: &DomainError,
    ) -> Result<DeliveryAttemptResult, DomainError> {
        let permanent = matches!(err, DomainError::Validation(_));
        let sanitized = sanitize_error_message(&err.to_string());
        let failed_at = Utc::now();
        let next_attempt_num = entry.attempt_count.saturating_add(1);
        let backoff_secs = compute_retry_backoff_secs(
            next_attempt_num,
            self.config.base_backoff_secs,
            self.config.max_backoff_secs,
        );
        let backoff_i64 = i64::try_from(backoff_secs).unwrap_or(i64::MAX);
        let next_attempt_at = failed_at + Duration::seconds(backoff_i64);

        let updated = self
            .repo
            .mark_attempt_failed(
                entry.id,
                lease_owner,
                &sanitized,
                next_attempt_at,
                permanent,
                failed_at,
            )
            .await?;

        if updated.status == NotificationStatus::DeadLetter {
            metrics::counter!(
                "notification_outbox_deliveries_total",
                "outcome" => "dead_lettered",
                "event_kind" => updated.event_kind.as_str(),
            )
            .increment(1);
            self.append_delivery_audit(
                &updated,
                "CUSTOMER_NOTIFICATION_DEAD_LETTERED",
                json!({
                    "notification_id": updated.id,
                    "dedupe_key": updated.dedupe_key,
                    "event_kind": updated.event_kind.as_str(),
                    "attempt_count": updated.attempt_count,
                    "permanent": permanent,
                    "error": sanitized,
                }),
            )
            .await;
            Ok(DeliveryAttemptResult::DeadLettered {
                entry: updated,
                error: sanitized,
            })
        } else {
            metrics::counter!(
                "notification_outbox_deliveries_total",
                "outcome" => "retry_scheduled",
                "event_kind" => updated.event_kind.as_str(),
            )
            .increment(1);
            Ok(DeliveryAttemptResult::FailedRetryable {
                entry: updated,
                error: sanitized,
            })
        }
    }

    async fn send_via_line(
        &self,
        entry: &NotificationOutboxEntry,
        reply_token: Option<&str>,
    ) -> Result<&'static str, DomainError> {
        if let Some(token) = reply_token {
            match self.line_notifier.reply_text(token, &entry.message).await {
                Ok(()) => return Ok("LINE_REPLY"),
                Err(err) => {
                    warn!(
                        notification_id = %entry.id,
                        error = %err,
                        "LINE reply_token expired or failed; falling back to push_text"
                    );
                }
            }
        }
        let retry_key = line_retry_key_for_notification(entry.id);
        self.line_notifier
            .push_text_with_retry_key(&entry.recipient_id, &entry.message, Some(&retry_key))
            .await?;
        Ok("LINE_PUSH")
    }

    async fn append_delivery_audit(
        &self,
        entry: &NotificationOutboxEntry,
        action: &str,
        payload_json: serde_json::Value,
    ) {
        let (entity_type, entity_id) = match entry.case_id {
            Some(cid) => ("refund_case".to_owned(), cid.to_string()),
            None => ("notification_outbox".to_owned(), entry.id.to_string()),
        };
        if let Err(err) = self
            .audit_logs
            .append(NewAuditLog {
                trace_id: entry.trace_id.clone(),
                workflow_id: entry.workflow_id.clone(),
                entity_type,
                entity_id,
                actor_type: ActorType::System,
                actor_id: self.worker_id.clone(),
                action: action.to_owned(),
                payload_json,
            })
            .await
        {
            warn!(
                notification_id = %entry.id,
                action,
                error = %err,
                "failed to append notification outbox audit log"
            );
        }
    }
}
