//! Periodic leader-elected background garbage collection for expired API state and orphan blobs.

use std::{future::Future, sync::Arc, time::Duration};

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use domain::{
    AttachmentStorage, AuditLogRepository, CaseAttachmentRepository, DomainError, IdempotencyStore,
    NotificationOutboxRepository, RateLimitStore, TokenRevocationStore,
};
use infrastructure::{AttachmentIngestionService, BackgroundLeaderLock};
use tokio::sync::watch;
use tracing::{info, warn};

pub(crate) const BACKGROUND_GC_INTERVAL_SECS: u64 = 900;
pub(crate) const BACKGROUND_GC_BATCH_LIMIT: u64 = 1_000;
const BACKGROUND_GC_MAX_BATCHES_PER_TICK: usize = 10;

pub(crate) struct BackgroundGcTargets {
    pub(crate) leader_lock: Arc<dyn BackgroundLeaderLock>,
    pub(crate) idempotency: Arc<dyn IdempotencyStore>,
    pub(crate) rate_limits: Arc<dyn RateLimitStore>,
    pub(crate) token_revocations: Arc<dyn TokenRevocationStore>,
    pub(crate) notification_outbox: Arc<dyn NotificationOutboxRepository>,
    pub(crate) attachments: Arc<dyn CaseAttachmentRepository>,
    pub(crate) attachment_storage: Arc<dyn AttachmentStorage>,
    pub(crate) audit_logs: Arc<dyn AuditLogRepository>,
    pub(crate) outbox_retention_days: u64,
    pub(crate) orphan_attachment_retention_days: u64,
}

async fn drain_gc_table<F, Fut>(label: &'static str, mut purge_once: F)
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<u64, DomainError>>,
{
    let mut total = 0_u64;
    for _ in 0..BACKGROUND_GC_MAX_BATCHES_PER_TICK {
        match purge_once().await {
            Ok(purged) => {
                total = total.saturating_add(purged);
                if purged < BACKGROUND_GC_BATCH_LIMIT {
                    break;
                }
            }
            Err(err) => {
                warn!(target = label, error = %err, "background GC purge failed");
                break;
            }
        }
    }
    if total > 0 {
        info!(
            purged = total,
            target = label,
            "background GC purged records"
        );
    }
}

pub(crate) async fn run_background_gc_cycle(targets: &BackgroundGcTargets, now: DateTime<Utc>) {
    let lease = match targets.leader_lock.try_acquire().await {
        Ok(Some(lease)) => lease,
        Ok(None) => {
            tracing::debug!("skipping background GC cycle; another replica holds the leader lock");
            metrics::counter!("background_gc_skipped_total", "reason" => "not_leader").increment(1);
            return;
        }
        Err(err) => {
            warn!(error = %err, "failed to acquire background GC leader lock; skipping cycle");
            return;
        }
    };

    drain_gc_table("idempotency_keys", || {
        targets
            .idempotency
            .purge_expired(now, BACKGROUND_GC_BATCH_LIMIT)
    })
    .await;
    drain_gc_table("rate_limit_buckets", || {
        targets
            .rate_limits
            .purge_expired(now, BACKGROUND_GC_BATCH_LIMIT)
    })
    .await;
    drain_gc_table("revoked_tokens", || {
        targets
            .token_revocations
            .purge_expired(now, BACKGROUND_GC_BATCH_LIMIT)
    })
    .await;

    let outbox_days = i64::try_from(targets.outbox_retention_days).unwrap_or(30);
    let outbox_cutoff = now - ChronoDuration::days(outbox_days);
    drain_gc_table("notification_outbox", || {
        targets
            .notification_outbox
            .purge_terminal_before(outbox_cutoff, BACKGROUND_GC_BATCH_LIMIT)
    })
    .await;

    let orphan_days = i64::try_from(targets.orphan_attachment_retention_days).unwrap_or(7);
    let orphan_cutoff = now - ChronoDuration::days(orphan_days);
    let attachment_gc = AttachmentIngestionService::new(
        Arc::clone(&targets.attachments),
        Arc::clone(&targets.attachment_storage),
        Arc::clone(&targets.audit_logs),
    );
    drain_gc_table("orphan_case_attachments", || {
        attachment_gc.purge_expired_orphans(orphan_cutoff, BACKGROUND_GC_BATCH_LIMIT)
    })
    .await;

    lease.release().await;
}

pub(crate) fn spawn_background_gc_task(
    targets: BackgroundGcTargets,
    mut shutdown_rx: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(BACKGROUND_GC_INTERVAL_SECS));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // Skip immediate startup tick so normal boot doesn't contend on cold connections.
        interval.tick().await;
        loop {
            tokio::select! {
                _ = interval.tick() => {
                    run_background_gc_cycle(&targets, Utc::now()).await;
                }
                _ = shutdown_rx.changed() => {
                    break;
                }
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn background_gc_cycle_skips_when_leader_lock_held_and_runs_after_release() {
        let lock = Arc::new(infrastructure::InMemoryLeaderLock::new());
        let attachments = Arc::new(infrastructure::InMemoryCaseAttachmentRepository::new());
        let storage = Arc::new(infrastructure::InMemoryAttachmentStorage::new());
        let now = Utc::now();

        let orphan = attachments
            .create(domain::CreateCaseAttachment {
                case_id: None,
                workflow_id: "wf-gc-test".to_owned(),
                customer_line_id: "U-GC".to_owned(),
                line_message_id: "msg-gc-1".to_owned(),
                content_type: "image/png".to_owned(),
                size_bytes: 4,
                sha256: "0".repeat(64),
                storage_key: "evidence/U-GC/old.png".to_owned(),
            })
            .await
            .unwrap();
        storage
            .put("evidence/U-GC/old.png", "image/png", vec![1, 2, 3, 4])
            .await
            .unwrap();
        assert_eq!(
            attachments
                .list_orphans_older_than(now + ChronoDuration::seconds(1), 10)
                .await
                .unwrap()
                .len(),
            1
        );

        let targets = BackgroundGcTargets {
            leader_lock: Arc::clone(&lock) as Arc<dyn BackgroundLeaderLock>,
            idempotency: Arc::new(infrastructure::InMemoryIdempotencyStore::new()),
            rate_limits: Arc::new(infrastructure::InMemoryRateLimitStore::new()),
            token_revocations: Arc::new(infrastructure::InMemoryTokenRevocationStore::new()),
            notification_outbox: Arc::new(
                infrastructure::InMemoryNotificationOutboxRepository::new(),
            ),
            attachments: Arc::clone(&attachments) as Arc<dyn CaseAttachmentRepository>,
            attachment_storage: Arc::clone(&storage) as Arc<dyn AttachmentStorage>,
            audit_logs: Arc::new(infrastructure::InMemoryAuditLogRepository::new()),
            outbox_retention_days: 30,
            orphan_attachment_retention_days: 7,
        };

        // Use a future `now` so the newly created orphan falls past the 7-day retention window.
        let future_now = now + ChronoDuration::days(10);
        let held = lock.try_acquire().await.unwrap().expect("external leader");
        run_background_gc_cycle(&targets, future_now).await;
        assert!(attachments.find_by_id(orphan.id).await.unwrap().is_some());
        assert!(
            storage
                .get("evidence/U-GC/old.png")
                .await
                .unwrap()
                .is_some()
        );
        held.release().await;

        run_background_gc_cycle(&targets, future_now).await;
        assert!(attachments.find_by_id(orphan.id).await.unwrap().is_none());
        assert!(
            storage
                .get("evidence/U-GC/old.png")
                .await
                .unwrap()
                .is_none()
        );
    }
}
