//! Periodic incremental audit hash-chain monitor and operational backlog gauge refresher.

use std::{collections::HashMap, sync::Arc, time::Duration};

use domain::{AuditLogRepository, DomainError, RefundCaseRepository, RefundCaseStatus};
use secrecy::SecretString;
use tokio::sync::watch;
use tracing::{error, info, warn};

use crate::{
    audit::{ShardVerifyState, verify_audit_shards_incremental},
    audit_checkpoint::AuditVerifyCheckpointStore,
    config::AuditMonitorConfig,
    leader_lock::{BackgroundLeaderLock, LeaderLease},
};

const DEFAULT_VERIFY_BATCH_SIZE: u64 = 1_000;

/// Outcome of a single periodic audit chain verification cycle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuditMonitorCycleOutcome {
    /// Window verified cleanly; cursor may have advanced to `last_verified_id`.
    Verified {
        checked_entries: usize,
        last_verified_id: i64,
        has_more: bool,
    },
    /// Cryptographic chain verification failed; immediate operator investigation required.
    TamperDetected { audit_id: i64, reason: String },
    /// Skipped because another replica currently holds the monitor leader lock.
    SkippedNotLeader,
    /// Transient infrastructure/database error occurred; cursor and status gauge preserved.
    TransientError(String),
}

/// Background worker incrementally verifying the tamper-evident audit hash chain and
/// exporting Prometheus health gauges (`audit_chain_verify_status`, `audit_chain_last_verified_id`).
pub struct AuditChainMonitor {
    audit_logs: Arc<dyn AuditLogRepository>,
    hmac_key: Option<SecretString>,
    config: AuditMonitorConfig,
    cases: Option<Arc<dyn RefundCaseRepository>>,
    checkpoint_store: Option<Arc<dyn AuditVerifyCheckpointStore>>,
    leader_lock: Option<Arc<dyn BackgroundLeaderLock>>,
    shard_cursors: HashMap<i16, ShardVerifyState>,
    last_verified_id: i64,
    batch_size: u64,
}

impl AuditChainMonitor {
    /// Creates a monitor verifying entries from the genesis anchor onward.
    pub fn new(
        audit_logs: Arc<dyn AuditLogRepository>,
        hmac_key: Option<SecretString>,
        config: AuditMonitorConfig,
    ) -> Self {
        Self {
            audit_logs,
            hmac_key,
            config,
            cases: None,
            checkpoint_store: None,
            leader_lock: None,
            shard_cursors: HashMap::new(),
            last_verified_id: 0,
            batch_size: DEFAULT_VERIFY_BATCH_SIZE,
        }
    }

    /// Attaches a refund case repository so each cycle also refreshes
    /// `refund_cases_manual_review_backlog`.
    #[must_use]
    pub fn with_case_backlog(mut self, cases: Arc<dyn RefundCaseRepository>) -> Self {
        self.cases = Some(cases);
        self
    }

    /// Attaches a persistent checkpoint store so verification resumes across restarts.
    #[must_use]
    pub fn with_checkpoint_store(
        mut self,
        checkpoint_store: Arc<dyn AuditVerifyCheckpointStore>,
    ) -> Self {
        self.checkpoint_store = Some(checkpoint_store);
        self
    }

    /// Attaches a non-blocking leader lock so only one worker replica sweeps per cycle.
    #[must_use]
    pub fn with_leader_lock(mut self, leader_lock: Arc<dyn BackgroundLeaderLock>) -> Self {
        self.leader_lock = Some(leader_lock);
        self
    }

    /// Returns the highest audit entry ID verified continuously so far.
    pub const fn last_verified_id(&self) -> i64 {
        self.last_verified_id
    }

    /// Executes one incremental verification window and refreshes operational gauges.
    pub async fn run_cycle(&mut self) -> AuditMonitorCycleOutcome {
        let lease = match self.acquire_cycle_lease().await {
            Ok(lease) => lease,
            Err(outcome) => return outcome,
        };

        let outcome = self.run_verification_with_checkpoints().await;
        self.refresh_manual_review_backlog().await;
        if let Some(lease) = lease {
            lease.release().await;
        }
        outcome
    }

    async fn acquire_cycle_lease(
        &self,
    ) -> Result<Option<Box<dyn LeaderLease>>, AuditMonitorCycleOutcome> {
        let Some(lock) = self.leader_lock.as_ref() else {
            return Ok(None);
        };
        match lock.try_acquire().await {
            Ok(Some(lease)) => Ok(Some(lease)),
            Ok(None) => {
                metrics::counter!("audit_chain_verify_skipped_total", "reason" => "not_leader")
                    .increment(1);
                Err(AuditMonitorCycleOutcome::SkippedNotLeader)
            }
            Err(err) => {
                let message = err.to_string();
                warn!(error = %message, "failed to acquire audit monitor leader lock");
                metrics::counter!("audit_chain_verify_errors_total", "kind" => "transient")
                    .increment(1);
                Err(AuditMonitorCycleOutcome::TransientError(message))
            }
        }
    }

    async fn run_verification_with_checkpoints(&mut self) -> AuditMonitorCycleOutcome {
        if let Some(store) = self.checkpoint_store.as_ref() {
            match store.load_all().await {
                Ok(persisted) => self.shard_cursors = persisted,
                Err(err) => {
                    let message = err.to_string();
                    warn!(error = %message, "failed to load audit verification checkpoints");
                    metrics::counter!("audit_chain_verify_errors_total", "kind" => "transient")
                        .increment(1);
                    return AuditMonitorCycleOutcome::TransientError(message);
                }
            }
        }

        let previous_cursors = self.shard_cursors.clone();
        let mut next_cursors = self.shard_cursors.clone();

        match verify_audit_shards_incremental(
            self.audit_logs.as_ref(),
            &mut next_cursors,
            self.config.max_entries_per_tick,
            self.batch_size,
            self.hmac_key.as_ref(),
        )
        .await
        {
            Ok(report) => {
                self.persist_changed_checkpoints(&previous_cursors, &next_cursors)
                    .await;
                self.shard_cursors = next_cursors;
                if let Some(max_id) = self.shard_cursors.values().map(|s| s.last_id).max() {
                    self.last_verified_id = max_id;
                }
                #[allow(clippy::cast_precision_loss)]
                {
                    metrics::gauge!("audit_chain_verify_status").set(1.0);
                    metrics::gauge!("audit_chain_last_verified_id")
                        .set(self.last_verified_id as f64);
                }
                metrics::counter!("audit_chain_verified_entries_total")
                    .increment(report.checked_entries as u64);
                if report.checked_entries > 0 {
                    info!(
                        checked_entries = report.checked_entries,
                        last_verified_id = self.last_verified_id,
                        has_more = report.has_more,
                        "periodic audit chain verification succeeded"
                    );
                }
                AuditMonitorCycleOutcome::Verified {
                    checked_entries: report.checked_entries,
                    last_verified_id: self.last_verified_id,
                    has_more: report.has_more,
                }
            }
            Err(DomainError::TamperDetected { audit_id, reason }) => {
                error!(
                    audit_id,
                    reason = %reason,
                    "CRITICAL: periodic audit chain verification detected tampering"
                );
                metrics::gauge!("audit_chain_verify_status").set(0.0);
                metrics::counter!("audit_chain_verify_errors_total", "kind" => "tamper")
                    .increment(1);
                AuditMonitorCycleOutcome::TamperDetected { audit_id, reason }
            }
            Err(other) => {
                let message = other.to_string();
                warn!(error = %message, "periodic audit chain verification failed transiently");
                metrics::counter!("audit_chain_verify_errors_total", "kind" => "transient")
                    .increment(1);
                AuditMonitorCycleOutcome::TransientError(message)
            }
        }
    }

    async fn persist_changed_checkpoints(
        &self,
        previous: &HashMap<i16, ShardVerifyState>,
        next: &HashMap<i16, ShardVerifyState>,
    ) {
        let Some(store) = self.checkpoint_store.as_ref() else {
            return;
        };
        let changed: HashMap<i16, ShardVerifyState> = next
            .iter()
            .filter(|(shard, state)| previous.get(*shard) != Some(*state))
            .map(|(&shard, state)| (shard, state.clone()))
            .collect();
        if changed.is_empty() {
            return;
        }
        if let Err(err) = store.save_batch(&changed).await {
            warn!(error = %err, "failed to persist audit verification checkpoints");
        }
    }

    async fn refresh_manual_review_backlog(&self) {
        let Some(cases) = self.cases.as_ref() else {
            return;
        };
        match cases
            .count_by_status(RefundCaseStatus::FailedManualReview)
            .await
        {
            Ok(count) => {
                #[allow(clippy::cast_precision_loss)]
                metrics::gauge!("refund_cases_manual_review_backlog").set(count as f64);
            }
            Err(err) => {
                warn!(error = %err, "failed to refresh manual review backlog metric");
            }
        }
    }

    /// Spawns a periodic background loop running until `shutdown_rx` changes.
    /// Runs the first cycle immediately so gauges are populated on startup.
    pub fn spawn_loop(
        mut self,
        mut shutdown_rx: watch::Receiver<bool>,
    ) -> tokio::task::JoinHandle<()> {
        let interval_secs = self.config.interval_secs.max(1);
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(interval_secs));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    _ = interval.tick() => {
                        let _ = self.run_cycle().await;
                    }
                    _ = shutdown_rx.changed() => {
                        break;
                    }
                }
            }
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::collections::HashMap;

    use async_trait::async_trait;
    use domain::{
        ActorType, AuditLogEntry, CreateRefundCase, NewAuditLog, RefundCaseRepository, RiskLevel,
    };
    use metrics_exporter_prometheus::PrometheusBuilder;
    use serde_json::json;

    use super::*;
    use crate::{InMemoryAuditLogRepository, InMemoryRefundCaseRepository};

    struct FailingAuditRepo {
        message: String,
    }

    #[async_trait]
    impl AuditLogRepository for FailingAuditRepo {
        async fn append(&self, _entry: NewAuditLog) -> Result<AuditLogEntry, DomainError> {
            Err(DomainError::Infrastructure(self.message.clone()))
        }
        async fn list_by_entity(
            &self,
            _entity_type: &str,
            _entity_id: &str,
        ) -> Result<Vec<AuditLogEntry>, DomainError> {
            Err(DomainError::Infrastructure(self.message.clone()))
        }
        async fn list_by_entity_after_id(
            &self,
            _entity_type: &str,
            _entity_id: &str,
            _after_id: i64,
            _limit: u64,
        ) -> Result<Vec<AuditLogEntry>, DomainError> {
            Err(DomainError::Infrastructure(self.message.clone()))
        }
        async fn list_all_ordered(&self, _limit: u64) -> Result<Vec<AuditLogEntry>, DomainError> {
            Err(DomainError::Infrastructure(self.message.clone()))
        }
        async fn list_after_id(
            &self,
            _after_id: i64,
            _limit: u64,
        ) -> Result<Vec<AuditLogEntry>, DomainError> {
            Err(DomainError::Infrastructure(self.message.clone()))
        }
        async fn latest_hashes_up_to(
            &self,
            _up_to_id: i64,
        ) -> Result<HashMap<i16, String>, DomainError> {
            Err(DomainError::Infrastructure(self.message.clone()))
        }
        async fn distinct_shard_ids(&self) -> Result<Vec<i16>, DomainError> {
            Err(DomainError::Infrastructure(self.message.clone()))
        }
        async fn list_shard_after_id(
            &self,
            _shard_id: i16,
            _after_id: i64,
            _limit: u64,
        ) -> Result<Vec<AuditLogEntry>, DomainError> {
            Err(DomainError::Infrastructure(self.message.clone()))
        }
        async fn list_by_actions(
            &self,
            _actions: &[String],
            _after_id: i64,
            _before_id: Option<i64>,
            _descending: bool,
            _limit: u64,
        ) -> Result<Vec<AuditLogEntry>, DomainError> {
            Err(DomainError::Infrastructure(self.message.clone()))
        }
    }

    struct TamperedOnceAuditRepo {
        inner: InMemoryAuditLogRepository,
        tamper_id: i64,
    }

    #[async_trait]
    impl AuditLogRepository for TamperedOnceAuditRepo {
        async fn append(&self, entry: NewAuditLog) -> Result<AuditLogEntry, DomainError> {
            self.inner.append(entry).await
        }
        async fn list_by_entity(
            &self,
            entity_type: &str,
            entity_id: &str,
        ) -> Result<Vec<AuditLogEntry>, DomainError> {
            self.inner.list_by_entity(entity_type, entity_id).await
        }
        async fn list_by_entity_after_id(
            &self,
            entity_type: &str,
            entity_id: &str,
            after_id: i64,
            limit: u64,
        ) -> Result<Vec<AuditLogEntry>, DomainError> {
            self.inner
                .list_by_entity_after_id(entity_type, entity_id, after_id, limit)
                .await
        }
        async fn list_all_ordered(&self, limit: u64) -> Result<Vec<AuditLogEntry>, DomainError> {
            self.inner.list_all_ordered(limit).await
        }
        async fn list_after_id(
            &self,
            after_id: i64,
            limit: u64,
        ) -> Result<Vec<AuditLogEntry>, DomainError> {
            let mut rows = self.inner.list_after_id(after_id, limit).await?;
            for row in &mut rows {
                if row.id == self.tamper_id {
                    row.payload_json = json!({ "tampered": true });
                }
            }
            Ok(rows)
        }
        async fn latest_hashes_up_to(
            &self,
            up_to_id: i64,
        ) -> Result<HashMap<i16, String>, DomainError> {
            self.inner.latest_hashes_up_to(up_to_id).await
        }
        async fn distinct_shard_ids(&self) -> Result<Vec<i16>, DomainError> {
            self.inner.distinct_shard_ids().await
        }
        async fn list_shard_after_id(
            &self,
            shard_id: i16,
            after_id: i64,
            limit: u64,
        ) -> Result<Vec<AuditLogEntry>, DomainError> {
            let mut rows = self
                .inner
                .list_shard_after_id(shard_id, after_id, limit)
                .await?;
            for row in &mut rows {
                if row.id == self.tamper_id {
                    row.payload_json = json!({ "tampered": true });
                }
            }
            Ok(rows)
        }
        async fn list_by_actions(
            &self,
            actions: &[String],
            after_id: i64,
            before_id: Option<i64>,
            descending: bool,
            limit: u64,
        ) -> Result<Vec<AuditLogEntry>, DomainError> {
            self.inner
                .list_by_actions(actions, after_id, before_id, descending, limit)
                .await
        }
    }

    async fn append_sample(repo: &InMemoryAuditLogRepository, idx: usize) {
        repo.append(NewAuditLog {
            trace_id: format!("trace-mon-{idx}"),
            workflow_id: None,
            entity_type: "system".to_owned(),
            entity_id: "monitor-test".to_owned(),
            actor_type: ActorType::System,
            actor_id: "test".to_owned(),
            action: format!("ACT_{idx}"),
            payload_json: json!({ "idx": idx }),
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn monitor_advances_cursor_incrementally_and_refreshes_backlog_gauge() {
        let audit_repo = InMemoryAuditLogRepository::new();
        append_sample(&audit_repo, 1).await;
        append_sample(&audit_repo, 2).await;

        let case_repo = InMemoryRefundCaseRepository::new();
        for (idx, status) in [
            (1, RefundCaseStatus::FailedManualReview),
            (2, RefundCaseStatus::FailedManualReview),
            (3, RefundCaseStatus::Refunded),
        ] {
            case_repo
                .create(CreateRefundCase {
                    case_no: format!("CASE-MON-{idx}"),
                    order_id: None,
                    workflow_id: format!("wf-mon-{idx}"),
                    customer_line_id: "U-MON".to_owned(),
                    requested_amount: None,
                    reason: None,
                    status,
                    risk_level: RiskLevel::Low,
                    initiator_user_id: None,
                })
                .await
                .unwrap();
        }

        let recorder = PrometheusBuilder::new().build_recorder();
        let handle = recorder.handle();
        let _guard = metrics::set_default_local_recorder(&recorder);

        let mut monitor = AuditChainMonitor::new(
            Arc::new(audit_repo.clone()),
            None,
            AuditMonitorConfig::default(),
        )
        .with_case_backlog(Arc::new(case_repo));

        let first = monitor.run_cycle().await;
        assert_eq!(
            first,
            AuditMonitorCycleOutcome::Verified {
                checked_entries: 2,
                last_verified_id: 2,
                has_more: false,
            }
        );

        append_sample(&audit_repo, 3).await;
        let second = monitor.run_cycle().await;
        assert_eq!(
            second,
            AuditMonitorCycleOutcome::Verified {
                checked_entries: 1,
                last_verified_id: 3,
                has_more: false,
            }
        );

        let rendered = handle.render();
        assert!(rendered.contains("audit_chain_verify_status 1"));
        assert!(rendered.contains("audit_chain_last_verified_id 3"));
        assert!(rendered.contains("refund_cases_manual_review_backlog 2"));
    }

    #[tokio::test]
    async fn monitor_reports_tamper_without_advancing_cursor_and_preserves_status_on_transient_err()
    {
        let base_repo = InMemoryAuditLogRepository::new();
        append_sample(&base_repo, 1).await;
        append_sample(&base_repo, 2).await;

        let recorder = PrometheusBuilder::new().build_recorder();
        let handle = recorder.handle();
        let _guard = metrics::set_default_local_recorder(&recorder);

        let mut tamper_monitor = AuditChainMonitor::new(
            Arc::new(TamperedOnceAuditRepo {
                inner: base_repo,
                tamper_id: 2,
            }),
            None,
            AuditMonitorConfig::default(),
        );
        let outcome = tamper_monitor.run_cycle().await;
        assert!(matches!(
            outcome,
            AuditMonitorCycleOutcome::TamperDetected { audit_id: 2, .. }
        ));
        assert_eq!(tamper_monitor.last_verified_id(), 0);

        let mut transient_monitor = AuditChainMonitor::new(
            Arc::new(FailingAuditRepo {
                message: "db temporarily unreachable".to_owned(),
            }),
            None,
            AuditMonitorConfig::default(),
        );
        let err_outcome = transient_monitor.run_cycle().await;
        assert!(matches!(
            err_outcome,
            AuditMonitorCycleOutcome::TransientError(_)
        ));
        assert_eq!(transient_monitor.last_verified_id(), 0);

        let rendered = handle.render();
        assert!(rendered.contains("audit_chain_verify_status 0"));
        assert!(rendered.contains(r#"audit_chain_verify_errors_total{kind="tamper"} 1"#));
        assert!(rendered.contains(r#"audit_chain_verify_errors_total{kind="transient"} 1"#));
    }

    struct DelayedRowRepo {
        inner: InMemoryAuditLogRepository,
        hide_id: std::sync::atomic::AtomicI64,
    }

    #[async_trait]
    impl AuditLogRepository for DelayedRowRepo {
        async fn append(&self, entry: NewAuditLog) -> Result<AuditLogEntry, DomainError> {
            self.inner.append(entry).await
        }
        async fn list_by_entity(
            &self,
            entity_type: &str,
            entity_id: &str,
        ) -> Result<Vec<AuditLogEntry>, DomainError> {
            self.inner.list_by_entity(entity_type, entity_id).await
        }
        async fn list_by_entity_after_id(
            &self,
            entity_type: &str,
            entity_id: &str,
            after_id: i64,
            limit: u64,
        ) -> Result<Vec<AuditLogEntry>, DomainError> {
            self.inner
                .list_by_entity_after_id(entity_type, entity_id, after_id, limit)
                .await
        }
        async fn list_all_ordered(&self, limit: u64) -> Result<Vec<AuditLogEntry>, DomainError> {
            self.inner.list_all_ordered(limit).await
        }
        async fn list_after_id(
            &self,
            after_id: i64,
            limit: u64,
        ) -> Result<Vec<AuditLogEntry>, DomainError> {
            self.inner.list_after_id(after_id, limit).await
        }
        async fn latest_hashes_up_to(
            &self,
            up_to_id: i64,
        ) -> Result<HashMap<i16, String>, DomainError> {
            self.inner.latest_hashes_up_to(up_to_id).await
        }
        async fn distinct_shard_ids(&self) -> Result<Vec<i16>, DomainError> {
            self.inner.distinct_shard_ids().await
        }
        async fn list_shard_after_id(
            &self,
            shard_id: i16,
            after_id: i64,
            limit: u64,
        ) -> Result<Vec<AuditLogEntry>, DomainError> {
            let hidden = self.hide_id.load(std::sync::atomic::Ordering::Acquire);
            let rows = self
                .inner
                .list_shard_after_id(shard_id, after_id, limit)
                .await?;
            Ok(rows.into_iter().filter(|r| r.id != hidden).collect())
        }
        async fn list_by_actions(
            &self,
            actions: &[String],
            after_id: i64,
            before_id: Option<i64>,
            descending: bool,
            limit: u64,
        ) -> Result<Vec<AuditLogEntry>, DomainError> {
            self.inner
                .list_by_actions(actions, after_id, before_id, descending, limit)
                .await
        }
    }

    #[tokio::test]
    async fn monitor_verifies_out_of_order_sharded_commits_without_skipping() {
        let base = InMemoryAuditLogRepository::with_shards(4);
        let first_s0 = base
            .append(NewAuditLog {
                trace_id: "t1".to_owned(),
                workflow_id: None,
                entity_type: "order".to_owned(),
                entity_id: "ord-a".to_owned(),
                actor_type: ActorType::System,
                actor_id: "sys".to_owned(),
                action: "A1".to_owned(),
                payload_json: json!({"n": 1}),
            })
            .await
            .unwrap();
        let second_s1 = base
            .append(NewAuditLog {
                trace_id: "t2".to_owned(),
                workflow_id: None,
                entity_type: "user".to_owned(),
                entity_id: "usr-b".to_owned(),
                actor_type: ActorType::System,
                actor_id: "sys".to_owned(),
                action: "B1".to_owned(),
                payload_json: json!({"n": 2}),
            })
            .await
            .unwrap();
        assert!(second_s1.id > first_s0.id);

        let repo = Arc::new(DelayedRowRepo {
            inner: base,
            hide_id: std::sync::atomic::AtomicI64::new(first_s0.id),
        });
        let mut monitor = AuditChainMonitor::new(repo.clone(), None, AuditMonitorConfig::default());

        // Cycle 1 sees only the later ID (second_s1) while first_s0 is uncommitted.
        let c1 = monitor.run_cycle().await;
        assert_eq!(
            c1,
            AuditMonitorCycleOutcome::Verified {
                checked_entries: 1,
                last_verified_id: second_s1.id,
                has_more: false,
            }
        );

        // Once first_s0 commits, cycle 2 still picks it up and verifies it on its own shard!
        repo.hide_id.store(0, std::sync::atomic::Ordering::Release);
        let c2 = monitor.run_cycle().await;
        assert_eq!(
            c2,
            AuditMonitorCycleOutcome::Verified {
                checked_entries: 1,
                last_verified_id: second_s1.id,
                has_more: false,
            }
        );
    }

    #[tokio::test]
    async fn monitor_resumes_from_persisted_checkpoints_across_restart() {
        let audit_repo = InMemoryAuditLogRepository::with_shards(2);
        append_sample(&audit_repo, 1).await;
        append_sample(&audit_repo, 2).await;

        let checkpoints =
            Arc::new(crate::audit_checkpoint::InMemoryAuditVerifyCheckpointStore::new());
        let mut monitor_a = AuditChainMonitor::new(
            Arc::new(audit_repo.clone()),
            None,
            AuditMonitorConfig::default(),
        )
        .with_checkpoint_store(Arc::clone(&checkpoints) as Arc<dyn AuditVerifyCheckpointStore>);

        assert_eq!(
            monitor_a.run_cycle().await,
            AuditMonitorCycleOutcome::Verified {
                checked_entries: 2,
                last_verified_id: 2,
                has_more: false,
            }
        );

        // Fresh monitor simulates a worker restart sharing the same checkpoint store.
        let mut monitor_b = AuditChainMonitor::new(
            Arc::new(audit_repo.clone()),
            None,
            AuditMonitorConfig::default(),
        )
        .with_checkpoint_store(Arc::clone(&checkpoints) as Arc<dyn AuditVerifyCheckpointStore>);

        assert_eq!(
            monitor_b.run_cycle().await,
            AuditMonitorCycleOutcome::Verified {
                checked_entries: 0,
                last_verified_id: 2,
                has_more: false,
            }
        );

        append_sample(&audit_repo, 3).await;
        assert_eq!(
            monitor_b.run_cycle().await,
            AuditMonitorCycleOutcome::Verified {
                checked_entries: 1,
                last_verified_id: 3,
                has_more: false,
            }
        );
    }

    #[tokio::test]
    async fn monitor_skips_cycle_when_another_replica_holds_leader_lock() {
        let audit_repo = InMemoryAuditLogRepository::new();
        append_sample(&audit_repo, 1).await;

        let lock = Arc::new(crate::leader_lock::InMemoryLeaderLock::new());
        let held = lock.try_acquire().await.unwrap().expect("external leader");

        let mut monitor =
            AuditChainMonitor::new(Arc::new(audit_repo), None, AuditMonitorConfig::default())
                .with_leader_lock(Arc::clone(&lock) as Arc<dyn BackgroundLeaderLock>);

        assert_eq!(
            monitor.run_cycle().await,
            AuditMonitorCycleOutcome::SkippedNotLeader
        );
        assert_eq!(monitor.last_verified_id(), 0);

        held.release().await;
        assert_eq!(
            monitor.run_cycle().await,
            AuditMonitorCycleOutcome::Verified {
                checked_entries: 1,
                last_verified_id: 1,
                has_more: false,
            }
        );
    }
}
