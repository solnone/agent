//! Periodic incremental audit hash-chain monitor and operational backlog gauge refresher.

#[cfg(test)]
mod tests;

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
