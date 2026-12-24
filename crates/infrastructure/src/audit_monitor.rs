//! Periodic incremental audit hash-chain monitor and operational backlog gauge refresher.

use std::{sync::Arc, time::Duration};

use domain::{AuditLogRepository, DomainError, RefundCaseRepository, RefundCaseStatus};
use secrecy::SecretString;
use tokio::sync::watch;
use tracing::{error, info, warn};

use crate::{audit::verify_audit_log_window_with_key, config::AuditMonitorConfig};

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

    /// Returns the highest audit entry ID verified continuously so far.
    pub const fn last_verified_id(&self) -> i64 {
        self.last_verified_id
    }

    /// Executes one incremental verification window and refreshes operational gauges.
    pub async fn run_cycle(&mut self) -> AuditMonitorCycleOutcome {
        let outcome = match verify_audit_log_window_with_key(
            self.audit_logs.as_ref(),
            self.last_verified_id,
            self.config.max_entries_per_tick,
            self.batch_size,
            self.hmac_key.as_ref(),
        )
        .await
        {
            Ok(report) => {
                if let Some(last) = report.last_checked_id {
                    self.last_verified_id = last;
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
        };

        self.refresh_manual_review_backlog().await;
        outcome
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
}
