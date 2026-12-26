use std::{
    collections::HashMap,
    sync::atomic::{AtomicI64, Ordering},
};

use async_trait::async_trait;
use domain::{
    ActorType, AuditLogEntry, CreateRefundCase, NewAuditLog, RefundCaseRepository, RiskLevel,
};
use metrics_exporter_prometheus::PrometheusBuilder;
use serde_json::json;

use super::*;
use crate::{InMemoryAuditLogRepository, InMemoryRefundCaseRepository};

/// Configurable wrapper over [`InMemoryAuditLogRepository`] supporting fault injection,
/// payload tampering, and temporarily hidden rows for delayed-commit tests.
struct TestAuditRepoWrapper {
    inner: InMemoryAuditLogRepository,
    fail_with: Option<String>,
    tamper_id: Option<i64>,
    hide_id: AtomicI64,
}

impl TestAuditRepoWrapper {
    fn failing(message: &str) -> Self {
        Self {
            inner: InMemoryAuditLogRepository::new(),
            fail_with: Some(message.to_owned()),
            tamper_id: None,
            hide_id: AtomicI64::new(0),
        }
    }

    fn tampering(inner: InMemoryAuditLogRepository, tamper_id: i64) -> Self {
        Self {
            inner,
            fail_with: None,
            tamper_id: Some(tamper_id),
            hide_id: AtomicI64::new(0),
        }
    }

    fn hiding(inner: InMemoryAuditLogRepository, hide_id: i64) -> Self {
        Self {
            inner,
            fail_with: None,
            tamper_id: None,
            hide_id: AtomicI64::new(hide_id),
        }
    }

    fn check_fail(&self) -> Result<(), DomainError> {
        match &self.fail_with {
            Some(msg) => Err(DomainError::Infrastructure(msg.clone())),
            None => Ok(()),
        }
    }

    fn transform_rows(&self, mut rows: Vec<AuditLogEntry>) -> Vec<AuditLogEntry> {
        let hidden = self.hide_id.load(Ordering::Acquire);
        if hidden > 0 {
            rows.retain(|r| r.id != hidden);
        }
        if let Some(tid) = self.tamper_id {
            for row in &mut rows {
                if row.id == tid {
                    row.payload_json = json!({ "tampered": true });
                }
            }
        }
        rows
    }
}

#[async_trait]
impl AuditLogRepository for TestAuditRepoWrapper {
    async fn append(&self, entry: NewAuditLog) -> Result<AuditLogEntry, DomainError> {
        self.check_fail()?;
        self.inner.append(entry).await
    }
    async fn list_by_entity(
        &self,
        entity_type: &str,
        entity_id: &str,
    ) -> Result<Vec<AuditLogEntry>, DomainError> {
        self.check_fail()?;
        self.inner.list_by_entity(entity_type, entity_id).await
    }
    async fn list_by_entity_after_id(
        &self,
        entity_type: &str,
        entity_id: &str,
        after_id: i64,
        limit: u64,
    ) -> Result<Vec<AuditLogEntry>, DomainError> {
        self.check_fail()?;
        self.inner
            .list_by_entity_after_id(entity_type, entity_id, after_id, limit)
            .await
    }
    async fn list_all_ordered(&self, limit: u64) -> Result<Vec<AuditLogEntry>, DomainError> {
        self.check_fail()?;
        self.inner.list_all_ordered(limit).await
    }
    async fn list_after_id(
        &self,
        after_id: i64,
        limit: u64,
    ) -> Result<Vec<AuditLogEntry>, DomainError> {
        self.check_fail()?;
        Ok(self.transform_rows(self.inner.list_after_id(after_id, limit).await?))
    }
    async fn latest_hashes_up_to(
        &self,
        up_to_id: i64,
    ) -> Result<HashMap<i16, String>, DomainError> {
        self.check_fail()?;
        self.inner.latest_hashes_up_to(up_to_id).await
    }
    async fn distinct_shard_ids(&self) -> Result<Vec<i16>, DomainError> {
        self.check_fail()?;
        self.inner.distinct_shard_ids().await
    }
    async fn list_shard_after_id(
        &self,
        shard_id: i16,
        after_id: i64,
        limit: u64,
    ) -> Result<Vec<AuditLogEntry>, DomainError> {
        self.check_fail()?;
        Ok(self.transform_rows(
            self.inner
                .list_shard_after_id(shard_id, after_id, limit)
                .await?,
        ))
    }
    async fn list_by_actions(
        &self,
        actions: &[String],
        after_id: i64,
        before_id: Option<i64>,
        descending: bool,
        limit: u64,
    ) -> Result<Vec<AuditLogEntry>, DomainError> {
        self.check_fail()?;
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
async fn monitor_reports_tamper_without_advancing_cursor_and_preserves_status_on_transient_err() {
    let base_repo = InMemoryAuditLogRepository::new();
    append_sample(&base_repo, 1).await;
    append_sample(&base_repo, 2).await;

    let recorder = PrometheusBuilder::new().build_recorder();
    let handle = recorder.handle();
    let _guard = metrics::set_default_local_recorder(&recorder);

    let mut tamper_monitor = AuditChainMonitor::new(
        Arc::new(TestAuditRepoWrapper::tampering(base_repo, 2)),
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
        Arc::new(TestAuditRepoWrapper::failing("db temporarily unreachable")),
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

    let repo = Arc::new(TestAuditRepoWrapper::hiding(base, first_s0.id));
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
    repo.hide_id.store(0, Ordering::Release);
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

    let checkpoints = Arc::new(crate::audit_checkpoint::InMemoryAuditVerifyCheckpointStore::new());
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
