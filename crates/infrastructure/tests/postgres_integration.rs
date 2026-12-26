//! Live `PostgreSQL` integration tests verifying migrations, row locking,
//! concurrent idempotency locking, optimistic case updates, approval tasks,
//! refund transactions, hash-chained audit logs, and immutability triggers.

use std::sync::Arc;

use chrono::{Duration, Utc};
use domain::{
    ActorType, ApprovalDecisionKind, ApprovalStatus, ApprovalTaskRepository, AuditLogRepository,
    CaseAttachmentRepository, CreateRefundCase, Currency, DomainError, IdempotencyBeginResult,
    IdempotencyStore, ManualResolutionKind, ManualResolveCaseCommand, Money, NewAuditLog, Order,
    OrderRepository, OrderStatus, RefundCaseRepository, RefundCaseStatus,
    RefundSettlementRepository, RefundTransactionRepository, RefundTxStatus, RiskLevel,
    UserRepository, UserRole,
};
use infrastructure::{
    ExecuteRefundCommand, ExecuteRefundOutcome, FaultMode, MockPaymentGateway,
    PgApprovalTaskRepository, PgAuditLogRepository, PgCaseAttachmentRepository, PgIdempotencyStore,
    PgOrderRepository, PgRateLimitStore, PgRefundCaseRepository, PgRefundSettlementRepository,
    PgRefundTransactionRepository, PgUserRepository, ReconcileRefundCommand,
    ReconcileRefundOutcome, RefundExecutionError, RefundExecutionService, connect_database_url,
    sha256_hex, verify_audit_chain, verify_audit_chain_from_with_key, verify_audit_log_stream,
};
use migration::{Migrator, MigratorTrait};
use sea_orm::{ConnectionTrait, DatabaseConnection, DbBackend, Statement};
use secrecy::SecretString;
use serde_json::json;
use uuid::Uuid;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn test_database_url() -> String {
    std::env::var("DATABASE_URL").unwrap_or_else(|_| {
        "postgres://refund_agent:refund_agent_dev@localhost:5432/refund_agent".to_owned()
    })
}

#[tokio::test]
#[ignore = "requires running PostgreSQL (docker compose up -d postgres)"]
async fn postgres_migration_locking_idempotency_and_immutable_audit() {
    let db = connect_database_url(&test_database_url()).await.unwrap();
    Migrator::up(&db, None).await.unwrap();

    let order = verify_order_locking(&db).await.unwrap();
    verify_idempotency_and_race(&db).await.unwrap();
    verify_pg_rate_limit_store(&db).await.unwrap();
    let case_id = verify_case_and_approval(&db, order.id).await.unwrap();
    verify_case_attachments(&db, case_id).await.unwrap();
    verify_refund_transactions(&db, case_id).await.unwrap();
    verify_atomic_partial_settlement(&db).await.unwrap();
    verify_refund_reservations(&db).await.unwrap();
    verify_phase2_settlement_guard(&db).await.unwrap();
    verify_phase2_atomic_transition(&db).await.unwrap();
    verify_phase2_batch_queries(&db).await.unwrap();
    verify_immutable_audit_chain(&db, order.id).await.unwrap();
    verify_sharded_audit_chain(&db).await.unwrap();
    verify_keyed_hmac_audit_chain(&db).await.unwrap();
    verify_pg_session_lock(&db).await.unwrap();
    verify_user_management(&db).await.unwrap();
    verify_manual_review_resolution(&db).await.unwrap();
    verify_reconciled_success_settles_failed_manual_review(&db)
        .await
        .unwrap();
    verify_notification_outbox(&db).await.unwrap();
}

async fn verify_refund_reservations(db: &DatabaseConnection) -> TestResult {
    let orders = Arc::new(PgOrderRepository::new(db.clone()));
    let cases = Arc::new(PgRefundCaseRepository::new(db.clone()));
    let settlement = Arc::new(PgRefundSettlementRepository::new(db.clone()));
    let gateway = Arc::new(MockPaymentGateway::new());
    let order = orders
        .create(
            &format!("ORD-RESERVE-{}", Uuid::new_v4()),
            "U-IT-RESERVE",
            Money::new(1_000, Currency::Twd)?,
            OrderStatus::Paid,
            None,
        )
        .await?;
    let amount = Money::new(700, Currency::Twd)?;
    let mut case_ids = Vec::new();
    for (status, order_id) in [
        (RefundCaseStatus::EvaluatingEligibility, None),
        (RefundCaseStatus::EvaluatingEligibility, None),
        (RefundCaseStatus::FailedManualReview, Some(order.id)),
    ] {
        let case = cases
            .create(CreateRefundCase {
                case_no: format!("CASE-RESERVE-{}", Uuid::new_v4()),
                order_id,
                workflow_id: format!("wf-reserve-{}", Uuid::new_v4()),
                customer_line_id: order.customer_line_id.clone(),
                requested_amount: Some(amount),
                reason: None,
                status,
                risk_level: RiskLevel::Low,
                initiator_user_id: None,
            })
            .await?;
        case_ids.push(case.id);
    }
    let executor = RefundExecutionService::new(
        orders.clone(),
        cases,
        Arc::new(PgRefundTransactionRepository::new(db.clone())),
        settlement.clone(),
        Arc::new(PgAuditLogRepository::new(db.clone())),
        gateway.clone(),
    );
    let execute = |case_id| {
        executor.execute_refund(ExecuteRefundCommand {
            trace_id: Uuid::new_v4().to_string(),
            case_id,
            order_no: order.order_no.clone(),
            amount,
            reason: "refund reservation regression".to_owned(),
            provider_idempotency_key: None,
            actor_type: ActorType::System,
            actor_id: "postgres-integration".to_owned(),
        })
    };
    gateway.enqueue_fault(FaultMode::TimeoutAfterCommit);
    let (left, right) = tokio::join!(execute(case_ids[0]), execute(case_ids[1]));
    let (tx, blocked_case) = match (left, right) {
        (
            Ok(ExecuteRefundOutcome::TimeoutUnknown { tx, .. }),
            Err(RefundExecutionError::Domain(DomainError::Conflict(_))),
        ) => (tx, case_ids[1]),
        (
            Err(RefundExecutionError::Domain(DomainError::Conflict(_))),
            Ok(ExecuteRefundOutcome::TimeoutUnknown { tx, .. }),
        ) => (tx, case_ids[0]),
        outcomes => return Err(format!("expected one gated payment: {outcomes:?}").into()),
    };
    assert_eq!(gateway.total_execute_calls(), 1);
    assert_eq!(gateway.committed_refund_count(), 1);
    assert_manual_refund_blocked(&settlement, case_ids[2]).await;
    assert!(matches!(
        executor
            .reconcile_refund(ReconcileRefundCommand {
                trace_id: Uuid::new_v4().to_string(),
                tx_id: tx.id,
                expected_case_id: Some(tx.case_id),
                order_no: Some(order.order_no.clone()),
                actor_type: ActorType::System,
                actor_id: "postgres-integration".to_owned(),
                fail_on_not_found: false,
            })
            .await?,
        ReconcileRefundOutcome::ConfirmedSucceeded { .. }
    ));
    assert!(matches!(
        execute(blocked_case).await,
        Err(RefundExecutionError::Domain(DomainError::Conflict(_)))
    ));
    assert_eq!(gateway.total_execute_calls(), 1);
    let settled_order = orders
        .find_by_order_no(&order.order_no)
        .await?
        .ok_or("expected settled order")?;
    assert_eq!(settled_order.refunded, amount);
    Ok(())
}

async fn assert_manual_refund_blocked(settlement: &PgRefundSettlementRepository, case_id: Uuid) {
    let result = settlement
        .resolve_manual_review(ManualResolveCaseCommand {
            case_id,
            resolution: ManualResolutionKind::MarkRefunded,
            audit_entry: None,
            outbox_notification: None,
        })
        .await;
    assert!(matches!(result, Err(DomainError::Conflict(_))));
}

async fn verify_order_locking(db: &DatabaseConnection) -> TestResult<Order> {
    let order_repo = PgOrderRepository::new(db.clone());
    let order_no = format!("ORD-IT-{}", Uuid::new_v4());
    let order = order_repo
        .create(
            &order_no,
            "U-IT-001",
            Money::new(2000, Currency::Twd)?,
            OrderStatus::Paid,
            None,
        )
        .await?;

    let after_partial = order_repo
        .apply_refund_locked(order.id, Money::new(1200, Currency::Twd)?)
        .await?;
    assert_eq!(after_partial.refunded.minor(), 1200);
    assert_eq!(after_partial.status, OrderStatus::PartiallyRefunded);

    let over_refund = order_repo
        .apply_refund_locked(order.id, Money::new(900, Currency::Twd)?)
        .await;
    assert!(matches!(over_refund, Err(DomainError::Conflict(_))));
    Ok(after_partial)
}

async fn verify_idempotency_and_race(db: &DatabaseConnection) -> TestResult {
    let idem_store = PgIdempotencyStore::new(db.clone());
    let scope = "it-refund";
    let key = format!("key-{}", Uuid::new_v4());
    let h1 = sha256_hex(b"payload-1");
    let h2 = sha256_hex(b"payload-2");

    let IdempotencyBeginResult::Acquired { lease_token } =
        idem_store.begin(scope, &key, &h1, 300).await?
    else {
        return Err("expected Acquired".into());
    };
    assert!(matches!(
        idem_store.begin(scope, &key, &h2, 300).await,
        Err(DomainError::IdempotencyPayloadMismatch { .. })
    ));
    idem_store
        .complete(scope, &key, lease_token, 200, json!({"ok": true}), 300)
        .await?;
    assert_eq!(
        idem_store.begin(scope, &key, &h1, 300).await?,
        IdempotencyBeginResult::Replay {
            response_status: 200,
            response_body: json!({"ok": true}),
        }
    );

    // Concurrent PostgreSQL idempotency race: 10 callers -> strictly 1 Acquired, 9 InProgress
    let race_key = format!("race-{}", Uuid::new_v4());
    let race_hash = sha256_hex(b"concurrent-payload");
    let mut handles = Vec::with_capacity(10);
    for _ in 0..10 {
        let store = idem_store.clone();
        let k = race_key.clone();
        let h = race_hash.clone();
        handles.push(tokio::spawn(async move {
            store.begin("it-race", &k, &h, 300).await
        }));
    }
    let mut acquired_count = 0usize;
    let mut in_progress_count = 0usize;
    for handle in handles {
        match handle.await? {
            Ok(IdempotencyBeginResult::Acquired { .. }) => acquired_count += 1,
            Err(DomainError::IdempotencyInProgress { .. }) => in_progress_count += 1,
            other => {
                return Err(format!("unexpected concurrent idempotency outcome: {other:?}").into());
            }
        }
    }
    assert_eq!(acquired_count, 1);
    assert_eq!(in_progress_count, 9);

    // Expired idempotency key GC removes expired entries without touching live ones.
    let exp_key = format!("exp-{}", Uuid::new_v4());
    let live_key = format!("live-{}", Uuid::new_v4());
    assert!(matches!(
        idem_store.begin("it-gc", &exp_key, &h1, 0).await?,
        IdempotencyBeginResult::Acquired { .. }
    ));
    assert!(matches!(
        idem_store.begin("it-gc", &live_key, &h1, 600).await?,
        IdempotencyBeginResult::Acquired { .. }
    ));
    let purged = idem_store
        .purge_expired(Utc::now() + Duration::seconds(1), 100)
        .await?;
    assert!(purged >= 1);
    assert!(matches!(
        idem_store.begin("it-gc", &live_key, &h1, 600).await,
        Err(DomainError::IdempotencyInProgress { .. })
    ));

    verify_idempotency_lease_recovery(&idem_store, &h1).await
}

async fn verify_idempotency_lease_recovery(
    idem_store: &PgIdempotencyStore,
    request_hash: &str,
) -> TestResult {
    // Expired InProgress lease allows retry recovery, and complete promotes expires_at to full TTL.
    let crash_key = format!("crash-{}", Uuid::new_v4());
    let IdempotencyBeginResult::Acquired {
        lease_token: stale_lease,
    } = idem_store
        .begin("it-lease", &crash_key, request_hash, 0)
        .await?
    else {
        return Err("expected Acquired for stale caller".into());
    };
    let IdempotencyBeginResult::Acquired {
        lease_token: fresh_lease,
    } = idem_store
        .begin("it-lease", &crash_key, request_hash, 60)
        .await?
    else {
        return Err("expected Acquired for fresh caller".into());
    };
    assert_ne!(stale_lease, fresh_lease);
    idem_store
        .release("it-lease", &crash_key, stale_lease)
        .await?;
    idem_store
        .complete(
            "it-lease",
            &crash_key,
            stale_lease,
            500,
            json!({"stale": true}),
            86_400,
        )
        .await?;
    idem_store
        .complete(
            "it-lease",
            &crash_key,
            fresh_lease,
            200,
            json!({"recovered": true}),
            86_400,
        )
        .await?;
    assert_eq!(
        idem_store
            .begin("it-lease", &crash_key, request_hash, 60)
            .await?,
        IdempotencyBeginResult::Replay {
            response_status: 200,
            response_body: json!({"recovered": true}),
        }
    );

    let promote_key = format!("promote-{}", Uuid::new_v4());
    let IdempotencyBeginResult::Acquired {
        lease_token: promote_lease,
    } = idem_store
        .begin("it-lease", &promote_key, request_hash, 0)
        .await?
    else {
        return Err("expected Acquired for promote".into());
    };
    idem_store
        .complete(
            "it-lease",
            &promote_key,
            promote_lease,
            200,
            json!({"promoted": true}),
            86_400,
        )
        .await?;
    assert_eq!(
        idem_store
            .begin("it-lease", &promote_key, request_hash, 60)
            .await?,
        IdempotencyBeginResult::Replay {
            response_status: 200,
            response_body: json!({"promoted": true}),
        }
    );
    Ok(())
}

async fn verify_active_cases_query(
    case_repo: &PgRefundCaseRepository,
    order_id: Uuid,
    first_active_id: Uuid,
    second_active_id: Uuid,
) -> TestResult {
    let terminal_case = case_repo
        .create(CreateRefundCase {
            case_no: format!("CASE-{}", Uuid::new_v4()),
            order_id: Some(order_id),
            workflow_id: format!("wf-terminal-{}", Uuid::new_v4()),
            customer_line_id: "U-IT-001".to_owned(),
            requested_amount: Some(Money::new(100, Currency::Twd)?),
            reason: Some("expired".to_owned()),
            status: RefundCaseStatus::AutoRejected,
            risk_level: RiskLevel::Low,
            initiator_user_id: None,
        })
        .await?;
    let active_ids: Vec<Uuid> = case_repo
        .list_active_by_customer("U-IT-001")
        .await?
        .into_iter()
        .map(|c| c.id)
        .collect();
    assert!(active_ids.contains(&first_active_id));
    assert!(active_ids.contains(&second_active_id));
    assert!(!active_ids.contains(&terminal_case.id));
    Ok(())
}

async fn verify_pg_rate_limit_store(db: &DatabaseConnection) -> TestResult {
    use domain::{RateLimitDecision, RateLimitStore};

    let store = PgRateLimitStore::new(db.clone());
    let nonce = Uuid::new_v4();
    let pair_a = format!("it-pair:{nonce}:a");
    let pair_b = format!("it-pair:{nonce}:b");
    let ip = format!("it-ip:{nonce}");

    assert_eq!(
        store
            .check_and_record_many(&[(&ip, 3), (&pair_a, 1)], 60)
            .await?,
        RateLimitDecision::Allowed
    );
    assert!(matches!(
        store
            .check_and_record_many(&[(&ip, 3), (&pair_a, 1)], 60)
            .await?,
        RateLimitDecision::Limited { .. }
    ));
    // Rejection must not increment ip bucket.
    assert_eq!(
        store
            .check_and_record_many(&[(&pair_b, 5), (&ip, 3)], 60)
            .await?,
        RateLimitDecision::Allowed
    );
    assert_eq!(
        store
            .check_and_record_many(&[(&pair_b, 5), (&ip, 3)], 60)
            .await?,
        RateLimitDecision::Allowed
    );
    assert!(matches!(
        store
            .check_and_record_many(&[(&pair_b, 5), (&ip, 3)], 60)
            .await?,
        RateLimitDecision::Limited { .. }
    ));

    let future = Utc::now() + Duration::seconds(120);
    assert!(store.purge_expired(future, 100).await? >= 3);
    Ok(())
}

async fn verify_case_attachments(db: &DatabaseConnection, case_id: Uuid) -> TestResult {
    use domain::{CaseAttachmentRepository, CreateCaseAttachment};

    let repo = PgCaseAttachmentRepository::new(db.clone());
    let workflow_id = format!("wf-att-it-{}", Uuid::new_v4());
    let line_msg_id = format!("msg-att-it-{}", Uuid::new_v4());
    let created = repo
        .create(CreateCaseAttachment {
            case_id: None,
            workflow_id: workflow_id.clone(),
            customer_line_id: "U-IT-001".to_owned(),
            line_message_id: line_msg_id.clone(),
            content_type: "image/png".to_owned(),
            size_bytes: 24,
            sha256: sha256_hex(b"png-bytes"),
            storage_key: format!("evidence/U-IT-001/{}.png", Uuid::now_v7()),
        })
        .await?;

    assert_eq!(
        repo.find_by_line_message_id(&line_msg_id)
            .await?
            .map(|a| a.id),
        Some(created.id)
    );
    assert_eq!(
        repo.link_workflow_attachments_to_case(&workflow_id, case_id)
            .await?,
        1
    );
    let linked = repo.list_by_case(case_id).await?;
    assert!(linked.iter().any(|a| a.id == created.id));
    Ok(())
}

async fn verify_case_and_approval(db: &DatabaseConnection, order_id: Uuid) -> TestResult<Uuid> {
    let user_repo = PgUserRepository::new(db.clone());
    let reviewer = user_repo
        .create(
            &format!("reviewer-{}@example.com", Uuid::new_v4()),
            "hashed-pw",
            UserRole::RefundReviewer,
        )
        .await?;

    let case_repo = PgRefundCaseRepository::new(db.clone());
    let shared_wf_id = format!("wf-{}", Uuid::new_v4());
    let case_no = format!("CASE-{}", Uuid::new_v4());
    let case = case_repo
        .create(CreateRefundCase {
            case_no: case_no.clone(),
            order_id: Some(order_id),
            workflow_id: shared_wf_id.clone(),
            customer_line_id: "U-IT-001".to_owned(),
            requested_amount: Some(Money::new(800, Currency::Twd)?),
            reason: Some("duplicate order".to_owned()),
            status: RefundCaseStatus::Analyzing,
            risk_level: RiskLevel::Low,
            initiator_user_id: None,
        })
        .await?;
    assert_eq!(case.version, 1);
    assert_eq!(
        case_repo.find_by_case_no(&case_no).await?.map(|c| c.id),
        Some(case.id)
    );

    // Migration 2 allows reusing workflow_id across sequential runs.
    let second_case = case_repo
        .create(CreateRefundCase {
            case_no: format!("CASE-{}", Uuid::new_v4()),
            order_id: Some(order_id),
            workflow_id: shared_wf_id.clone(),
            customer_line_id: "U-IT-001".to_owned(),
            requested_amount: Some(Money::new(400, Currency::Twd)?),
            reason: Some("second run".to_owned()),
            status: RefundCaseStatus::EvaluatingEligibility,
            risk_level: RiskLevel::Low,
            initiator_user_id: None,
        })
        .await?;
    assert_eq!(
        case_repo
            .find_by_workflow_id(&shared_wf_id)
            .await?
            .map(|c| c.id),
        Some(second_case.id)
    );

    verify_active_cases_query(&case_repo, order_id, case.id, second_case.id).await?;

    let updated_case = case_repo
        .update_status_optimistic(
            case.id,
            1,
            RefundCaseStatus::EvaluatingEligibility,
            Some(RiskLevel::High),
        )
        .await?;
    assert_eq!(updated_case.version, 2);
    assert_eq!(updated_case.status, RefundCaseStatus::EvaluatingEligibility);

    let stale_update = case_repo
        .update_status_optimistic(case.id, 1, RefundCaseStatus::PendingHumanApproval, None)
        .await;
    assert!(matches!(stale_update, Err(DomainError::Conflict(_))));

    let synced_case = case_repo
        .update_request_details(
            case.id,
            Some(order_id),
            Some(Money::new(950, Currency::Twd)?),
            Some("updated after request info".to_owned()),
        )
        .await?;
    assert_eq!(synced_case.requested_amount.map(Money::minor), Some(950));
    assert_eq!(
        synced_case.reason.as_deref(),
        Some("updated after request info")
    );

    verify_approval_lifecycle(db, case.id, reviewer.id).await?;
    Ok(case.id)
}

async fn verify_approval_lifecycle(
    db: &DatabaseConnection,
    case_id: Uuid,
    reviewer_id: Uuid,
) -> TestResult {
    let approval_repo = PgApprovalTaskRepository::new(db.clone());
    let task = approval_repo
        .create(
            case_id,
            UserRole::RefundReviewer,
            Utc::now() + Duration::hours(4),
        )
        .await?;
    assert_eq!(
        approval_repo
            .find_open_by_case_id(case_id)
            .await?
            .map(|t| t.id),
        Some(task.id)
    );
    let escalated = approval_repo.mark_escalated(task.id).await?;
    assert_eq!(escalated.status, ApprovalStatus::Escalated);
    let escalated_again = approval_repo.mark_escalated(task.id).await?;
    assert_eq!(escalated_again.status, ApprovalStatus::Escalated);

    let approved = approval_repo
        .record_decision(
            task.id,
            reviewer_id,
            ApprovalDecisionKind::Approve,
            Some("verified".to_owned()),
        )
        .await?;
    assert_eq!(approved.status, ApprovalStatus::Approved);
    assert!(approval_repo.find_open_by_case_id(case_id).await?.is_none());

    assert!(matches!(
        approval_repo
            .record_decision(task.id, reviewer_id, ApprovalDecisionKind::Reject, None)
            .await,
        Err(DomainError::Conflict(_))
    ));
    assert!(matches!(
        approval_repo
            .record_decision(
                Uuid::new_v4(),
                reviewer_id,
                ApprovalDecisionKind::Approve,
                None
            )
            .await,
        Err(DomainError::NotFound(_))
    ));
    Ok(())
}

async fn verify_refund_transactions(db: &DatabaseConnection, case_id: Uuid) -> TestResult {
    let tx_repo = PgRefundTransactionRepository::new(db.clone());
    let refund_tx = tx_repo
        .create_pending(
            case_id,
            &format!("prov-key-{}", Uuid::new_v4()),
            Money::new(800, Currency::Twd)?,
        )
        .await?;
    let timed_out = tx_repo
        .update_status(
            refund_tx.id,
            RefundTxStatus::UnknownTimeout,
            None,
            Some("gateway timeout".to_owned()),
            false,
            None,
        )
        .await?;
    assert_eq!(timed_out.status, RefundTxStatus::UnknownTimeout);

    let succeeded = tx_repo
        .update_status(
            refund_tx.id,
            RefundTxStatus::Succeeded,
            Some("pgw-tx-999".to_owned()),
            None,
            false,
            Some(Utc::now()),
        )
        .await?;
    assert_eq!(succeeded.status, RefundTxStatus::Succeeded);
    assert!(matches!(
        tx_repo
            .update_status(
                refund_tx.id,
                RefundTxStatus::Failed,
                None,
                None,
                false,
                None
            )
            .await,
        Err(DomainError::InvalidStateTransition { .. })
    ));
    Ok(())
}

async fn verify_atomic_partial_settlement(db: &DatabaseConnection) -> TestResult {
    let order_repo = PgOrderRepository::new(db.clone());
    let case_repo = PgRefundCaseRepository::new(db.clone());
    let tx_repo = PgRefundTransactionRepository::new(db.clone());
    let settlement_repo = PgRefundSettlementRepository::new(db.clone());

    let order = order_repo
        .create(
            &format!("ORD-SET-{}", Uuid::new_v4()),
            "U-IT-SET",
            Money::new(1_000, Currency::Twd)?,
            OrderStatus::Paid,
            None,
        )
        .await?;
    let case = case_repo
        .create(CreateRefundCase {
            case_no: format!("CASE-SET-{}", Uuid::new_v4()),
            order_id: Some(order.id),
            workflow_id: format!("wf-set-{}", Uuid::new_v4()),
            customer_line_id: "U-IT-SET".to_owned(),
            requested_amount: Some(Money::new(350, Currency::Twd)?),
            reason: Some("partial settlement test".to_owned()),
            status: RefundCaseStatus::RefundExecuting,
            risk_level: RiskLevel::Low,
            initiator_user_id: None,
        })
        .await?;
    let tx = tx_repo
        .create_pending(
            case.id,
            &format!("refund-case-{}", case.id),
            Money::new(350, Currency::Twd)?,
        )
        .await?;

    let s1 = settlement_repo
        .settle_succeeded_refund(domain::SettleRefundCommand {
            tx_id: tx.id,
            case_id: case.id,
            provider_tx_id: "pgw-set-1".to_owned(),
            reconciled_at: None,
            allow_failed_manual_review_resolution: false,
            audit_entry: Some(NewAuditLog {
                trace_id: "trace-set-1".to_owned(),
                workflow_id: Some(case.workflow_id.clone()),
                entity_type: "refund_case".to_owned(),
                entity_id: case.id.to_string(),
                actor_type: ActorType::System,
                actor_id: "it-test".to_owned(),
                action: "REFUND_EXECUTED_SUCCEEDED".to_owned(),
                payload_json: serde_json::json!({ "amount_minor": 350 }),
            }),
            outbox_notification: None,
        })
        .await?;
    assert!(!s1.already_settled);
    assert_eq!(
        s1.order.as_ref().ok_or("missing order")?.refunded.minor(),
        350
    );
    assert_eq!(s1.case.status, RefundCaseStatus::Refunded);

    let s2 = settlement_repo
        .settle_succeeded_refund(domain::SettleRefundCommand {
            tx_id: tx.id,
            case_id: case.id,
            provider_tx_id: "pgw-set-1".to_owned(),
            reconciled_at: None,
            allow_failed_manual_review_resolution: false,
            audit_entry: None,
            outbox_notification: None,
        })
        .await?;
    assert!(s2.already_settled);
    assert_eq!(
        s2.order.as_ref().ok_or("missing order")?.refunded.minor(),
        350
    );
    Ok(())
}

async fn verify_immutable_audit_chain(db: &DatabaseConnection, order_id: Uuid) -> TestResult {
    let audit_repo = PgAuditLogRepository::new(db.clone());
    let e1 = audit_repo
        .append(NewAuditLog {
            trace_id: "trace-it-1".to_owned(),
            workflow_id: Some("wf-it-1".to_owned()),
            entity_type: "order".to_owned(),
            entity_id: order_id.to_string(),
            actor_type: ActorType::System,
            actor_id: "integration-test".to_owned(),
            action: "ORDER_REFUND_TEST".to_owned(),
            payload_json: json!({"customer_email": "secret@example.com", "amount": 1200}),
        })
        .await?;
    assert_eq!(e1.payload_json["customer_email"], "[REDACTED]");

    let all_entries = audit_repo.list_all_ordered(10_000).await?;
    verify_audit_chain(&all_entries)?;
    assert!(all_entries.iter().any(|e| e.id == e1.id));

    let streamed = verify_audit_log_stream(&audit_repo, 2).await?;
    assert_eq!(streamed, all_entries.len());

    let tamper_res = db
        .execute_raw(Statement::from_sql_and_values(
            DbBackend::Postgres,
            "UPDATE audit_logs SET action = 'TAMPERED' WHERE id = $1",
            [e1.id.into()],
        ))
        .await;
    assert!(tamper_res.is_err());
    Ok(())
}

async fn verify_sharded_audit_chain(db: &DatabaseConnection) -> TestResult {
    let sharded_repo = PgAuditLogRepository::with_shards(db.clone(), 4);
    let mut seen_shards = std::collections::HashSet::new();

    for i in 0..8 {
        let entity_id = format!("sharded-{}-{i}", Uuid::new_v4());
        let entry = sharded_repo
            .append(NewAuditLog {
                trace_id: format!("trace-shard-{i}"),
                workflow_id: Some(format!("wf-shard-{i}")),
                entity_type: "order".to_owned(),
                entity_id,
                actor_type: ActorType::System,
                actor_id: "integration-test".to_owned(),
                action: "SHARDED_AUDIT_TEST".to_owned(),
                payload_json: json!({"seq": i}),
            })
            .await?;
        assert!((0..4).contains(&entry.shard_id));
        seen_shards.insert(entry.shard_id);
    }

    assert!(seen_shards.len() >= 2);
    let streamed = verify_audit_log_stream(&sharded_repo, 3).await?;
    assert!(streamed >= 8);
    Ok(())
}

async fn verify_phase2_settlement_guard(db: &DatabaseConnection) -> TestResult {
    let order_repo = PgOrderRepository::new(db.clone());
    let case_repo = PgRefundCaseRepository::new(db.clone());
    let tx_repo = PgRefundTransactionRepository::new(db.clone());
    let settlement_repo = PgRefundSettlementRepository::new(db.clone());

    let order = order_repo
        .create(
            &format!("ORD-IT-P2-{}", Uuid::new_v4()),
            "U-IT-P2",
            Money::new(1_000, Currency::Twd)?,
            OrderStatus::Paid,
            None,
        )
        .await?;
    let blocked_case = case_repo
        .create(CreateRefundCase {
            case_no: format!("CASE-IT-P2-{}", Uuid::new_v4()),
            order_id: Some(order.id),
            workflow_id: format!("wf-it-p2-{}", Uuid::new_v4()),
            customer_line_id: "U-IT-P2".to_owned(),
            requested_amount: Some(Money::new(400, Currency::Twd)?),
            reason: Some("guard check".to_owned()),
            status: RefundCaseStatus::FailedManualReview,
            risk_level: RiskLevel::High,
            initiator_user_id: None,
        })
        .await?;
    let blocked_tx = tx_repo
        .create_pending(
            blocked_case.id,
            &format!("idem-p2-{}", Uuid::new_v4()),
            Money::new(400, Currency::Twd)?,
        )
        .await?;

    let err = settlement_repo
        .settle_succeeded_refund(domain::SettleRefundCommand {
            tx_id: blocked_tx.id,
            case_id: blocked_case.id,
            provider_tx_id: "pgw-blocked".to_owned(),
            reconciled_at: None,
            allow_failed_manual_review_resolution: false,
            audit_entry: None,
            outbox_notification: None,
        })
        .await;
    assert!(matches!(
        err,
        Err(DomainError::InvalidStateTransition { .. })
    ));
    let fresh_order = order_repo
        .find_by_order_no(&order.order_no)
        .await?
        .ok_or("missing order")?;
    assert_eq!(fresh_order.refunded.minor(), 0);
    assert_eq!(
        tx_repo
            .find_by_id(blocked_tx.id)
            .await?
            .ok_or("missing tx")?
            .status,
        RefundTxStatus::Pending
    );
    Ok(())
}

async fn verify_reconciled_success_settles_failed_manual_review(
    db: &DatabaseConnection,
) -> TestResult {
    let order_repo = PgOrderRepository::new(db.clone());
    let case_repo = PgRefundCaseRepository::new(db.clone());
    let tx_repo = PgRefundTransactionRepository::new(db.clone());
    let settlement_repo = PgRefundSettlementRepository::new(db.clone());
    let cust = format!("U-MR-RECON-{}", Uuid::new_v4());
    let order = order_repo
        .create(
            &format!("ORD-MR-RECON-{}", Uuid::new_v4()),
            &cust,
            Money::new(2_000, Currency::Twd)?,
            OrderStatus::Paid,
            None,
        )
        .await?;
    let case = create_manual_review_case(&case_repo, order.id, &cust, 700, "reconciled").await?;
    let tx = tx_repo
        .create_pending(
            case.id,
            &format!("idem-mr-recon-{}", Uuid::new_v4()),
            Money::new(700, Currency::Twd)?,
        )
        .await?;
    tx_repo
        .update_status(
            tx.id,
            RefundTxStatus::UnknownTimeout,
            None,
            None,
            false,
            None,
        )
        .await?;

    let settled = settlement_repo
        .settle_succeeded_refund(domain::SettleRefundCommand {
            tx_id: tx.id,
            case_id: case.id,
            provider_tx_id: format!("pgw-recon-{}", tx.id),
            reconciled_at: Some(Utc::now()),
            allow_failed_manual_review_resolution: true,
            audit_entry: None,
            outbox_notification: None,
        })
        .await?;
    assert_eq!(settled.case.status, RefundCaseStatus::Refunded);
    assert_eq!(settled.tx.status, RefundTxStatus::Succeeded);
    assert_eq!(
        settled.order.as_ref().map(|o| o.refunded.minor()),
        Some(700)
    );
    Ok(())
}

async fn verify_phase2_atomic_transition(db: &DatabaseConnection) -> TestResult {
    let case_repo = PgRefundCaseRepository::new(db.clone());
    let tx_repo = PgRefundTransactionRepository::new(db.clone());
    let settlement_repo = PgRefundSettlementRepository::new(db.clone());

    let exec_case = case_repo
        .create(CreateRefundCase {
            case_no: format!("CASE-IT-TR-{}", Uuid::new_v4()),
            order_id: None,
            workflow_id: format!("wf-it-tr-{}", Uuid::new_v4()),
            customer_line_id: "U-IT-P2".to_owned(),
            requested_amount: Some(Money::new(400, Currency::Twd)?),
            reason: Some("atomic transition".to_owned()),
            status: RefundCaseStatus::RefundExecuting,
            risk_level: RiskLevel::Low,
            initiator_user_id: None,
        })
        .await?;
    let exec_tx = tx_repo
        .create_pending(
            exec_case.id,
            &format!("idem-tr-{}", Uuid::new_v4()),
            Money::new(400, Currency::Twd)?,
        )
        .await?;

    let transitioned = settlement_repo
        .transition_tx_and_case(domain::TransitionRefundTxCommand {
            tx_id: exec_tx.id,
            case_id: exec_case.id,
            next_tx_status: RefundTxStatus::UnknownTimeout,
            failure_reason: Some("pg timeout".to_owned()),
            increment_attempt: false,
            reconciled_at: None,
            next_case_status: RefundCaseStatus::Reconciling,
            audit_entry: Some(NewAuditLog {
                trace_id: "trace-it-tr".to_owned(),
                workflow_id: Some(exec_case.workflow_id.clone()),
                entity_type: "refund_case".to_owned(),
                entity_id: exec_case.id.to_string(),
                actor_type: ActorType::System,
                actor_id: "integration-test".to_owned(),
                action: "IT_ATOMIC_TIMEOUT".to_owned(),
                payload_json: json!({ "tx_id": exec_tx.id }),
            }),
            outbox_notification: None,
        })
        .await?;
    assert_eq!(transitioned.tx.status, RefundTxStatus::UnknownTimeout);
    assert_eq!(transitioned.case.status, RefundCaseStatus::Reconciling);
    Ok(())
}

async fn verify_phase2_batch_queries(db: &DatabaseConnection) -> TestResult {
    use domain::CaseAttachmentRepository;

    let case_repo = PgRefundCaseRepository::new(db.clone());
    let att_repo = PgCaseAttachmentRepository::new(db.clone());
    let wf = format!("wf-it-batch-{}", Uuid::new_v4());
    let c1 = case_repo
        .create(CreateRefundCase {
            case_no: format!("CASE-IT-B1-{}", Uuid::new_v4()),
            order_id: None,
            workflow_id: wf.clone(),
            customer_line_id: "U-IT-B".to_owned(),
            requested_amount: None,
            reason: None,
            status: RefundCaseStatus::PendingHumanApproval,
            risk_level: RiskLevel::Low,
            initiator_user_id: None,
        })
        .await?;
    let c2 = case_repo
        .create(CreateRefundCase {
            case_no: format!("CASE-IT-B2-{}", Uuid::new_v4()),
            order_id: None,
            workflow_id: wf.clone(),
            customer_line_id: "U-IT-B".to_owned(),
            requested_amount: None,
            reason: None,
            status: RefundCaseStatus::PendingHumanApproval,
            risk_level: RiskLevel::Low,
            initiator_user_id: None,
        })
        .await?;

    let found = case_repo
        .find_by_ids(&[c1.id, c2.id, Uuid::new_v4()])
        .await?;
    assert_eq!(found.len(), 2);

    let m1 = format!("msg-it-b1-{}", Uuid::new_v4());
    let m2 = format!("msg-it-b2-{}", Uuid::new_v4());
    att_repo
        .create(domain::CreateCaseAttachment {
            case_id: Some(c1.id),
            workflow_id: wf.clone(),
            customer_line_id: "U-IT-B".to_owned(),
            line_message_id: m1.clone(),
            content_type: "image/png".to_owned(),
            size_bytes: 10,
            sha256: "sha1".to_owned(),
            storage_key: format!("evidence/U-IT-B/{m1}.png"),
        })
        .await?;
    att_repo
        .create(domain::CreateCaseAttachment {
            case_id: None,
            workflow_id: wf.clone(),
            customer_line_id: "U-IT-B".to_owned(),
            line_message_id: m2.clone(),
            content_type: "image/png".to_owned(),
            size_bytes: 10,
            sha256: "sha2".to_owned(),
            storage_key: format!("evidence/U-IT-B/{m2}.png"),
        })
        .await?;

    assert_eq!(att_repo.list_by_case_ids(&[c1.id, c2.id]).await?.len(), 1);
    assert_eq!(att_repo.list_by_workflow_ids(&[wf]).await?.len(), 2);
    Ok(())
}

async fn verify_keyed_hmac_audit_chain(db: &DatabaseConnection) -> TestResult {
    let key = SecretString::from("pg-it-audit-hmac-key-at-least-32-bytes-long");
    let repo = PgAuditLogRepository::new(db.clone()).with_hmac_key(Some(key.clone()));
    let entry = repo
        .append(NewAuditLog {
            trace_id: "trace-it-hmac".to_owned(),
            workflow_id: None,
            entity_type: "system".to_owned(),
            entity_id: format!("hmac-{}", Uuid::new_v4()),
            actor_type: ActorType::System,
            actor_id: "integration-test".to_owned(),
            action: "HMAC_AUDIT_TEST".to_owned(),
            payload_json: json!({"ok": true}),
        })
        .await?;
    verify_audit_chain_from_with_key(std::slice::from_ref(&entry), &entry.prev_hash, Some(&key))?;
    assert!(matches!(
        verify_audit_chain_from_with_key(std::slice::from_ref(&entry), &entry.prev_hash, None),
        Err(DomainError::TamperDetected { .. })
    ));
    Ok(())
}

async fn verify_pg_session_lock(db: &DatabaseConnection) -> TestResult {
    use domain::CustomerSessionLock;
    use infrastructure::PgCustomerSessionLock;

    let lock = PgCustomerSessionLock::new(db.clone());
    let customer = format!("U-PG-LOCK-{}", Uuid::new_v4());
    let g1 = lock.acquire(&customer).await?;
    g1.release().await;

    let g2 = lock.acquire(&customer).await?;
    g2.release().await;
    Ok(())
}

async fn verify_user_management(db: &DatabaseConnection) -> TestResult {
    let repo = PgUserRepository::new(db.clone());
    let admin_email = format!("admin-it-{}@example.com", Uuid::new_v4());
    let reviewer_email = format!("reviewer-it-{}@example.com", Uuid::new_v4());

    let admin = repo
        .create(&admin_email, "hash-admin-1", UserRole::Admin)
        .await?;
    let reviewer = repo
        .create(&reviewer_email, "hash-reviewer-1", UserRole::RefundReviewer)
        .await?;
    assert_eq!(reviewer.token_version, 1);

    let listed = repo.list(500, 0).await?;
    assert!(listed.iter().any(|u| u.id == admin.id));
    assert!(listed.iter().any(|u| u.id == reviewer.id));

    let role_only = repo
        .update(
            reviewer.id,
            domain::UpdateUserCommand {
                role: Some(UserRole::FinanceApprover),
                ..Default::default()
            },
        )
        .await?;
    assert_eq!(role_only.token_version, 1);

    let updated = repo
        .update(
            reviewer.id,
            domain::UpdateUserCommand {
                role: Some(UserRole::FinanceApprover),
                is_active: Some(false),
                password_hash: Some("hash-reviewer-2".to_owned()),
                mfa_reset: false,
            },
        )
        .await?;
    assert_eq!(updated.role, UserRole::FinanceApprover);
    assert!(!updated.is_active);
    assert_eq!(updated.password_hash, "hash-reviewer-2");
    assert_eq!(updated.token_version, 2);

    // Promote reviewer back to active admin only after checking last-active-admin guard
    let other_admins: Vec<_> = listed
        .iter()
        .filter(|u| u.id != admin.id && u.role == UserRole::Admin && u.is_active)
        .collect();
    if other_admins.is_empty() {
        let err = repo
            .update(
                admin.id,
                domain::UpdateUserCommand {
                    is_active: Some(false),
                    ..Default::default()
                },
            )
            .await;
        assert!(matches!(err, Err(DomainError::Conflict(_))));
    }
    Ok(())
}

async fn create_manual_review_case(
    case_repo: &PgRefundCaseRepository,
    order_id: Uuid,
    cust: &str,
    amount_minor: i64,
    reason: &str,
) -> TestResult<domain::RefundCase> {
    Ok(case_repo
        .create(CreateRefundCase {
            case_no: format!("CASE-MR-{}", Uuid::new_v4()),
            order_id: Some(order_id),
            workflow_id: format!("wf-mr-{}", Uuid::new_v4()),
            customer_line_id: cust.to_owned(),
            requested_amount: Some(Money::new(amount_minor, Currency::Twd)?),
            reason: Some(reason.to_owned()),
            status: RefundCaseStatus::FailedManualReview,
            risk_level: RiskLevel::High,
            initiator_user_id: None,
        })
        .await?)
}

async fn verify_manual_review_resolution(db: &DatabaseConnection) -> TestResult {
    let order_repo = PgOrderRepository::new(db.clone());
    let case_repo = PgRefundCaseRepository::new(db.clone());
    let tx_repo = PgRefundTransactionRepository::new(db.clone());
    let settlement_repo = PgRefundSettlementRepository::new(db.clone());
    let cust = format!("U-MR-{}", Uuid::new_v4());

    let order = order_repo
        .create(
            &format!("ORD-MR-{}", Uuid::new_v4()),
            &cust,
            Money::new(3_000, Currency::Twd)?,
            OrderStatus::Paid,
            None,
        )
        .await?;

    let case =
        create_manual_review_case(&case_repo, order.id, &cust, 1_200, "manual payout").await?;
    let tx = tx_repo
        .create_pending(
            case.id,
            &format!("idem-mr-{}", Uuid::new_v4()),
            Money::new(1_200, Currency::Twd)?,
        )
        .await?;
    tx_repo
        .update_status(
            tx.id,
            RefundTxStatus::Failed,
            None,
            Some("declined".to_owned()),
            false,
            None,
        )
        .await?;

    let filtered = case_repo
        .list_filtered(domain::CaseListFilter {
            status: Some(RefundCaseStatus::FailedManualReview),
            customer_line_id: Some(cust.clone()),
            limit: 50,
            offset: 0,
        })
        .await?;
    assert_eq!(filtered.len(), 1);
    assert_eq!(tx_repo.list_by_case(case.id).await?.len(), 1);

    let resolved = settlement_repo
        .resolve_manual_review(domain::ManualResolveCaseCommand {
            case_id: case.id,
            resolution: domain::ManualResolutionKind::MarkRefunded,
            audit_entry: None,
            outbox_notification: None,
        })
        .await?;
    assert_eq!(resolved.case.status, RefundCaseStatus::Refunded);
    assert_eq!(
        resolved.order.as_ref().map(|o| o.refunded.minor()),
        Some(1_200)
    );

    let dup_err = settlement_repo
        .resolve_manual_review(domain::ManualResolveCaseCommand {
            case_id: case.id,
            resolution: domain::ManualResolutionKind::MarkRefunded,
            audit_entry: None,
            outbox_notification: None,
        })
        .await;
    assert!(matches!(
        dup_err,
        Err(DomainError::InvalidStateTransition { .. })
    ));

    let reject_case = create_manual_review_case(&case_repo, order.id, &cust, 500, "reject").await?;
    let rejected = settlement_repo
        .resolve_manual_review(domain::ManualResolveCaseCommand {
            case_id: reject_case.id,
            resolution: domain::ManualResolutionKind::CloseRejected,
            audit_entry: None,
            outbox_notification: None,
        })
        .await?;
    assert_eq!(rejected.case.status, RefundCaseStatus::HumanRejected);
    assert_eq!(
        rejected.order.as_ref().map(|o| o.refunded.minor()),
        Some(1_200)
    );
    verify_manual_review_unresolved_tx_guard(db).await
}

async fn verify_manual_review_unresolved_tx_guard(db: &DatabaseConnection) -> TestResult {
    let order_repo = PgOrderRepository::new(db.clone());
    let case_repo = PgRefundCaseRepository::new(db.clone());
    let tx_repo = PgRefundTransactionRepository::new(db.clone());
    let settlement_repo = PgRefundSettlementRepository::new(db.clone());
    let cust = format!("U-MR-GUARD-{}", Uuid::new_v4());
    let order = order_repo
        .create(
            &format!("ORD-MR-GUARD-{}", Uuid::new_v4()),
            &cust,
            Money::new(3_000, Currency::Twd)?,
            OrderStatus::Paid,
            None,
        )
        .await?;

    // Unresolved or already-succeeded gateway transactions must block both manual resolutions.
    for (status, resolution) in [
        (
            RefundTxStatus::Pending,
            domain::ManualResolutionKind::MarkRefunded,
        ),
        (
            RefundTxStatus::Pending,
            domain::ManualResolutionKind::CloseRejected,
        ),
        (
            RefundTxStatus::UnknownTimeout,
            domain::ManualResolutionKind::MarkRefunded,
        ),
        (
            RefundTxStatus::UnknownTimeout,
            domain::ManualResolutionKind::CloseRejected,
        ),
        (
            RefundTxStatus::Succeeded,
            domain::ManualResolutionKind::CloseRejected,
        ),
    ] {
        let guarded_case =
            create_manual_review_case(&case_repo, order.id, &cust, 400, "guarded").await?;
        let guarded_tx = tx_repo
            .create_pending(
                guarded_case.id,
                &format!("idem-mr-guard-{}", Uuid::new_v4()),
                Money::new(400, Currency::Twd)?,
            )
            .await?;
        if status != RefundTxStatus::Pending {
            tx_repo
                .update_status(
                    guarded_tx.id,
                    status,
                    (status == RefundTxStatus::Succeeded)
                        .then(|| format!("pgw-guard-{}", guarded_tx.id)),
                    None,
                    false,
                    None,
                )
                .await?;
        }
        let blocked = settlement_repo
            .resolve_manual_review(domain::ManualResolveCaseCommand {
                case_id: guarded_case.id,
                resolution,
                audit_entry: None,
                outbox_notification: None,
            })
            .await;
        assert!(matches!(blocked, Err(DomainError::Conflict(_))));
    }
    Ok(())
}

async fn verify_notification_outbox(db: &DatabaseConnection) -> TestResult {
    use domain::{
        NewNotificationOutbox, NotificationChannel, NotificationEventKind, NotificationStatus,
        canonical_case_notification_dedupe_key,
    };
    use infrastructure::PgNotificationOutboxRepository;

    let outbox = PgNotificationOutboxRepository::new(db.clone());
    let order_repo = PgOrderRepository::new(db.clone());
    let case_repo = PgRefundCaseRepository::new(db.clone());
    let tx_repo = PgRefundTransactionRepository::new(db.clone());
    let settlement_repo = PgRefundSettlementRepository::new(db.clone());

    let cust = format!("U-PG-OUTBOX-{}", Uuid::new_v4());
    let order = order_repo
        .create(
            &format!("ORD-PG-OUTBOX-{}", Uuid::new_v4()),
            &cust,
            Money::new(1_500, Currency::Twd)?,
            OrderStatus::Paid,
            None,
        )
        .await?;
    let case = case_repo
        .create(CreateRefundCase {
            case_no: format!("CASE-PG-OUTBOX-{}", Uuid::new_v4()),
            order_id: Some(order.id),
            workflow_id: format!("wf-pg-outbox-{}", Uuid::new_v4()),
            customer_line_id: cust.clone(),
            requested_amount: Some(Money::new(500, Currency::Twd)?),
            reason: Some("pg outbox atomicity".to_owned()),
            status: RefundCaseStatus::RefundExecuting,
            risk_level: RiskLevel::Low,
            initiator_user_id: None,
        })
        .await?;
    let tx = tx_repo
        .create_pending(
            case.id,
            &format!("idem-pg-outbox-{}", Uuid::new_v4()),
            Money::new(500, Currency::Twd)?,
        )
        .await?;
    let dedupe_key =
        canonical_case_notification_dedupe_key(case.id, NotificationEventKind::RefundSucceeded);
    let past = Utc::now() - Duration::seconds(5);
    let settled = settlement_repo
        .settle_succeeded_refund(domain::SettleRefundCommand {
            tx_id: tx.id,
            case_id: case.id,
            provider_tx_id: "pgw-pg-outbox-1".to_owned(),
            reconciled_at: None,
            allow_failed_manual_review_resolution: false,
            audit_entry: None,
            outbox_notification: Some(NewNotificationOutbox {
                dedupe_key: dedupe_key.clone(),
                case_id: Some(case.id),
                workflow_id: Some(case.workflow_id.clone()),
                trace_id: "trace-pg-outbox".to_owned(),
                channel: NotificationChannel::Line,
                event_kind: NotificationEventKind::RefundSucceeded,
                recipient_id: cust,
                message: "退款完成".to_owned(),
                max_attempts: 2,
                next_attempt_at: past,
            }),
        })
        .await?;
    let entry = settled
        .outbox_notification
        .ok_or("expected outbox entry from settlement")?;
    assert_eq!(entry.status, NotificationStatus::Pending);

    verify_notification_outbox_lifecycle(db, &outbox, &settlement_repo, &tx, &case, &entry, past)
        .await
}

async fn verify_notification_outbox_lifecycle(
    db: &DatabaseConnection,
    outbox: &infrastructure::PgNotificationOutboxRepository,
    settlement_repo: &PgRefundSettlementRepository,
    tx: &domain::RefundTransaction,
    case: &domain::RefundCase,
    entry: &domain::NotificationOutboxEntry,
    past: chrono::DateTime<Utc>,
) -> TestResult {
    use domain::{
        NewNotificationOutbox, NotificationChannel, NotificationEventKind,
        NotificationOutboxRepository, NotificationStatus, canonical_case_notification_dedupe_key,
    };

    // Concurrent claim_due_batch uses SKIP LOCKED so only one worker claims the row.
    let now = Utc::now();
    let (c1, c2) = tokio::join!(
        outbox.claim_due_batch("pg-w1", now, 60, 10),
        outbox.claim_due_batch("pg-w2", now, 60, 10)
    );
    let claimed_for_entry: Vec<_> = c1?
        .into_iter()
        .chain(c2?)
        .filter(|e| e.id == entry.id)
        .collect();
    assert_eq!(claimed_for_entry.len(), 1);
    let owner = claimed_for_entry[0]
        .locked_by
        .clone()
        .ok_or("missing locked_by")?;
    let other = if owner == "pg-w1" { "pg-w2" } else { "pg-w1" };

    // Fenced update rejects non-owner.
    assert!(matches!(
        outbox
            .mark_sent(entry.id, other, "LINE_PUSH", Utc::now())
            .await,
        Err(DomainError::Conflict(_))
    ));

    // Failure increments attempts and moves back to PENDING; second failure dead-letters.
    let f1 = outbox
        .mark_attempt_failed(
            entry.id,
            &owner,
            "LINE 503",
            Utc::now() - Duration::seconds(1),
            false,
            Utc::now(),
        )
        .await?;
    assert_eq!(f1.status, NotificationStatus::Pending);
    assert_eq!(f1.attempt_count, 1);

    let claimed2 = outbox
        .claim_by_id_for_immediate_delivery(entry.id, "pg-w3", Utc::now(), 60, None)
        .await?
        .ok_or("expected immediate reclaim")?;
    assert_eq!(claimed2.id, entry.id);
    let f2 = outbox
        .mark_attempt_failed(
            entry.id,
            "pg-w3",
            "LINE timeout",
            Utc::now(),
            false,
            Utc::now(),
        )
        .await?;
    assert_eq!(f2.status, NotificationStatus::DeadLetter);
    assert_eq!(f2.attempt_count, 2);

    // Requeue & mark SENT.
    let rq = outbox.requeue_for_retry(entry.id, Utc::now(), 3).await?;
    assert_eq!(rq.status, NotificationStatus::Pending);
    let claimed3 = outbox
        .claim_by_id_for_immediate_delivery(entry.id, "pg-w4", Utc::now(), 60, None)
        .await?
        .ok_or("expected reclaim after requeue")?;
    let sent = outbox
        .mark_sent(claimed3.id, "pg-w4", "LINE_PUSH", Utc::now())
        .await?;
    assert_eq!(sent.status, NotificationStatus::Sent);
    assert_eq!(sent.attempt_count, 3);

    // Re-running settlement with same dedupe key returns existing SENT entry cleanly.
    let dedupe_key =
        canonical_case_notification_dedupe_key(case.id, NotificationEventKind::RefundSucceeded);
    let replay = settlement_repo
        .settle_succeeded_refund(domain::SettleRefundCommand {
            tx_id: tx.id,
            case_id: case.id,
            provider_tx_id: "pgw-pg-outbox-1".to_owned(),
            reconciled_at: None,
            allow_failed_manual_review_resolution: false,
            audit_entry: None,
            outbox_notification: Some(NewNotificationOutbox {
                dedupe_key,
                case_id: Some(case.id),
                workflow_id: Some(case.workflow_id.clone()),
                trace_id: "trace-pg-outbox".to_owned(),
                channel: NotificationChannel::Line,
                event_kind: NotificationEventKind::RefundSucceeded,
                recipient_id: case.customer_line_id.clone(),
                message: "退款完成".to_owned(),
                max_attempts: 2,
                next_attempt_at: past,
            }),
        })
        .await?;
    assert!(replay.already_settled);
    assert_eq!(
        replay.outbox_notification.map(|e| e.status),
        Some(NotificationStatus::Sent)
    );

    let counts = outbox.count_by_status().await?;
    assert!(counts.sent >= 1);

    verify_gc_purges(db, outbox, case).await
}

async fn verify_gc_purges(
    db: &DatabaseConnection,
    outbox: &infrastructure::PgNotificationOutboxRepository,
    case: &domain::RefundCase,
) -> TestResult {
    use domain::NotificationOutboxRepository;

    // Bounded purge deletes only terminal rows at or before cutoff.
    assert_eq!(
        outbox
            .purge_terminal_before(Utc::now() - Duration::days(365), 10)
            .await?,
        0
    );
    let _ = outbox
        .purge_terminal_before(Utc::now() + Duration::seconds(5), 10)
        .await?;

    // Orphan attachment listing and guarded deletion only remove unlinked rows.
    let att_repo = infrastructure::PgCaseAttachmentRepository::new(db.clone());
    let orphan = att_repo
        .create(domain::CreateCaseAttachment {
            case_id: None,
            workflow_id: format!("wf-pg-orphan-{}", Uuid::new_v4()),
            customer_line_id: case.customer_line_id.clone(),
            line_message_id: format!("msg-pg-orphan-{}", Uuid::new_v4()),
            content_type: "image/png".to_owned(),
            size_bytes: 12,
            sha256: "pg-orphan-sha".to_owned(),
            storage_key: format!("evidence/pg/orphan-{}.png", Uuid::new_v4()),
        })
        .await?;
    let orphans = att_repo
        .list_orphans_older_than(Utc::now() + Duration::seconds(5), 100)
        .await?;
    assert!(orphans.iter().any(|a| a.id == orphan.id));
    assert!(att_repo.delete_unlinked_by_id(orphan.id).await?);
    assert!(!att_repo.delete_unlinked_by_id(orphan.id).await?);

    let case_repo = PgRefundCaseRepository::new(db.clone());
    let _ = case_repo.count_by_status(case.status).await?;
    let _ = case_repo
        .count_by_status(RefundCaseStatus::FailedManualReview)
        .await?;
    Ok(())
}
