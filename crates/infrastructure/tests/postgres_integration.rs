//! Live `PostgreSQL` integration tests verifying migrations, row locking,
//! concurrent idempotency locking, optimistic case updates, approval tasks,
//! refund transactions, hash-chained audit logs, and immutability triggers.

use chrono::{Duration, Utc};
use domain::{
    ActorType, ApprovalDecisionKind, ApprovalStatus, ApprovalTaskRepository, AuditLogRepository,
    CreateRefundCase, Currency, DomainError, IdempotencyBeginResult, IdempotencyStore, Money,
    NewAuditLog, Order, OrderRepository, OrderStatus, RefundCaseRepository, RefundCaseStatus,
    RefundTransactionRepository, RefundTxStatus, RiskLevel, UserRepository, UserRole,
};
use infrastructure::{
    PgApprovalTaskRepository, PgAuditLogRepository, PgIdempotencyStore, PgOrderRepository,
    PgRefundCaseRepository, PgRefundTransactionRepository, PgUserRepository, connect_database_url,
    sha256_hex, verify_audit_chain,
};
use migration::{Migrator, MigratorTrait};
use sea_orm::{ConnectionTrait, DatabaseConnection, DbBackend, Statement};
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
    let case_id = verify_case_and_approval(&db, order.id).await.unwrap();
    verify_refund_transactions(&db, case_id).await.unwrap();
    verify_immutable_audit_chain(&db, order.id).await.unwrap();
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

    assert_eq!(
        idem_store.begin(scope, &key, &h1, 300).await?,
        IdempotencyBeginResult::Acquired
    );
    assert!(matches!(
        idem_store.begin(scope, &key, &h2, 300).await,
        Err(DomainError::IdempotencyPayloadMismatch { .. })
    ));
    idem_store
        .complete(scope, &key, 200, json!({"ok": true}))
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
            Ok(IdempotencyBeginResult::Acquired) => acquired_count += 1,
            Err(DomainError::IdempotencyInProgress { .. }) => in_progress_count += 1,
            other => {
                return Err(format!("unexpected concurrent idempotency outcome: {other:?}").into());
            }
        }
    }
    assert_eq!(acquired_count, 1);
    assert_eq!(in_progress_count, 9);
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
