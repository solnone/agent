//! Live `PostgreSQL` integration tests verifying migrations, row locking,
//! idempotency persistence, hash-chained audit logs, and immutability triggers.

use domain::{
    ActorType, AuditLogRepository, Currency, DomainError, IdempotencyBeginResult, IdempotencyStore,
    Money, NewAuditLog, OrderRepository, OrderStatus,
};
use infrastructure::{
    PgAuditLogRepository, PgIdempotencyStore, PgOrderRepository, connect_database_url, sha256_hex,
    verify_audit_chain,
};
use migration::{Migrator, MigratorTrait};
use sea_orm::{ConnectionTrait, DbBackend, Statement};
use serde_json::json;
use uuid::Uuid;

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

    // 1. Row-locked refund prevents over-refund
    let order_repo = PgOrderRepository::new(db.clone());
    let order_no = format!("ORD-IT-{}", Uuid::new_v4());
    let order = order_repo
        .create(
            &order_no,
            "U-IT-001",
            Money::new(2000, Currency::Twd).unwrap(),
            OrderStatus::Paid,
            None,
        )
        .await
        .unwrap();

    let after_partial = order_repo
        .apply_refund_locked(order.id, Money::new(1200, Currency::Twd).unwrap())
        .await
        .unwrap();
    assert_eq!(after_partial.refunded.minor(), 1200);
    assert_eq!(after_partial.status, OrderStatus::PartiallyRefunded);

    let over_refund = order_repo
        .apply_refund_locked(order.id, Money::new(900, Currency::Twd).unwrap())
        .await;
    assert!(matches!(over_refund, Err(DomainError::Conflict(_))));

    // 2. PostgreSQL idempotency store acquire -> mismatch -> complete -> replay
    let idem_store = PgIdempotencyStore::new(db.clone());
    let scope = "it-refund";
    let key = format!("key-{}", Uuid::new_v4());
    let h1 = sha256_hex(b"payload-1");
    let h2 = sha256_hex(b"payload-2");

    assert_eq!(
        idem_store.begin(scope, &key, &h1, 300).await.unwrap(),
        IdempotencyBeginResult::Acquired
    );
    assert!(matches!(
        idem_store.begin(scope, &key, &h2, 300).await,
        Err(DomainError::IdempotencyPayloadMismatch { .. })
    ));
    idem_store
        .complete(scope, &key, 200, json!({"ok": true}))
        .await
        .unwrap();
    assert_eq!(
        idem_store.begin(scope, &key, &h1, 300).await.unwrap(),
        IdempotencyBeginResult::Replay {
            response_status: 200,
            response_body: json!({"ok": true}),
        }
    );

    // 3. Audit log hash-chain & DB immutability trigger
    let audit_repo = PgAuditLogRepository::new(db.clone());
    let e1 = audit_repo
        .append(NewAuditLog {
            trace_id: "trace-it-1".to_owned(),
            workflow_id: Some("wf-it-1".to_owned()),
            entity_type: "order".to_owned(),
            entity_id: order.id.to_string(),
            actor_type: ActorType::System,
            actor_id: "integration-test".to_owned(),
            action: "ORDER_REFUND_TEST".to_owned(),
            payload_json: json!({"customer_email": "secret@example.com", "amount": 1200}),
        })
        .await
        .unwrap();
    assert_eq!(e1.payload_json["customer_email"], "[REDACTED]");

    let all_entries = audit_repo.list_all_ordered(10_000).await.unwrap();
    verify_audit_chain(&all_entries).unwrap();

    // Attempt SQL UPDATE on audit_logs -> PostgreSQL trigger MUST reject!
    let tamper_res = db
        .execute_raw(Statement::from_sql_and_values(
            DbBackend::Postgres,
            "UPDATE audit_logs SET action = 'TAMPERED' WHERE id = $1",
            [e1.id.into()],
        ))
        .await;
    assert!(tamper_res.is_err());
}
