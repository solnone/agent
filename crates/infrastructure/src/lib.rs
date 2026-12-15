//! Infrastructure layer: `SeaORM` repositories, idempotency store,
//! tamper-evident audit log, auth/JWT, LINE Messaging API adapter, and payment gateway.

pub mod audit;
pub mod auth;
pub mod config;
pub mod db;
pub mod entities;
pub mod idempotency;
pub mod in_memory;
pub mod line;
pub mod payment_gateway;
pub mod repositories;
pub mod seed;
pub mod telemetry;

pub use audit::{
    AuditHashInput, GENESIS_HASH, PgAuditLogRepository, canonicalize_json, compute_entry_hash,
    redact_pii, verify_audit_chain, verify_audit_chain_from,
};
pub use auth::{
    AuthClaims, JWT_AUDIENCE, JWT_ISSUER, JwtService, MIN_JWT_SECRET_LEN, PasswordService,
    compute_line_signature, verify_line_signature,
};
pub use config::{AppConfig, AppEnvironment, ConfigError, LlmProviderKind, LogFormat};
pub use db::{connect_database, connect_database_url};
pub use idempotency::{InMemoryIdempotencyStore, PgIdempotencyStore, sha256_hex};
pub use in_memory::{
    InMemoryApprovalTaskRepository, InMemoryAuditLogRepository, InMemoryOrderRepository,
    InMemoryRefundCaseRepository, InMemoryRefundTransactionRepository, InMemoryUserRepository,
};
pub use line::{HttpLineNotifier, MockLineNotifier, RecordedLineMessage};
pub use payment_gateway::{FaultMode, MockPaymentGateway};
pub use repositories::{
    PgApprovalTaskRepository, PgOrderRepository, PgRefundCaseRepository,
    PgRefundTransactionRepository, PgUserRepository,
};
pub use seed::seed_demo_data;
pub use telemetry::init_tracing;

#[cfg(test)]
mod tests {
    use chrono::DateTime;
    use domain::{
        ActorType, AuditLogEntry, Currency, DomainError, GatewayError, GatewayQueryResult,
        GatewayRefundRequest, IdempotencyBeginResult, IdempotencyStore, Money, PaymentGateway,
        UserRole,
    };
    use secrecy::SecretString;
    use serde_json::json;
    use uuid::Uuid;

    use super::*;

    #[test]
    fn argon2_password_hash_and_verify_round_trip() {
        let secret = SecretString::from("StrongPassword!2026");
        let wrong = SecretString::from("WrongPassword");

        let hashed = PasswordService::hash_password(&secret).unwrap();
        assert!(PasswordService::verify_password(&secret, &hashed).unwrap());
        assert!(!PasswordService::verify_password(&wrong, &hashed).unwrap());
    }

    #[test]
    fn jwt_enforces_secret_length_issuer_audience_and_signature() {
        // Short secret rejected
        assert!(matches!(
            JwtService::new(SecretString::from("too-short")),
            Err(DomainError::Validation(_))
        ));

        let svc = JwtService::new(SecretString::from("super-secret-signing-key-32bytes")).unwrap();
        let other =
            JwtService::new(SecretString::from("different-signing-key-32bytes-xx")).unwrap();
        let user_id = Uuid::new_v4();

        let token = svc
            .issue_token(
                user_id,
                "reviewer@example.com",
                UserRole::RefundReviewer,
                3600,
            )
            .unwrap();
        let claims = svc.verify_token(&token).unwrap();
        assert_eq!(claims.sub, user_id);
        assert_eq!(claims.role, UserRole::RefundReviewer);
        assert_eq!(claims.iss, JWT_ISSUER);
        assert_eq!(claims.aud, JWT_AUDIENCE);

        assert!(matches!(
            other.verify_token(&token),
            Err(DomainError::Unauthorized(_))
        ));
    }

    #[test]
    fn line_hmac_signature_verifies_and_rejects_tampering() {
        let secret = SecretString::from("line-channel-secret");
        let body = br#"{"events":[{"type":"message"}]}"#;
        let sig = compute_line_signature(&secret, body).unwrap();

        assert!(verify_line_signature(&secret, body, &sig));
        assert!(!verify_line_signature(&secret, br#"{"events":[]}"#, &sig));
        assert!(!verify_line_signature(&secret, body, "not-valid-base64!!!"));
        assert!(!verify_line_signature(
            &SecretString::from("other-secret"),
            body,
            &sig
        ));
    }

    #[test]
    fn canonical_json_is_key_order_invariant() {
        let left: serde_json::Value =
            serde_json::from_str(r#"{"b":1,"a":{"y":2,"x":[3,{"k":4,"j":5}]}}"#).unwrap();
        let right: serde_json::Value =
            serde_json::from_str(r#"{"a":{"x":[3,{"j":5,"k":4}],"y":2},"b":1}"#).unwrap();

        assert_eq!(
            canonicalize_json(&left).unwrap(),
            canonicalize_json(&right).unwrap()
        );
    }

    #[test]
    fn audit_pii_redaction_and_chain_tamper_detection() {
        let raw = json!({
            "order_no": "ORD-2026-001",
            "customer_phone": "0912345678",
            "api_key": "sk-secret",
            "nested": {
                "email": "user@example.com",
                "reason": "duplicate charge"
            }
        });
        let redacted = redact_pii(&raw);
        assert_eq!(redacted["order_no"], "ORD-2026-001");
        assert_eq!(redacted["customer_phone"], "[REDACTED]");
        assert_eq!(redacted["api_key"], "[REDACTED]");
        assert_eq!(redacted["nested"]["email"], "[REDACTED]");
        assert_eq!(redacted["nested"]["reason"], "duplicate charge");

        let ts1 = DateTime::from_timestamp_millis(1_765_800_000_000).unwrap();
        let ts2 = DateTime::from_timestamp_millis(1_765_800_001_000).unwrap();
        let h1 = compute_entry_hash(&AuditHashInput {
            prev_hash: GENESIS_HASH,
            trace_id: "trace-1",
            workflow_id: Some("wf-1"),
            entity_type: "refund_case",
            entity_id: "case-1",
            actor_type: ActorType::Customer,
            actor_id: "U123",
            action: "LINE_MESSAGE_RECEIVED",
            payload_json: &redacted,
            created_at: ts1,
        })
        .unwrap();
        let payload2 = json!({"decision": "APPROVE"});
        let h2 = compute_entry_hash(&AuditHashInput {
            prev_hash: &h1,
            trace_id: "trace-1",
            workflow_id: Some("wf-1"),
            entity_type: "refund_case",
            entity_id: "case-1",
            actor_type: ActorType::Human,
            actor_id: "reviewer-1",
            action: "HUMAN_APPROVED",
            payload_json: &payload2,
            created_at: ts2,
        })
        .unwrap();

        let mut entries = vec![
            AuditLogEntry {
                id: 1,
                trace_id: "trace-1".to_owned(),
                workflow_id: Some("wf-1".to_owned()),
                entity_type: "refund_case".to_owned(),
                entity_id: "case-1".to_owned(),
                actor_type: ActorType::Customer,
                actor_id: "U123".to_owned(),
                action: "LINE_MESSAGE_RECEIVED".to_owned(),
                payload_json: redacted,
                prev_hash: GENESIS_HASH.to_owned(),
                entry_hash: h1.clone(),
                created_at: ts1,
            },
            AuditLogEntry {
                id: 2,
                trace_id: "trace-1".to_owned(),
                workflow_id: Some("wf-1".to_owned()),
                entity_type: "refund_case".to_owned(),
                entity_id: "case-1".to_owned(),
                actor_type: ActorType::Human,
                actor_id: "reviewer-1".to_owned(),
                action: "HUMAN_APPROVED".to_owned(),
                payload_json: payload2,
                prev_hash: h1,
                entry_hash: h2,
                created_at: ts2,
            },
        ];

        assert!(verify_audit_chain(&entries).is_ok());
        assert!(verify_audit_chain_from(&entries[1..], &entries[0].entry_hash).is_ok());

        // Tamper entry 1 payload -> chain verification MUST fail
        entries[0].payload_json = json!({"order_no": "ORD-TAMPERED"});
        assert!(matches!(
            verify_audit_chain(&entries),
            Err(DomainError::TamperDetected { audit_id: 1, .. })
        ));
    }

    #[tokio::test]
    async fn in_memory_idempotency_store_enforces_lock_mismatch_and_replay() {
        let store = InMemoryIdempotencyStore::new();
        let hash_a = sha256_hex(br#"{"amount":1000}"#);
        let hash_b = sha256_hex(br#"{"amount":2000}"#);

        assert_eq!(
            store.begin("refund", "key-1", &hash_a, 300).await.unwrap(),
            IdempotencyBeginResult::Acquired
        );

        // Concurrent in-flight request rejected
        assert!(matches!(
            store.begin("refund", "key-1", &hash_a, 300).await,
            Err(DomainError::IdempotencyInProgress { .. })
        ));

        // Same key with different payload rejected
        assert!(matches!(
            store.begin("refund", "key-1", &hash_b, 300).await,
            Err(DomainError::IdempotencyPayloadMismatch { .. })
        ));

        // Complete -> replay cached response
        store
            .complete("refund", "key-1", 200, json!({"refunded": true}))
            .await
            .unwrap();
        assert_eq!(
            store.begin("refund", "key-1", &hash_a, 300).await.unwrap(),
            IdempotencyBeginResult::Replay {
                response_status: 200,
                response_body: json!({"refunded": true}),
            }
        );

        // Release allows fresh acquisition
        store.release("refund", "key-2").await.unwrap();
        assert_eq!(
            store.begin("refund", "key-2", &hash_b, 300).await.unwrap(),
            IdempotencyBeginResult::Acquired
        );
        store.release("refund", "key-2").await.unwrap();
        assert_eq!(
            store.begin("refund", "key-2", &hash_b, 300).await.unwrap(),
            IdempotencyBeginResult::Acquired
        );
    }

    #[tokio::test]
    async fn payment_gateway_timeout_reconciliation_prevents_double_refund() {
        let gateway = MockPaymentGateway::new();
        let req = GatewayRefundRequest {
            provider_idempotency_key: "prov-idem-001".to_owned(),
            order_no: "ORD-2026-001".to_owned(),
            amount: Money::new(3500, Currency::Twd).unwrap(),
            reason: "customer requested".to_owned(),
        };

        // Scenario A: Timeout AFTER gateway committed refund
        gateway.enqueue_fault(FaultMode::TimeoutAfterCommit);
        let first = gateway.execute_refund(req.clone()).await;
        assert!(matches!(first, Err(GatewayError::TimeoutUnknownOutcome(_))));

        // Reconcile using the SAME provider_idempotency_key instead of blind retry
        let reconciled = gateway
            .query_refund_by_idempotency_key(&req.provider_idempotency_key)
            .await
            .unwrap();
        assert!(matches!(
            reconciled,
            GatewayQueryResult::FoundSucceeded {
                amount_minor: 3500,
                ..
            }
        ));
        assert_eq!(gateway.committed_refund_count(), 1);

        // Scenario B: Timeout BEFORE reaching gateway -> reconcile returns NotFound -> safe retry
        let req2 = GatewayRefundRequest {
            provider_idempotency_key: "prov-idem-002".to_owned(),
            order_no: "ORD-2026-002".to_owned(),
            amount: Money::new(1200, Currency::Twd).unwrap(),
            reason: "wrong item".to_owned(),
        };
        gateway.enqueue_fault(FaultMode::TimeoutBeforeCommit);
        assert!(matches!(
            gateway.execute_refund(req2.clone()).await,
            Err(GatewayError::TimeoutUnknownOutcome(_))
        ));
        assert_eq!(
            gateway
                .query_refund_by_idempotency_key(&req2.provider_idempotency_key)
                .await
                .unwrap(),
            GatewayQueryResult::NotFound
        );
        assert!(gateway.execute_refund(req2).await.is_ok());
        assert_eq!(gateway.committed_refund_count(), 2);
    }
}
