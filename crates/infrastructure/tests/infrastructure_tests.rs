//! Infrastructure unit and adapter tests.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
use chrono::{DateTime, Duration, Utc};
use domain::{
    ActorType, ApprovalDecisionKind, ApprovalStatus, ApprovalTaskRepository, AuditLogEntry,
    AuditLogRepository, CreateRefundCase, Currency, DomainError, GatewayError, GatewayQueryResult,
    GatewayRefundRequest, IdempotencyBeginResult, IdempotencyStore, LineNotifier,
    ManualResolutionKind, ManualResolveCaseCommand, Money, NewAuditLog, OrderRepository,
    OrderStatus, PaymentGateway, RefundCaseRepository, RefundCaseStatus,
    RefundSettlementRepository, RefundTransactionRepository, RefundTxStatus, ReserveRefundCommand,
    RiskLevel, SettleRefundCommand, TokenRevocationStore, TransitionRefundTxCommand, UserRole,
};
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use secrecy::SecretString;
use serde_json::json;
use uuid::Uuid;

use infrastructure::{
    notification_outbox::{compute_retry_backoff_secs, line_retry_key_for_notification},
    *,
};

fn sample_case_input(
    case_no: &str,
    workflow_id: &str,
    order_id: Uuid,
    status: RefundCaseStatus,
) -> CreateRefundCase {
    CreateRefundCase {
        case_no: case_no.to_owned(),
        order_id: Some(order_id),
        workflow_id: workflow_id.to_owned(),
        customer_line_id: "U-CUST-1".to_owned(),
        requested_amount: Some(Money::new(500, Currency::Twd).unwrap()),
        reason: Some("test".to_owned()),
        status,
        risk_level: RiskLevel::Low,
        initiator_user_id: None,
    }
}

fn sample_gateway_req(key: &str, order_no: &str, minor: i64) -> GatewayRefundRequest {
    GatewayRefundRequest {
        provider_idempotency_key: key.to_owned(),
        order_no: order_no.to_owned(),
        amount: Money::new(minor, Currency::Twd).unwrap(),
        reason: "test".to_owned(),
    }
}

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
    let other = JwtService::new(SecretString::from("different-signing-key-32bytes-xx")).unwrap();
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
            shard_id: 0,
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
            shard_id: 0,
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

    let IdempotencyBeginResult::Acquired {
        lease_token: key1_lease,
    } = store.begin("refund", "key-1", &hash_a, 300).await.unwrap()
    else {
        panic!("expected Acquired");
    };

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
        .complete(
            "refund",
            "key-1",
            key1_lease,
            200,
            json!({"refunded": true}),
            300,
        )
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
    store
        .release("refund", "key-2", Uuid::now_v7())
        .await
        .unwrap();
    let IdempotencyBeginResult::Acquired {
        lease_token: key2_lease,
    } = store.begin("refund", "key-2", &hash_b, 300).await.unwrap()
    else {
        panic!("expected Acquired");
    };
    store.release("refund", "key-2", key2_lease).await.unwrap();
    assert!(matches!(
        store.begin("refund", "key-2", &hash_b, 300).await.unwrap(),
        IdempotencyBeginResult::Acquired { .. }
    ));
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

#[test]
fn jwt_rejects_expired_wrong_issuer_wrong_audience_and_ttl_overflow() {
    let secret_str = "super-secret-signing-key-32bytes";
    let svc = JwtService::new(SecretString::from(secret_str)).unwrap();
    let user_id = Uuid::new_v4();

    assert!(matches!(
        svc.issue_token(user_id, "user@example.com", UserRole::Admin, u64::MAX),
        Err(DomainError::Validation(_))
    ));

    let now = u64::try_from(Utc::now().timestamp()).unwrap();
    let encoding_key = EncodingKey::from_secret(secret_str.as_bytes());
    let header = Header::new(Algorithm::HS256);

    let expired_claims = AuthClaims {
        iss: JWT_ISSUER.to_owned(),
        aud: JWT_AUDIENCE.to_owned(),
        sub: user_id,
        email: "user@example.com".to_owned(),
        role: UserRole::Admin,
        jti: None,
        token_version: Some(1),
        mfa_verified: false,
        mfa_setup_required: false,
        iat: now.saturating_sub(120),
        exp: now.saturating_sub(60),
    };
    let expired_tok = encode(&header, &expired_claims, &encoding_key).unwrap();
    assert!(matches!(
        svc.verify_token(&expired_tok),
        Err(DomainError::Unauthorized(_))
    ));

    let wrong_iss_claims = AuthClaims {
        iss: "other-issuer".to_owned(),
        aud: JWT_AUDIENCE.to_owned(),
        sub: user_id,
        email: "user@example.com".to_owned(),
        role: UserRole::Admin,
        jti: None,
        token_version: Some(1),
        mfa_verified: false,
        mfa_setup_required: false,
        iat: now,
        exp: now + 3600,
    };
    let wrong_iss_tok = encode(&header, &wrong_iss_claims, &encoding_key).unwrap();
    assert!(matches!(
        svc.verify_token(&wrong_iss_tok),
        Err(DomainError::Unauthorized(_))
    ));

    let wrong_aud_claims = AuthClaims {
        iss: JWT_ISSUER.to_owned(),
        aud: "other-audience".to_owned(),
        sub: user_id,
        email: "user@example.com".to_owned(),
        role: UserRole::Admin,
        jti: None,
        token_version: Some(1),
        mfa_verified: false,
        mfa_setup_required: false,
        iat: now,
        exp: now + 3600,
    };
    let wrong_aud_tok = encode(&header, &wrong_aud_claims, &encoding_key).unwrap();
    assert!(matches!(
        svc.verify_token(&wrong_aud_tok),
        Err(DomainError::Unauthorized(_))
    ));
}

#[test]
fn password_malformed_hash_and_line_signature_wrong_length() {
    let secret = SecretString::from("StrongPassword!2026");
    assert!(matches!(
        PasswordService::verify_password(&secret, "not-a-phc-hash"),
        Err(DomainError::Infrastructure(_))
    ));

    let line_secret = SecretString::from("line-channel-secret");
    let short_sig = BASE64_STANDARD.encode([0u8; 16]);
    assert!(!verify_line_signature(
        &line_secret,
        br#"{"events":[]}"#,
        &short_sig
    ));
}

#[test]
fn audit_chain_detects_prev_hash_metadata_and_handles_empty_and_array_pii() {
    assert!(verify_audit_chain(&[]).is_ok());

    let raw = json!({
        "API_KEY": "secret-1",
        "Password": "pw",
        "CreditCard": "4111",
        "UserPhone": "0912",
        "items": [
            { "email": "a@b.com", "sku": "SKU-1" },
            { "address": "Taipei", "qty": 2 }
        ]
    });
    let redacted = redact_pii(&raw);
    assert_eq!(redacted["API_KEY"], "[REDACTED]");
    assert_eq!(redacted["Password"], "[REDACTED]");
    assert_eq!(redacted["CreditCard"], "[REDACTED]");
    assert_eq!(redacted["UserPhone"], "[REDACTED]");
    assert_eq!(redacted["items"][0]["email"], "[REDACTED]");
    assert_eq!(redacted["items"][0]["sku"], "SKU-1");
    assert_eq!(redacted["items"][1]["address"], "[REDACTED]");
    assert_eq!(redacted["items"][1]["qty"], 2);

    let ts1 = DateTime::from_timestamp_millis(1_765_800_000_000).unwrap();
    let payload = json!({"ok": true});
    let h1 = compute_entry_hash(&AuditHashInput {
        prev_hash: GENESIS_HASH,
        trace_id: "trace-1",
        workflow_id: None,
        entity_type: "order",
        entity_id: "ord-1",
        actor_type: ActorType::System,
        actor_id: "sys",
        action: "ORDER_CHECKED",
        payload_json: &payload,
        created_at: ts1,
    })
    .unwrap();

    let base = AuditLogEntry {
        id: 1,
        shard_id: 0,
        trace_id: "trace-1".to_owned(),
        workflow_id: None,
        entity_type: "order".to_owned(),
        entity_id: "ord-1".to_owned(),
        actor_type: ActorType::System,
        actor_id: "sys".to_owned(),
        action: "ORDER_CHECKED".to_owned(),
        payload_json: payload,
        prev_hash: GENESIS_HASH.to_owned(),
        entry_hash: h1,
        created_at: ts1,
    };

    let mut wrong_prev = vec![base.clone()];
    wrong_prev[0].prev_hash = "f".repeat(64);
    assert!(matches!(
        verify_audit_chain(&wrong_prev),
        Err(DomainError::TamperDetected { audit_id: 1, .. })
    ));

    let mut tampered_action = vec![base.clone()];
    tampered_action[0].action = "OTHER_ACTION".to_owned();
    assert!(matches!(
        verify_audit_chain(&tampered_action),
        Err(DomainError::TamperDetected { audit_id: 1, .. })
    ));

    let mut tampered_actor = vec![base.clone()];
    tampered_actor[0].actor_id = "attacker".to_owned();
    assert!(matches!(
        verify_audit_chain(&tampered_actor),
        Err(DomainError::TamperDetected { audit_id: 1, .. })
    ));

    let mut tampered_ts = vec![base];
    tampered_ts[0].created_at = DateTime::from_timestamp_millis(1_765_800_001_000).unwrap();
    assert!(matches!(
        verify_audit_chain(&tampered_ts),
        Err(DomainError::TamperDetected { audit_id: 1, .. })
    ));
}

#[tokio::test]
async fn in_memory_idempotency_ttl_expiry_and_scope_isolation() {
    let store = InMemoryIdempotencyStore::new();
    let hash_a = sha256_hex(b"payload-a");
    let hash_b = sha256_hex(b"payload-b");

    assert!(matches!(
        store.begin("scope-a", "k1", &hash_a, 0).await.unwrap(),
        IdempotencyBeginResult::Acquired { .. }
    ));
    // Expired entry allows fresh acquisition even with a different payload hash
    assert!(matches!(
        store.begin("scope-a", "k1", &hash_b, 300).await.unwrap(),
        IdempotencyBeginResult::Acquired { .. }
    ));

    // Scope isolation: same key in different scopes are independent
    assert!(matches!(
        store
            .begin("scope-a", "k-shared", &hash_a, 300)
            .await
            .unwrap(),
        IdempotencyBeginResult::Acquired { .. }
    ));
    assert!(matches!(
        store
            .begin("scope-b", "k-shared", &hash_b, 300)
            .await
            .unwrap(),
        IdempotencyBeginResult::Acquired { .. }
    ));
}

#[tokio::test]
async fn idempotency_expired_in_progress_lease_allows_reacquire_and_complete_extends_ttl() {
    let store = InMemoryIdempotencyStore::new();
    let hash = sha256_hex(br#"{"event":"evt-crash"}"#);

    // Simulate a crashed worker whose short InProgress lease expired immediately.
    assert!(matches!(
        store.begin("webhook", "evt-crash", &hash, 0).await.unwrap(),
        IdempotencyBeginResult::Acquired { .. }
    ));
    let IdempotencyBeginResult::Acquired {
        lease_token: crash_lease,
    } = store
        .begin("webhook", "evt-crash", &hash, 60)
        .await
        .unwrap()
    else {
        panic!("expected Acquired");
    };
    store
        .complete(
            "webhook",
            "evt-crash",
            crash_lease,
            200,
            json!({"workflow_id": "wf-1"}),
            86_400,
        )
        .await
        .unwrap();
    assert_eq!(
        store
            .begin("webhook", "evt-crash", &hash, 60)
            .await
            .unwrap(),
        IdempotencyBeginResult::Replay {
            response_status: 200,
            response_body: json!({"workflow_id": "wf-1"}),
        }
    );

    // Completing a key acquired with an expired lease promotes expires_at to the full TTL.
    let IdempotencyBeginResult::Acquired {
        lease_token: promote_lease,
    } = store
        .begin("webhook", "evt-promote", &hash, 0)
        .await
        .unwrap()
    else {
        panic!("expected Acquired");
    };
    store
        .complete(
            "webhook",
            "evt-promote",
            promote_lease,
            200,
            json!({"workflow_id": "wf-2"}),
            86_400,
        )
        .await
        .unwrap();
    assert_eq!(
        store
            .begin("webhook", "evt-promote", &hash, 60)
            .await
            .unwrap(),
        IdempotencyBeginResult::Replay {
            response_status: 200,
            response_body: json!({"workflow_id": "wf-2"}),
        }
    );
}

#[tokio::test]
async fn in_memory_order_repo_enforces_uniqueness_and_idor() {
    let orders = InMemoryOrderRepository::new();
    orders
        .create(
            "ORD-UNIQ-1",
            "U-CUST-1",
            Money::new(1_000, Currency::Twd).unwrap(),
            OrderStatus::Paid,
            None,
        )
        .await
        .unwrap();
    assert!(matches!(
        orders
            .create(
                "ORD-UNIQ-1",
                "U-CUST-1",
                Money::new(1_000, Currency::Twd).unwrap(),
                OrderStatus::Paid,
                None,
            )
            .await,
        Err(DomainError::Conflict(_))
    ));
    assert!(
        orders
            .find_by_order_no_for_customer("ORD-UNIQ-1", "U-OTHER")
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        orders
            .find_by_order_no_for_customer("ORD-UNIQ-1", "U-CUST-1")
            .await
            .unwrap()
            .is_some()
    );
}

#[tokio::test]
async fn in_memory_case_repo_enforces_optimistic_lock_and_queries() {
    let order_id = Uuid::new_v4();
    let cases = InMemoryRefundCaseRepository::new();
    let c1 = cases
        .create(sample_case_input(
            "RC-1",
            "wf-shared",
            order_id,
            RefundCaseStatus::EvaluatingEligibility,
        ))
        .await
        .unwrap();
    assert!(matches!(
        cases
            .create(sample_case_input(
                "RC-1",
                "wf-shared",
                order_id,
                RefundCaseStatus::Analyzing,
            ))
            .await,
        Err(DomainError::Conflict(_))
    ));
    assert!(matches!(
        cases
            .update_status_optimistic(c1.id, 99, RefundCaseStatus::PendingHumanApproval, None)
            .await,
        Err(DomainError::OptimisticLockConflict(_))
    ));
    assert!(matches!(
        cases
            .update_status_optimistic(c1.id, 1, RefundCaseStatus::Refunded, None)
            .await,
        Err(DomainError::InvalidStateTransition { .. })
    ));
    let updated = cases
        .update_status_optimistic(
            c1.id,
            1,
            RefundCaseStatus::PendingHumanApproval,
            Some(RiskLevel::High),
        )
        .await
        .unwrap();
    assert_eq!(updated.version, 2);
    assert_eq!(updated.risk_level, RiskLevel::High);

    let c2 = cases
        .create(sample_case_input(
            "RC-2",
            "wf-shared",
            order_id,
            RefundCaseStatus::Analyzing,
        ))
        .await
        .unwrap();
    assert_eq!(
        cases
            .find_by_workflow_id("wf-shared")
            .await
            .unwrap()
            .unwrap()
            .id,
        c2.id
    );
    assert_eq!(
        cases
            .count_recent_by_customer("U-CUST-1", Utc::now() - Duration::minutes(1), None)
            .await
            .unwrap(),
        2
    );
    assert_eq!(
        cases
            .count_recent_by_customer("U-CUST-1", Utc::now() + Duration::minutes(1), None)
            .await
            .unwrap(),
        0
    );
}

#[tokio::test]
async fn in_memory_approval_and_tx_repos_enforce_state_and_uniqueness() {
    let approvals = InMemoryApprovalTaskRepository::new();
    let now = Utc::now();
    let case1 = Uuid::new_v4();
    let case2 = Uuid::new_v4();
    let t_later = approvals
        .create(case1, UserRole::RefundReviewer, now + Duration::hours(4))
        .await
        .unwrap();
    let t_sooner = approvals
        .create(case2, UserRole::FinanceApprover, now + Duration::hours(1))
        .await
        .unwrap();

    let esc = approvals.mark_escalated(t_later.id).await.unwrap();
    assert_eq!(esc.status, ApprovalStatus::Escalated);
    assert_eq!(
        approvals.mark_escalated(t_later.id).await.unwrap().status,
        ApprovalStatus::Escalated
    );

    let pending = approvals.list_pending().await.unwrap();
    assert_eq!(pending.len(), 2);
    assert_eq!(pending[0].id, t_sooner.id);
    assert_eq!(pending[1].id, t_later.id);

    let reviewer = Uuid::new_v4();
    let decided = approvals
        .record_decision(t_sooner.id, reviewer, ApprovalDecisionKind::Approve, None)
        .await
        .unwrap();
    assert_eq!(decided.status, ApprovalStatus::Approved);
    assert!(matches!(
        approvals
            .record_decision(t_sooner.id, reviewer, ApprovalDecisionKind::Reject, None)
            .await,
        Err(DomainError::Conflict(_))
    ));
    assert!(matches!(
        approvals.mark_escalated(t_sooner.id).await,
        Err(DomainError::Conflict(_))
    ));
    assert_eq!(approvals.list_pending().await.unwrap().len(), 1);

    let txs = InMemoryRefundTransactionRepository::new();
    let tx = txs
        .create_pending(case1, "idem-tx-1", Money::new(500, Currency::Twd).unwrap())
        .await
        .unwrap();
    assert_eq!(tx.attempt_count, 1);
    assert!(matches!(
        txs.create_pending(case1, "idem-tx-1", Money::new(500, Currency::Twd).unwrap())
            .await,
        Err(DomainError::Conflict(_))
    ));
    let tx_timeout = txs
        .update_status(
            tx.id,
            RefundTxStatus::UnknownTimeout,
            None,
            Some("timeout".to_owned()),
            false,
            None,
        )
        .await
        .unwrap();
    assert_eq!(tx_timeout.attempt_count, 1);
    let tx_retry = txs
        .update_status(tx.id, RefundTxStatus::Pending, None, None, true, Some(now))
        .await
        .unwrap();
    assert_eq!(tx_retry.attempt_count, 2);
    let tx_done = txs
        .update_status(
            tx.id,
            RefundTxStatus::Succeeded,
            Some("pgw-1".to_owned()),
            None,
            false,
            None,
        )
        .await
        .unwrap();
    assert_eq!(tx_done.attempt_count, 2);
    assert!(matches!(
        txs.update_status(tx.id, RefundTxStatus::Failed, None, None, false, None)
            .await,
        Err(DomainError::InvalidStateTransition { .. })
    ));
}

#[tokio::test]
async fn payment_gateway_hard_decline_transient_503_and_idempotent_replay() {
    let gateway = MockPaymentGateway::new();

    // HardDecline caches decline and reports FoundFailed on query
    let decl_req = sample_gateway_req("key-decline", "ORD-D1", 500);
    gateway.enqueue_fault(FaultMode::HardDecline("bank rejected".to_owned()));
    assert!(matches!(
        gateway.execute_refund(decl_req.clone()).await,
        Err(GatewayError::PermanentDecline(ref msg)) if msg == "bank rejected"
    ));
    assert!(matches!(
        gateway.execute_refund(decl_req).await,
        Err(GatewayError::PermanentDecline(ref msg)) if msg == "bank rejected"
    ));
    assert_eq!(
        gateway
            .query_refund_by_idempotency_key("key-decline")
            .await
            .unwrap(),
        GatewayQueryResult::FoundFailed {
            reason: "bank rejected".to_owned()
        }
    );

    // Transient503 does not commit or cache failure
    let req_503 = sample_gateway_req("key-503", "ORD-503", 500);
    gateway.enqueue_fault(FaultMode::Transient503);
    assert!(matches!(
        gateway.execute_refund(req_503.clone()).await,
        Err(GatewayError::TransientUnavailable(_))
    ));
    assert_eq!(
        gateway
            .query_refund_by_idempotency_key("key-503")
            .await
            .unwrap(),
        GatewayQueryResult::NotFound
    );
    assert_eq!(gateway.committed_refund_count(), 0);

    // Success replays idempotently with same provider_tx_id
    let first = gateway.execute_refund(req_503.clone()).await.unwrap();
    let second = gateway.execute_refund(req_503).await.unwrap();
    assert_eq!(first.provider_tx_id, second.provider_tx_id);
    assert_eq!(gateway.committed_refund_count(), 1);
}

#[tokio::test]
async fn line_notifiers_validate_token_and_record_messages() {
    let http = HttpLineNotifier::new(SecretString::from("   ")).unwrap();
    assert!(matches!(
        http.push_text("U123", "hello").await,
        Err(DomainError::Validation(_))
    ));
    assert!(matches!(
        http.reply_text("tok-1", "hello").await,
        Err(DomainError::Validation(_))
    ));

    let mock = MockLineNotifier::new();
    mock.reply_text("tok-1", "reply msg").await.unwrap();
    mock.push_text("U-1", "push msg").await.unwrap();

    let snap = mock.messages();
    assert_eq!(snap.len(), 2);
    assert_eq!(snap[0].kind, "reply");
    assert_eq!(snap[0].target, "tok-1");
    assert_eq!(snap[1].kind, "push");
    assert_eq!(snap[1].target, "U-1");

    let drained = mock.take_messages();
    assert_eq!(drained.len(), 2);
    assert_eq!(mock.messages(), []);

    let logging_mock = MockLineNotifier::with_logging();
    logging_mock
        .push_text("U-SIM-1", "simulator msg")
        .await
        .unwrap();
    assert_eq!(logging_mock.messages().len(), 1);
    assert_eq!(logging_mock.messages()[0].text, "simulator msg");
}

#[tokio::test]
async fn build_line_notifier_uses_mock_when_simulator_enabled() {
    let mut cfg = AppConfig::from_lookup(|_| None).unwrap();
    cfg.enable_line_simulator = true;
    cfg.line_channel_access_token = SecretString::from("non-empty-token");

    let notifier = build_line_notifier(&cfg).unwrap();
    notifier
        .reply_text("sim-reply-1", "hello sim")
        .await
        .unwrap();
    notifier.push_text("U-SIM-1", "push sim").await.unwrap();
}

#[tokio::test]
async fn in_memory_settlement_is_idempotent_for_partial_refunds() {
    let orders = InMemoryOrderRepository::new();
    let cases = InMemoryRefundCaseRepository::new();
    let txs = InMemoryRefundTransactionRepository::new();
    let audit_logs = InMemoryAuditLogRepository::new();
    let settlement =
        InMemoryRefundSettlementRepository::new(orders.clone(), cases.clone(), txs.clone())
            .with_audit_logs(audit_logs.clone());

    let order = orders
        .create(
            "ORD-SETTLE-1",
            "U-1",
            Money::new(1_000, Currency::Twd).unwrap(),
            OrderStatus::Paid,
            None,
        )
        .await
        .unwrap();
    let case = cases
        .create(CreateRefundCase {
            case_no: "RC-SETTLE-1".to_owned(),
            order_id: Some(order.id),
            workflow_id: "wf-settle-1".to_owned(),
            customer_line_id: "U-1".to_owned(),
            requested_amount: Some(Money::new(300, Currency::Twd).unwrap()),
            reason: Some("partial".to_owned()),
            status: RefundCaseStatus::RefundExecuting,
            risk_level: RiskLevel::Low,
            initiator_user_id: None,
        })
        .await
        .unwrap();
    let tx = txs
        .create_pending(
            case.id,
            "refund-case-settle-1",
            Money::new(300, Currency::Twd).unwrap(),
        )
        .await
        .unwrap();

    let make_audit = || NewAuditLog {
        trace_id: "trace-settle-1".to_owned(),
        workflow_id: Some(case.workflow_id.clone()),
        entity_type: "refund_case".to_owned(),
        entity_id: case.id.to_string(),
        actor_type: ActorType::System,
        actor_id: "test".to_owned(),
        action: "REFUND_EXECUTED_SUCCEEDED".to_owned(),
        payload_json: serde_json::json!({ "amount_minor": 300 }),
    };

    let first = settlement
        .settle_succeeded_refund(SettleRefundCommand {
            tx_id: tx.id,
            case_id: case.id,
            provider_tx_id: "pgw-1".to_owned(),
            reconciled_at: None,
            allow_failed_manual_review_resolution: false,
            audit_entry: Some(make_audit()),
            outbox_notification: None,
        })
        .await
        .unwrap();
    assert!(!first.already_settled);
    assert_eq!(first.order.as_ref().unwrap().refunded.minor(), 300);
    assert_eq!(first.case.status, RefundCaseStatus::Refunded);

    let second = settlement
        .settle_succeeded_refund(SettleRefundCommand {
            tx_id: tx.id,
            case_id: case.id,
            provider_tx_id: "pgw-1".to_owned(),
            reconciled_at: None,
            allow_failed_manual_review_resolution: false,
            audit_entry: Some(make_audit()),
            outbox_notification: None,
        })
        .await
        .unwrap();
    assert!(second.already_settled);
    assert_eq!(second.order.as_ref().unwrap().refunded.minor(), 300);

    // Atomic audit entry written exactly once and hash-chain remains valid.
    let entries = audit_logs.list_all_ordered(10).await.unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].action, "REFUND_EXECUTED_SUCCEEDED");
    verify_audit_chain(&entries).unwrap();
}

#[tokio::test]
async fn in_memory_case_repo_updates_request_details() {
    let cases = InMemoryRefundCaseRepository::new();
    let orig_order = Uuid::new_v4();
    let new_order = Uuid::new_v4();
    let created = cases
        .create(sample_case_input(
            "RC-UPD-1",
            "wf-upd-1",
            orig_order,
            RefundCaseStatus::WaitingCustomerInfo,
        ))
        .await
        .unwrap();

    let updated = cases
        .update_request_details(
            created.id,
            Some(new_order),
            Some(Money::new(1_800, Currency::Twd).unwrap()),
            Some("updated reason".to_owned()),
        )
        .await
        .unwrap();

    assert_eq!(updated.order_id, Some(new_order));
    assert_eq!(updated.requested_amount.unwrap().minor(), 1_800);
    assert_eq!(updated.reason.as_deref(), Some("updated reason"));

    // Updating amount or reason with the same order_id must still fail once execution
    // has started or the case has entered manual review / terminal state.
    for (idx, blocked_status) in [
        RefundCaseStatus::RefundExecuting,
        RefundCaseStatus::Reconciling,
        RefundCaseStatus::FailedManualReview,
        RefundCaseStatus::Refunded,
    ]
    .into_iter()
    .enumerate()
    {
        let locked_case = cases
            .create(sample_case_input(
                &format!("RC-LOCK-{idx}"),
                &format!("wf-lock-{idx}"),
                orig_order,
                blocked_status,
            ))
            .await
            .unwrap();
        let err = cases
            .update_request_details(
                locked_case.id,
                Some(orig_order),
                Some(Money::new(9_999, Currency::Twd).unwrap()),
                Some("tampered reason".to_owned()),
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, DomainError::Conflict(_)),
            "expected Conflict for {blocked_status}, got {err:?}"
        );
    }
}

#[tokio::test]
async fn streaming_audit_verifier_paginates_and_detects_middle_batch_tamper() {
    struct TamperingRepo {
        inner: InMemoryAuditLogRepository,
    }

    #[async_trait::async_trait]
    impl AuditLogRepository for TamperingRepo {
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
            if let Some(row) = rows.iter_mut().find(|r| r.id == 5) {
                row.action = "TAMPERED".to_owned();
            }
            Ok(rows)
        }
        async fn latest_hashes_up_to(
            &self,
            up_to_id: i64,
        ) -> Result<std::collections::HashMap<i16, String>, DomainError> {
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
            if let Some(row) = rows.iter_mut().find(|r| r.id == 5) {
                row.action = "TAMPERED".to_owned();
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

    let repo = InMemoryAuditLogRepository::new();
    for idx in 0..10 {
        repo.append(NewAuditLog {
            trace_id: format!("trace-stream-{idx}"),
            workflow_id: None,
            entity_type: "order".to_owned(),
            entity_id: format!("ord-{idx}"),
            actor_type: ActorType::System,
            actor_id: "stream-test".to_owned(),
            action: "CHECKED".to_owned(),
            payload_json: json!({ "idx": idx }),
        })
        .await
        .unwrap();
    }

    let checked = verify_audit_log_stream(&repo, 3).await.unwrap();
    assert_eq!(checked, 10);

    let tampered_repo = TamperingRepo { inner: repo };
    assert!(matches!(
        verify_audit_log_stream(&tampered_repo, 3).await,
        Err(DomainError::TamperDetected { audit_id: 5, .. })
    ));
}

#[tokio::test]
async fn in_memory_idempotency_purge_expired_respects_expiry_and_limit() {
    let store = InMemoryIdempotencyStore::new();
    let hash = sha256_hex(b"payload");
    store.begin("gc", "exp-1", &hash, 0).await.unwrap();
    store.begin("gc", "exp-2", &hash, 0).await.unwrap();
    store.begin("gc", "exp-3", &hash, 0).await.unwrap();
    store.begin("gc", "live-1", &hash, 600).await.unwrap();

    let now = Utc::now() + Duration::seconds(1);
    let removed_first = store.purge_expired(now, 2).await.unwrap();
    assert_eq!(removed_first, 2);

    let removed_second = store.purge_expired(now, 10).await.unwrap();
    assert_eq!(removed_second, 1);

    // Live entry still replays or conflicts as InProgress
    assert!(matches!(
        store.begin("gc", "live-1", &hash, 600).await,
        Err(DomainError::IdempotencyInProgress { .. })
    ));
}

#[test]
fn http_payment_gateway_config_validates_required_fields() {
    let missing_url = AppConfig::from_lookup(|k| match k {
        "PAYMENT_GATEWAY_PROVIDER" => Some("http".to_owned()),
        "PAYMENT_GATEWAY_API_KEY" => Some("sk-gw".to_owned()),
        _ => None,
    });
    assert!(matches!(
        missing_url,
        Err(ConfigError::MissingEnv("PAYMENT_GATEWAY_BASE_URL"))
    ));

    let valid = AppConfig::from_lookup(|k| match k {
        "PAYMENT_GATEWAY_PROVIDER" => Some("http".to_owned()),
        "PAYMENT_GATEWAY_BASE_URL" => Some("https://psp.example.com".to_owned()),
        "PAYMENT_GATEWAY_API_KEY" => Some("sk-gw".to_owned()),
        _ => None,
    })
    .unwrap();
    assert_eq!(valid.payment_gateway_provider, PaymentGatewayKind::Http);
    assert!(build_payment_gateway(&valid).is_ok());
}

#[tokio::test]
async fn refund_case_list_active_by_customer_excludes_terminal_and_orders_newest_first() {
    let orders = InMemoryOrderRepository::new();
    let cases = InMemoryRefundCaseRepository::new();
    let order = orders
        .create(
            "ORD-ACTIVE-1",
            "U-CUST-1",
            Money::new(1000, Currency::Twd).unwrap(),
            OrderStatus::Paid,
            None,
        )
        .await
        .unwrap();

    let first = cases
        .create(sample_case_input(
            "CASE-ACT-1",
            "wf-act-1",
            order.id,
            RefundCaseStatus::WaitingCustomerInfo,
        ))
        .await
        .unwrap();
    let second = cases
        .create(sample_case_input(
            "CASE-ACT-2",
            "wf-act-2",
            order.id,
            RefundCaseStatus::PendingHumanApproval,
        ))
        .await
        .unwrap();
    for (idx, terminal_status) in [
        RefundCaseStatus::Refunded,
        RefundCaseStatus::AutoRejected,
        RefundCaseStatus::HumanRejected,
        RefundCaseStatus::FailedManualReview,
        RefundCaseStatus::Expired,
    ]
    .into_iter()
    .enumerate()
    {
        cases
            .create(sample_case_input(
                &format!("CASE-TERM-{idx}"),
                &format!("wf-term-{idx}"),
                order.id,
                terminal_status,
            ))
            .await
            .unwrap();
    }
    // Other customer's active case must not leak.
    let mut other_input = sample_case_input(
        "CASE-OTHER",
        "wf-other",
        order.id,
        RefundCaseStatus::Analyzing,
    );
    other_input.customer_line_id = "U-OTHER".to_owned();
    cases.create(other_input).await.unwrap();

    let active = cases.list_active_by_customer("U-CUST-1").await.unwrap();
    assert_eq!(active.len(), 2);
    assert_eq!(active[0].id, second.id);
    assert_eq!(active[1].id, first.id);

    // Advancing `first` moves it ahead of `second`.
    let updated_first = cases
        .update_status_optimistic(first.id, first.version, RefundCaseStatus::Analyzing, None)
        .await
        .unwrap();
    let reordered = cases.list_active_by_customer("U-CUST-1").await.unwrap();
    assert_eq!(reordered[0].id, updated_first.id);
    assert_eq!(reordered[1].id, second.id);
}

#[tokio::test]
async fn local_file_storage_round_trips_and_rejects_path_traversal() {
    use domain::AttachmentStorage;

    let dir = std::env::temp_dir().join(format!("refund-att-test-{}", Uuid::new_v4()));
    let storage = LocalFileAttachmentStorage::new(&dir);

    assert!(matches!(
        storage
            .put("../escape.png", "image/png", vec![1, 2, 3])
            .await,
        Err(DomainError::Validation(_))
    ));
    assert!(matches!(
        storage.put(".", "image/png", vec![1, 2, 3]).await,
        Err(DomainError::Validation(_))
    ));
    assert!(matches!(
        storage
            .put("evidence/./img.png", "image/png", vec![1, 2, 3])
            .await,
        Err(DomainError::Validation(_))
    ));
    assert!(matches!(
        storage.get("/abs/path.png").await,
        Err(DomainError::Validation(_))
    ));

    let key = "evidence/U-TEST/img-1.png";
    let payload = b"\x89PNG\r\n\x1A\nhello".to_vec();
    storage
        .put(key, "image/png", payload.clone())
        .await
        .unwrap();
    assert_eq!(storage.get(key).await.unwrap(), Some(payload));
    assert_eq!(
        storage.get("evidence/U-TEST/missing.png").await.unwrap(),
        None
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn in_memory_case_attachment_repo_links_workflow_attachments() {
    use domain::{CaseAttachmentRepository, CreateCaseAttachment};

    let repo = InMemoryCaseAttachmentRepository::new();
    let created = repo
        .create(CreateCaseAttachment {
            case_id: None,
            workflow_id: "wf-att-1".to_owned(),
            customer_line_id: "U-1".to_owned(),
            line_message_id: "msg-att-1".to_owned(),
            content_type: "image/png".to_owned(),
            size_bytes: 12,
            sha256: "abc123".to_owned(),
            storage_key: "evidence/U-1/a.png".to_owned(),
        })
        .await
        .unwrap();

    assert_eq!(
        repo.find_by_line_message_id("msg-att-1")
            .await
            .unwrap()
            .map(|a| a.id),
        Some(created.id)
    );
    let case_id = Uuid::new_v4();
    assert_eq!(repo.list_by_case(case_id).await.unwrap().len(), 0);
    assert_eq!(
        repo.link_workflow_attachments_to_case("wf-att-1", case_id)
            .await
            .unwrap(),
        1
    );
    assert_eq!(repo.list_by_case(case_id).await.unwrap().len(), 1);
}

#[tokio::test]
async fn sharded_audit_chain_verifies_across_multiple_shards_and_detects_shard_tampering() {
    let repo = InMemoryAuditLogRepository::with_shards(4);
    let mut seen_shards = std::collections::BTreeSet::new();
    for idx in 0..24 {
        let entry = repo
            .append(NewAuditLog {
                trace_id: format!("trace-{idx}"),
                workflow_id: Some(format!("wf-{idx}")),
                entity_type: "refund_case".to_owned(),
                entity_id: format!("case-{idx}"),
                actor_type: ActorType::System,
                actor_id: "sys".to_owned(),
                action: "SHARD_TEST".to_owned(),
                payload_json: json!({ "idx": idx }),
            })
            .await
            .unwrap();
        assert!((0..4).contains(&entry.shard_id));
        seen_shards.insert(entry.shard_id);
    }
    assert!(seen_shards.len() > 1, "expected entries across >1 shard");
    assert_eq!(verify_audit_log_stream(&repo, 7).await.unwrap(), 24);

    let mut all = repo.list_all_ordered(50).await.unwrap();
    let target_idx = all.iter().position(|e| e.shard_id != 0).unwrap();
    all[target_idx].shard_id = 0;
    assert!(matches!(
        verify_audit_chain(&all),
        Err(DomainError::TamperDetected { .. })
    ));
}

#[tokio::test]
async fn in_memory_rate_limit_store_enforces_atomic_multi_bucket_and_purge() {
    use domain::{RateLimitDecision, RateLimitStore};

    let store = InMemoryRateLimitStore::new();
    let pair = "pair:10.0.0.1:alice@example.com";
    let ip = "ip:10.0.0.1";

    assert_eq!(
        store
            .check_and_record_many(&[(pair, 2), (ip, 5)], 60)
            .await
            .unwrap(),
        RateLimitDecision::Allowed
    );
    assert_eq!(
        store
            .check_and_record_many(&[(pair, 2), (ip, 5)], 60)
            .await
            .unwrap(),
        RateLimitDecision::Allowed
    );
    // Pair bucket is full; ip bucket must NOT increment on rejection.
    assert!(matches!(
        store
            .check_and_record_many(&[(pair, 2), (ip, 5)], 60)
            .await
            .unwrap(),
        RateLimitDecision::Limited { .. }
    ));
    // Another email from the same IP still has 3 attempts remaining on ip bucket (5 - 2 = 3).
    let other_pair = "pair:10.0.0.1:bob@example.com";
    for _ in 0..3 {
        assert_eq!(
            store
                .check_and_record_many(&[(other_pair, 10), (ip, 5)], 60)
                .await
                .unwrap(),
            RateLimitDecision::Allowed
        );
    }
    assert!(matches!(
        store
            .check_and_record_many(&[(other_pair, 10), (ip, 5)], 60)
            .await
            .unwrap(),
        RateLimitDecision::Limited { .. }
    ));

    let future = Utc::now() + Duration::seconds(120);
    assert_eq!(store.purge_expired(future, 10).await.unwrap(), 3);
}

#[tokio::test]
async fn hmac_audit_chain_verifies_with_matching_key_and_rejects_wrong_or_missing_key() {
    let key = SecretString::from("audit-hmac-secret-key-at-least-32-bytes-long");
    let wrong_key = SecretString::from("different-audit-hmac-secret-key-32-bytes-min");
    let repo = InMemoryAuditLogRepository::with_shards(4).with_hmac_key(Some(key.clone()));

    for idx in 0..8 {
        repo.append(NewAuditLog {
            trace_id: format!("trace-hmac-{idx}"),
            workflow_id: Some(format!("wf-hmac-{idx}")),
            entity_type: "refund_case".to_owned(),
            entity_id: format!("hmac-case-{idx}"),
            actor_type: ActorType::System,
            actor_id: "sys".to_owned(),
            action: "HMAC_TEST".to_owned(),
            payload_json: json!({ "idx": idx }),
        })
        .await
        .unwrap();
    }

    assert_eq!(
        verify_audit_log_stream_with_key(&repo, 3, Some(&key))
            .await
            .unwrap(),
        8
    );
    let all = repo.list_all_ordered(20).await.unwrap();
    verify_audit_chain_with_key(&all, Some(&key)).unwrap();

    assert!(matches!(
        verify_audit_chain_with_key(&all, None),
        Err(DomainError::TamperDetected { .. })
    ));
    assert!(matches!(
        verify_audit_chain_with_key(&all, Some(&wrong_key)),
        Err(DomainError::TamperDetected { .. })
    ));

    let mut tampered = all;
    tampered[2].action = "TAMPERED".to_owned();
    assert!(matches!(
        verify_audit_chain_with_key(&tampered, Some(&key)),
        Err(DomainError::TamperDetected { .. })
    ));
}

#[tokio::test]
async fn settlement_rejects_disallowed_case_status_without_deducting_order() {
    let orders = InMemoryOrderRepository::new();
    let order = orders
        .create(
            "ORD-GUARD-1",
            "U-GUARD-1",
            Money::new(1_000, Currency::Twd).unwrap(),
            OrderStatus::Paid,
            None,
        )
        .await
        .unwrap();
    let cases = InMemoryRefundCaseRepository::new();
    let case = cases
        .create(CreateRefundCase {
            case_no: "CASE-GUARD-1".to_owned(),
            order_id: Some(order.id),
            workflow_id: "wf-guard-1".to_owned(),
            customer_line_id: "U-GUARD-1".to_owned(),
            requested_amount: Some(Money::new(500, Currency::Twd).unwrap()),
            reason: Some("test".to_owned()),
            status: RefundCaseStatus::FailedManualReview,
            risk_level: RiskLevel::High,
            initiator_user_id: None,
        })
        .await
        .unwrap();
    let txs = InMemoryRefundTransactionRepository::new();
    let tx = txs
        .create_pending(
            case.id,
            "refund-case-guard-1",
            Money::new(500, Currency::Twd).unwrap(),
        )
        .await
        .unwrap();
    let audit_logs = InMemoryAuditLogRepository::new();
    let settlement =
        InMemoryRefundSettlementRepository::new(orders.clone(), cases.clone(), txs.clone())
            .with_audit_logs(audit_logs.clone());

    let err = settlement
        .settle_succeeded_refund(SettleRefundCommand {
            tx_id: tx.id,
            case_id: case.id,
            provider_tx_id: "pgw-guard-1".to_owned(),
            reconciled_at: None,
            allow_failed_manual_review_resolution: false,
            audit_entry: Some(NewAuditLog {
                trace_id: "t-guard".to_owned(),
                workflow_id: Some(case.workflow_id.clone()),
                entity_type: "refund_case".to_owned(),
                entity_id: case.id.to_string(),
                actor_type: ActorType::System,
                actor_id: "test".to_owned(),
                action: "SHOULD_NOT_WRITE".to_owned(),
                payload_json: json!({}),
            }),
            outbox_notification: None,
        })
        .await
        .unwrap_err();
    assert!(matches!(err, DomainError::InvalidStateTransition { .. }));

    let fresh_order = orders
        .find_by_order_no("ORD-GUARD-1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(fresh_order.refunded.minor(), 0);
    assert_eq!(fresh_order.status, OrderStatus::Paid);
    let fresh_tx = txs.find_by_id(tx.id).await.unwrap().unwrap();
    assert_eq!(fresh_tx.status, RefundTxStatus::Pending);
    assert_eq!(audit_logs.list_all_ordered(10).await.unwrap().len(), 0);
}

#[tokio::test]
async fn transition_tx_and_case_is_atomic_and_enforces_state_machines() {
    let orders = InMemoryOrderRepository::new();
    let cases = InMemoryRefundCaseRepository::new();
    let txs = InMemoryRefundTransactionRepository::new();
    let audit_logs = InMemoryAuditLogRepository::new();
    let settlement = InMemoryRefundSettlementRepository::new(orders, cases.clone(), txs.clone())
        .with_audit_logs(audit_logs.clone());

    let case = cases
        .create(CreateRefundCase {
            case_no: "CASE-ATOM-1".to_owned(),
            order_id: None,
            workflow_id: "wf-atom-1".to_owned(),
            customer_line_id: "U-ATOM-1".to_owned(),
            requested_amount: Some(Money::new(800, Currency::Twd).unwrap()),
            reason: Some("test".to_owned()),
            status: RefundCaseStatus::RefundExecuting,
            risk_level: RiskLevel::Low,
            initiator_user_id: None,
        })
        .await
        .unwrap();
    let tx = txs
        .create_pending(
            case.id,
            "refund-case-atom-1",
            Money::new(800, Currency::Twd).unwrap(),
        )
        .await
        .unwrap();

    let ok = settlement
        .transition_tx_and_case(TransitionRefundTxCommand {
            tx_id: tx.id,
            case_id: case.id,
            next_tx_status: RefundTxStatus::UnknownTimeout,
            failure_reason: Some("timeout".to_owned()),
            increment_attempt: false,
            reconciled_at: None,
            next_case_status: RefundCaseStatus::Reconciling,
            audit_entry: Some(NewAuditLog {
                trace_id: "t-atom-1".to_owned(),
                workflow_id: Some(case.workflow_id.clone()),
                entity_type: "refund_case".to_owned(),
                entity_id: case.id.to_string(),
                actor_type: ActorType::System,
                actor_id: "sys".to_owned(),
                action: "ATOMIC_TIMEOUT".to_owned(),
                payload_json: json!({ "tx_id": tx.id }),
            }),
            outbox_notification: None,
        })
        .await
        .unwrap();
    assert_eq!(ok.tx.status, RefundTxStatus::UnknownTimeout);
    assert_eq!(ok.case.status, RefundCaseStatus::Reconciling);
    assert_eq!(audit_logs.list_all_ordered(10).await.unwrap().len(), 1);

    // Invalid case transition must leave tx untouched.
    let invalid = settlement
        .transition_tx_and_case(TransitionRefundTxCommand {
            tx_id: tx.id,
            case_id: case.id,
            next_tx_status: RefundTxStatus::Failed,
            failure_reason: Some("fail".to_owned()),
            increment_attempt: false,
            reconciled_at: None,
            next_case_status: RefundCaseStatus::AutoRejected,
            audit_entry: Some(NewAuditLog {
                trace_id: "t-atom-2".to_owned(),
                workflow_id: Some(case.workflow_id.clone()),
                entity_type: "refund_case".to_owned(),
                entity_id: case.id.to_string(),
                actor_type: ActorType::System,
                actor_id: "sys".to_owned(),
                action: "SHOULD_NOT_WRITE".to_owned(),
                payload_json: json!({}),
            }),
            outbox_notification: None,
        })
        .await;
    assert!(matches!(
        invalid,
        Err(DomainError::InvalidStateTransition { .. })
    ));
    assert_eq!(
        txs.find_by_id(tx.id).await.unwrap().unwrap().status,
        RefundTxStatus::UnknownTimeout
    );
    assert_eq!(audit_logs.list_all_ordered(10).await.unwrap().len(), 1);
}

#[tokio::test]
async fn refund_execution_rejects_disallowed_case_status_without_calling_gateway() {
    let orders = std::sync::Arc::new(InMemoryOrderRepository::new());
    let order = orders
        .create(
            "ORD-EXEC-GUARD",
            "U-EXEC-GUARD",
            Money::new(1_000, Currency::Twd).unwrap(),
            OrderStatus::Paid,
            None,
        )
        .await
        .unwrap();
    let cases = std::sync::Arc::new(InMemoryRefundCaseRepository::new());
    let case = cases
        .create(CreateRefundCase {
            case_no: "CASE-EXEC-GUARD".to_owned(),
            order_id: Some(order.id),
            workflow_id: "wf-exec-guard".to_owned(),
            customer_line_id: "U-EXEC-GUARD".to_owned(),
            requested_amount: Some(Money::new(500, Currency::Twd).unwrap()),
            reason: Some("test".to_owned()),
            status: RefundCaseStatus::FailedManualReview,
            risk_level: RiskLevel::High,
            initiator_user_id: None,
        })
        .await
        .unwrap();
    let txs = std::sync::Arc::new(InMemoryRefundTransactionRepository::new());
    let audit_logs = std::sync::Arc::new(InMemoryAuditLogRepository::new());
    let settlement = std::sync::Arc::new(
        InMemoryRefundSettlementRepository::new(
            orders.as_ref().clone(),
            cases.as_ref().clone(),
            txs.as_ref().clone(),
        )
        .with_audit_logs(audit_logs.as_ref().clone()),
    );
    let gateway = std::sync::Arc::new(MockPaymentGateway::new());
    let executor =
        RefundExecutionService::new(orders, cases, txs, settlement, audit_logs, gateway.clone());

    let err = executor
        .execute_refund(ExecuteRefundCommand {
            trace_id: "t-exec-guard".to_owned(),
            case_id: case.id,
            order_no: "ORD-EXEC-GUARD".to_owned(),
            amount: Money::new(500, Currency::Twd).unwrap(),
            reason: "should reject".to_owned(),
            provider_idempotency_key: None,
            actor_type: ActorType::System,
            actor_id: "sys".to_owned(),
        })
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        RefundExecutionError::Domain(DomainError::InvalidStateTransition { .. })
    ));
    assert_eq!(gateway.committed_refund_count(), 0);
}

#[tokio::test]
async fn in_memory_customer_session_lock_serializes_same_customer_and_allows_parallel_customers() {
    use domain::CustomerSessionLock;
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    assert_eq!(
        compute_session_lock_key("U-LOCK-1"),
        compute_session_lock_key("U-LOCK-1")
    );
    assert_ne!(
        compute_session_lock_key("U-LOCK-1"),
        compute_session_lock_key("U-LOCK-2")
    );

    let lock = Arc::new(InMemoryCustomerSessionLock::new());
    let in_flight = Arc::new(AtomicUsize::new(0));
    let max_in_flight = Arc::new(AtomicUsize::new(0));

    let mut handles = Vec::new();
    for _ in 0..4 {
        let l = Arc::clone(&lock);
        let inf = Arc::clone(&in_flight);
        let max_inf = Arc::clone(&max_in_flight);
        handles.push(tokio::spawn(async move {
            let guard = l.acquire("U-SAME").await.unwrap();
            let cur = inf.fetch_add(1, Ordering::SeqCst) + 1;
            max_inf.fetch_max(cur, Ordering::SeqCst);
            tokio::time::sleep(std::time::Duration::from_millis(15)).await;
            inf.fetch_sub(1, Ordering::SeqCst);
            guard.release().await;
        }));
    }
    for h in handles {
        h.await.unwrap();
    }
    assert_eq!(max_in_flight.load(Ordering::SeqCst), 1);

    // Distinct customers can hold locks simultaneously.
    let g_a = lock.acquire("U-A").await.unwrap();
    let g_b = tokio::time::timeout(std::time::Duration::from_millis(200), lock.acquire("U-B"))
        .await
        .expect("different customers must not block each other")
        .unwrap();
    g_a.release().await;
    g_b.release().await;
}

#[test]
fn sign_s3_request_emits_deterministic_sigv4_headers() {
    let fixed_now = chrono::DateTime::parse_from_rfc3339("2026-12-19T12:00:00Z")
        .unwrap()
        .with_timezone(&Utc);
    let signed_a = sign_s3_request(&S3SignInput {
        method: "PUT",
        canonical_uri: "/refund-evidence/evidence/U1/a.png",
        host: "s3.example.com",
        payload_sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        content_type: Some("image/png"),
        now: fixed_now,
        region: "us-east-1",
        access_key_id: "AKIAEXAMPLE",
        secret_access_key: "SECRETEXAMPLE",
    })
    .unwrap();
    let signed_b = sign_s3_request(&S3SignInput {
        method: "PUT",
        canonical_uri: "/refund-evidence/evidence/U1/a.png",
        host: "s3.example.com",
        payload_sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        content_type: Some("image/png"),
        now: fixed_now,
        region: "us-east-1",
        access_key_id: "AKIAEXAMPLE",
        secret_access_key: "SECRETEXAMPLE",
    })
    .unwrap();
    assert_eq!(signed_a, signed_b);
    assert_eq!(signed_a.amz_date, "20261219T120000Z");
    assert!(
        signed_a.authorization.starts_with(
            "AWS4-HMAC-SHA256 Credential=AKIAEXAMPLE/20261219/us-east-1/s3/aws4_request"
        )
    );
    assert!(signed_a.authorization.contains("Signature="));
}

#[tokio::test]
async fn s3_compatible_attachment_storage_put_get_404_500_and_key_validation() {
    use domain::AttachmentStorage;
    use std::sync::{Arc, Mutex};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let stored = Arc::new(Mutex::new(
        std::collections::HashMap::<String, Vec<u8>>::new(),
    ));
    let stored_srv = Arc::clone(&stored);

    let server = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let db = Arc::clone(&stored_srv);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let header_end = loop {
                    let Ok(n) = socket.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                };
                let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
                let content_len: usize = head
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse().ok())?
                    })
                    .unwrap_or(0);
                while buf.len() < header_end + content_len {
                    let Ok(n) = socket.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                }
                let mut parts = head.lines().next().unwrap_or_default().split_whitespace();
                let method = parts.next().unwrap_or_default();
                let path = parts.next().unwrap_or_default().to_owned();
                let body = buf[header_end..(header_end + content_len).min(buf.len())].to_vec();

                let (status, resp_body) = if path.ends_with("/fail.png") {
                    ("500 Internal Server Error", b"boom".to_vec())
                } else if method == "PUT" {
                    db.lock().unwrap().insert(path, body);
                    ("200 OK", Vec::new())
                } else if method == "GET" {
                    match db.lock().unwrap().get(&path).cloned() {
                        Some(b) => ("200 OK", b),
                        None => ("404 Not Found", Vec::new()),
                    }
                } else {
                    ("405 Method Not Allowed", Vec::new())
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    resp_body.len()
                );
                let _ = socket.write_all(resp.as_bytes()).await;
                let _ = socket.write_all(&resp_body).await;
            });
        }
    });

    let storage = S3CompatibleAttachmentStorage::new(S3StorageConfig {
        endpoint_url: format!("http://{addr}"),
        bucket: "refund-evidence".to_owned(),
        region: "auto".to_owned(),
        access_key_id: SecretString::from("test-ak"),
        secret_access_key: SecretString::from("test-sk"),
    })
    .unwrap();

    assert!(storage.get("../escape.png").await.is_err());
    storage
        .put("evidence/U1/ok.png", "image/png", b"png-bytes".to_vec())
        .await
        .unwrap();
    assert_eq!(
        storage.get("evidence/U1/ok.png").await.unwrap(),
        Some(b"png-bytes".to_vec())
    );
    assert_eq!(storage.get("evidence/U1/missing.png").await.unwrap(), None);
    assert!(storage.get("evidence/U1/fail.png").await.is_err());

    server.abort();
}

#[test]
fn s3_storage_rejects_blank_credentials_and_endpoint_path_or_query() {
    let make_cfg = |endpoint: &str, ak: &str, sk: &str| S3StorageConfig {
        endpoint_url: endpoint.to_owned(),
        bucket: "refund-evidence".to_owned(),
        region: "auto".to_owned(),
        access_key_id: SecretString::from(ak.to_owned()),
        secret_access_key: SecretString::from(sk.to_owned()),
    };

    assert!(matches!(
        S3CompatibleAttachmentStorage::new(make_cfg("https://s3.example.com/prefix", "ak", "sk")),
        Err(ConfigError::InvalidValue {
            key: "ATTACHMENT_S3_ENDPOINT",
            ..
        })
    ));
    assert!(matches!(
        S3CompatibleAttachmentStorage::new(make_cfg("https://s3.example.com?foo=bar", "ak", "sk")),
        Err(ConfigError::InvalidValue {
            key: "ATTACHMENT_S3_ENDPOINT",
            ..
        })
    ));
    assert!(matches!(
        S3CompatibleAttachmentStorage::new(make_cfg("https://s3.example.com", "   ", "sk")),
        Err(ConfigError::InvalidValue {
            key: "ATTACHMENT_S3_ACCESS_KEY_ID",
            ..
        })
    ));
    assert!(matches!(
        S3CompatibleAttachmentStorage::new(make_cfg("https://s3.example.com", "ak", "")),
        Err(ConfigError::InvalidValue {
            key: "ATTACHMENT_S3_SECRET_ACCESS_KEY",
            ..
        })
    ));
    assert!(
        S3CompatibleAttachmentStorage::new(make_cfg("http://127.0.0.1:9000/", "ak", "sk")).is_ok()
    );
}

#[test]
fn redact_pii_masks_sensitive_keys_and_free_text_values() {
    let raw = json!({
        "password": "my-secret-password",
        "reason": "請聯絡 buyer@example.com 或 0912-345-678，卡號 4111-1111-1111-1111，證號 B234567890",
        "order_no": "ORD-2026-009",
        "notes": ["無個資說明", "backup +886 987 654 321"]
    });
    let redacted = redact_pii(&raw);
    assert_eq!(redacted["password"], "[REDACTED]");
    assert_eq!(redacted["order_no"], "ORD-2026-009");
    let reason = redacted["reason"].as_str().unwrap();
    assert!(reason.contains("[REDACTED_EMAIL]"));
    assert!(reason.contains("[REDACTED_PHONE]"));
    assert!(reason.contains("[REDACTED_CARD]"));
    assert!(reason.contains("[REDACTED_ID]"));
    assert!(!reason.contains("buyer@example.com"));
    assert!(!reason.contains("0912-345-678"));
    assert!(!reason.contains("4111-1111-1111-1111"));
    assert!(!reason.contains("B234567890"));
    assert_eq!(redacted["notes"][0], "無個資說明");
    assert_eq!(redacted["notes"][1], "backup [REDACTED_PHONE]");
}

#[test]
fn redact_pii_preserves_numeric_llm_token_counters_and_redacts_secret_tokens() {
    let raw = json!({
        "llm_usage": {
            "provider": "openai",
            "model": "gpt-test",
            "calls": 2,
            "usage_reported_calls": 2,
            "input_tokens": 1200,
            "output_tokens": 150,
            "cached_input_tokens": 300,
            "total_tokens": 1350
        },
        "input_tokens": "sk-secret",
        "access_token": "tok-123",
        "reply_token": "reply-456",
        "token": 999
    });
    let redacted = redact_pii(&raw);
    assert_eq!(redacted["llm_usage"]["input_tokens"], 1200);
    assert_eq!(redacted["llm_usage"]["output_tokens"], 150);
    assert_eq!(redacted["llm_usage"]["cached_input_tokens"], 300);
    assert_eq!(redacted["llm_usage"]["total_tokens"], 1350);
    assert_eq!(redacted["input_tokens"], "[REDACTED]");
    assert_eq!(redacted["access_token"], "[REDACTED]");
    assert_eq!(redacted["reply_token"], "[REDACTED]");
    assert_eq!(redacted["token"], "[REDACTED]");
}

#[tokio::test]
async fn windowed_audit_verifier_resumes_across_shards_with_hmac_and_detects_tamper() {
    let key = SecretString::from("window-audit-hmac-key-at-least-32-bytes-long");
    let repo = InMemoryAuditLogRepository::with_shards(4).with_hmac_key(Some(key.clone()));

    for idx in 0..10 {
        repo.append(NewAuditLog {
            trace_id: format!("trace-win-{idx}"),
            workflow_id: None,
            entity_type: "order".to_owned(),
            entity_id: format!("ord-{idx}"),
            actor_type: ActorType::System,
            actor_id: "window-test".to_owned(),
            action: "WINDOW_CHECK".to_owned(),
            payload_json: json!({ "idx": idx }),
        })
        .await
        .unwrap();
    }

    let first = verify_audit_log_window_with_key(&repo, 0, 5, 2, Some(&key))
        .await
        .unwrap();
    assert_eq!(first.checked_entries, 5);
    assert_eq!(first.last_checked_id, Some(5));
    assert!(first.has_more);

    let second = verify_audit_log_window_with_key(&repo, 5, 5, 2, Some(&key))
        .await
        .unwrap();
    assert_eq!(second.checked_entries, 5);
    assert_eq!(second.last_checked_id, Some(10));
    assert!(!second.has_more);

    let wrong_key = SecretString::from("wrong-window-hmac-key-at-least-32-bytes-long");
    assert!(matches!(
        verify_audit_log_window_with_key(&repo, 5, 5, 2, Some(&wrong_key)).await,
        Err(DomainError::TamperDetected { audit_id: 6, .. })
    ));

    // Per-shard window verification validates shard 0 cleanly without cross-shard interference.
    let shard_0 = verify_audit_shard_window_with_key(&repo, 0, 0, 10, 2, Some(&key))
        .await
        .unwrap();
    assert!(shard_0.checked_entries >= 1);
    assert!(!shard_0.has_more);
    assert!(matches!(
        verify_audit_shard_window_with_key(&repo, 0, 0, 10, 2, Some(&wrong_key)).await,
        Err(DomainError::TamperDetected { .. })
    ));

    // Streaming verification walks every shard independently and validates all 10 rows.
    let streamed = verify_audit_log_stream_with_key(&repo, 2, Some(&key))
        .await
        .unwrap();
    assert_eq!(streamed, 10);
}

#[tokio::test]
async fn outbox_service_uses_distinct_lease_owner_per_claim_on_same_worker() {
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };

    use domain::{
        NewNotificationOutbox, NotificationChannel, NotificationEventKind,
        NotificationOutboxRepository,
    };

    struct BlockingLineNotifier {
        release: tokio::sync::Notify,
        first_started: tokio::sync::Notify,
        first_call: AtomicBool,
    }

    #[async_trait::async_trait]
    impl LineNotifier for BlockingLineNotifier {
        async fn reply_text(&self, _reply_token: &str, _text: &str) -> Result<(), DomainError> {
            Err(DomainError::Infrastructure("no reply".to_owned()))
        }

        async fn push_text(&self, _customer_line_id: &str, _text: &str) -> Result<(), DomainError> {
            if self.first_call.swap(false, Ordering::SeqCst) {
                self.first_started.notify_one();
                self.release.notified().await;
            }
            Ok(())
        }
    }

    let outbox = InMemoryNotificationOutboxRepository::new();
    let audit_logs = InMemoryAuditLogRepository::new();
    let notifier = Arc::new(BlockingLineNotifier {
        release: tokio::sync::Notify::new(),
        first_started: tokio::sync::Notify::new(),
        first_call: AtomicBool::new(true),
    });
    let cfg = NotificationOutboxConfig {
        lease_secs: 1,
        ..NotificationOutboxConfig::default()
    };
    let svc = NotificationOutboxService::new(
        Arc::new(outbox.clone()),
        notifier.clone(),
        Arc::new(audit_logs),
        "worker-same-id",
        cfg,
    );
    let (entry, _) = outbox
        .enqueue_idempotent(NewNotificationOutbox {
            dedupe_key: "outbox-lease-fence-1".to_owned(),
            case_id: None,
            workflow_id: None,
            trace_id: "trace-fence".to_owned(),
            channel: NotificationChannel::Line,
            event_kind: NotificationEventKind::WorkflowUpdate,
            recipient_id: "U-FENCE".to_owned(),
            message: "hello".to_owned(),
            max_attempts: 3,
            next_attempt_at: Utc::now() - Duration::seconds(1),
        })
        .await
        .unwrap();

    // First attempt claims with worker-same-id:<uuid1> and pauses inside LINE delivery.
    let first_fut = {
        let svc = svc.clone();
        let id = entry.id;
        tokio::spawn(async move { svc.deliver_now(id, None).await })
    };
    notifier.first_started.notified().await;

    // Wait past the 1s in-memory lease floor so the same service instance can re-claim
    // with a distinct per-claim lease token and complete delivery.
    tokio::time::sleep(std::time::Duration::from_millis(1_100)).await;
    let second = svc.deliver_now(entry.id, None).await.unwrap();
    assert!(matches!(second, DeliveryAttemptResult::Sent(_)));

    // First attempt resumes with its stale lease token; mark_sent must be rejected as Conflict.
    notifier.release.notify_one();
    let first_res = first_fut.await.unwrap();
    assert!(matches!(first_res, Err(DomainError::Conflict(_))));
}

#[test]
fn jwt_service_supports_key_rotation_by_kid_and_rejects_unknown_kid() {
    use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
    use secrecy::ExposeSecret;

    let s1 = SecretString::from("primary-jwt-secret-v1-at-least-32-bytes-long");
    let s2 = SecretString::from("rotated-jwt-secret-v2-at-least-32-bytes-long");
    let s_unknown = SecretString::from("unknown-jwt-secret-v9-at-least-32-bytes-long");
    let user_id = Uuid::new_v4();

    let v1_svc = JwtService::with_key_rotation("v1", s1.clone(), Vec::new()).unwrap();
    let v1_tok = v1_svc
        .issue_token(user_id, "ops@example.com", UserRole::Admin, 3600)
        .unwrap();
    let v1_claims = v1_svc.verify_token(&v1_tok).unwrap();
    assert!(v1_claims.jti.is_some());

    // After rotation to v2, v1 tokens still verify cleanly while new tokens carry kid=v2.
    let v2_svc =
        JwtService::with_key_rotation("v2", s2, vec![("v1".to_owned(), s1.clone())]).unwrap();
    assert_eq!(v2_svc.verify_token(&v1_tok).unwrap().sub, user_id);

    let v2_tok = v2_svc
        .issue_token(user_id, "ops@example.com", UserRole::Admin, 3600)
        .unwrap();
    assert_eq!(
        jsonwebtoken::decode_header(&v2_tok).unwrap().kid.as_deref(),
        Some("v2")
    );
    assert_eq!(v2_svc.verify_token(&v2_tok).unwrap().sub, user_id);

    // Unknown kid is rejected immediately.
    let v9_svc = JwtService::with_key_rotation("v9", s_unknown, Vec::new()).unwrap();
    let v9_tok = v9_svc
        .issue_token(user_id, "ops@example.com", UserRole::Admin, 3600)
        .unwrap();
    assert!(matches!(
        v2_svc.verify_token(&v9_tok),
        Err(DomainError::Unauthorized(msg)) if msg.contains("unknown jwt key id 'v9'")
    ));

    // Legacy token without `kid` header still validates via fallback keys.
    let now = u64::try_from(Utc::now().timestamp()).unwrap();
    let legacy_claims = AuthClaims {
        iss: JWT_ISSUER.to_owned(),
        aud: JWT_AUDIENCE.to_owned(),
        sub: user_id,
        email: "legacy@example.com".to_owned(),
        role: UserRole::Auditor,
        jti: None,
        token_version: None,
        mfa_verified: false,
        mfa_setup_required: false,
        iat: now,
        exp: now + 3600,
    };
    let legacy_tok = encode(
        &Header::new(Algorithm::HS256),
        &legacy_claims,
        &EncodingKey::from_secret(s1.expose_secret().as_bytes()),
    )
    .unwrap();
    assert_eq!(v2_svc.verify_token(&legacy_tok).unwrap().sub, user_id);
}

#[tokio::test]
async fn attachment_storage_delete_is_idempotent_for_local_memory_and_signs_s3_delete() {
    use domain::AttachmentStorage;

    let key = "refunds/2026/delete-test.png";

    let mem = InMemoryAttachmentStorage::new();
    assert!(!mem.delete(key).await.unwrap());
    mem.put(key, "image/png", b"png-bytes".to_vec())
        .await
        .unwrap();
    assert!(mem.delete(key).await.unwrap());
    assert!(mem.get(key).await.unwrap().is_none());
    assert!(!mem.delete(key).await.unwrap());

    let temp_dir = std::env::temp_dir().join(format!("refund-storage-del-{}", Uuid::now_v7()));
    let local = LocalFileAttachmentStorage::new(&temp_dir);
    assert!(!local.delete(key).await.unwrap());
    local
        .put(key, "image/png", b"png-bytes".to_vec())
        .await
        .unwrap();
    assert!(local.delete(key).await.unwrap());
    assert!(local.get(key).await.unwrap().is_none());
    assert!(!local.delete(key).await.unwrap());
    let _ = std::fs::remove_dir_all(&temp_dir);

    let signed_delete = sign_s3_request(&S3SignInput {
        method: "DELETE",
        canonical_uri: "/refund-evidence/refunds/2026/delete-test.png",
        host: "s3.example.com",
        payload_sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        content_type: None,
        now: DateTime::from_timestamp(1_765_800_000, 0).unwrap(),
        region: "auto",
        access_key_id: "AKIAEXAMPLE",
        secret_access_key: "SECRETEXAMPLE",
    })
    .unwrap();
    assert!(signed_delete.authorization.starts_with("AWS4-HMAC-SHA256 "));
}

struct CountingFlakyNotifier {
    fail_first: usize,
    calls: std::sync::atomic::AtomicUsize,
}

#[async_trait::async_trait]
impl LineNotifier for CountingFlakyNotifier {
    async fn reply_text(&self, _reply_token: &str, _text: &str) -> Result<(), DomainError> {
        Err(DomainError::Infrastructure(
            "reply token expired".to_owned(),
        ))
    }

    async fn push_text(&self, _customer_line_id: &str, _text: &str) -> Result<(), DomainError> {
        let idx = self.calls.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        if idx < self.fail_first {
            Err(DomainError::Infrastructure("LINE outage".to_owned()))
        } else {
            Ok(())
        }
    }
}

#[tokio::test]
async fn notification_outbox_delivery_retry_backoff_and_dead_letter() {
    use domain::{
        NewNotificationOutbox, NotificationChannel, NotificationEventKind,
        NotificationOutboxRepository, NotificationStatus,
    };
    use std::sync::atomic::AtomicUsize;

    assert_eq!(compute_retry_backoff_secs(1, 30, 1_800), 30);
    assert_eq!(compute_retry_backoff_secs(2, 30, 1_800), 60);
    assert_eq!(compute_retry_backoff_secs(3, 30, 1_800), 120);
    assert_eq!(compute_retry_backoff_secs(10, 30, 1_800), 1_800);

    let repo = InMemoryNotificationOutboxRepository::new();
    let audit_logs = InMemoryAuditLogRepository::new();
    let notifier = std::sync::Arc::new(CountingFlakyNotifier {
        fail_first: 2,
        calls: AtomicUsize::new(0),
    });
    let cfg = NotificationOutboxConfig {
        base_backoff_secs: 1,
        max_backoff_secs: 60,
        max_attempts: 2,
        ..NotificationOutboxConfig::default()
    };
    let service = NotificationOutboxService::new(
        std::sync::Arc::new(repo.clone()),
        notifier,
        std::sync::Arc::new(audit_logs.clone()),
        "relay-test-1",
        cfg,
    );

    let now = Utc::now();
    let new_msg = |msg: &str| NewNotificationOutbox {
        dedupe_key: "dedupe-1".to_owned(),
        case_id: Some(Uuid::now_v7()),
        workflow_id: Some("wf-n-1".to_owned()),
        trace_id: "trace-n-1".to_owned(),
        channel: NotificationChannel::Line,
        event_kind: NotificationEventKind::RefundSucceeded,
        recipient_id: "U-N-1".to_owned(),
        message: msg.to_owned(),
        max_attempts: 2,
        next_attempt_at: now,
    };
    let (created, inserted) = repo.enqueue_idempotent(new_msg("退款完成")).await.unwrap();
    assert!(inserted);
    let (dup, dup_inserted) = repo
        .enqueue_idempotent(new_msg("should not overwrite"))
        .await
        .unwrap();
    assert!(!dup_inserted);
    assert_eq!(dup.id, created.id);
    assert_eq!(dup.message, "退款完成");

    // Attempt 1 fails -> PENDING with backoff
    let DeliveryAttemptResult::FailedRetryable { entry: e1, .. } =
        service.deliver_now(created.id, Some("tok")).await.unwrap()
    else {
        panic!("expected FailedRetryable");
    };
    assert_eq!(
        (e1.status, e1.attempt_count),
        (NotificationStatus::Pending, 1)
    );

    // Requeue immediately; attempt 2 exhausts max_attempts -> DEAD_LETTER
    repo.requeue_for_retry(created.id, Utc::now(), 1)
        .await
        .unwrap();
    let DeliveryAttemptResult::DeadLettered { entry: e2, .. } =
        service.deliver_now(created.id, None).await.unwrap()
    else {
        panic!("expected DeadLettered");
    };
    assert_eq!(
        (e2.status, e2.attempt_count),
        (NotificationStatus::DeadLetter, 2)
    );

    // Manual requeue grants extra attempts; attempt 3 succeeds -> SENT
    let requeued = repo
        .requeue_for_retry(created.id, Utc::now(), 3)
        .await
        .unwrap();
    assert_eq!(requeued.status, NotificationStatus::Pending);
    assert!(requeued.max_attempts >= 5);
    let DeliveryAttemptResult::Sent(e3) = service.deliver_now(created.id, None).await.unwrap()
    else {
        panic!("expected Sent");
    };
    assert_eq!(e3.status, NotificationStatus::Sent);
    assert_eq!(e3.attempt_count, 3);
    assert_eq!(e3.delivered_via.as_deref(), Some("LINE_PUSH"));

    assert!(matches!(
        repo.requeue_for_retry(created.id, Utc::now(), 1).await,
        Err(DomainError::Conflict(_))
    ));
    assert!(
        audit_logs
            .list_all_ordered(20)
            .await
            .unwrap()
            .iter()
            .any(|e| e.action == "CUSTOMER_NOTIFICATION_DEAD_LETTERED")
    );
}

#[tokio::test]
async fn notification_outbox_reclaims_stale_lease_and_enforces_worker_fencing() {
    use domain::{
        NewNotificationOutbox, NotificationChannel, NotificationEventKind,
        NotificationOutboxRepository, NotificationStatus,
    };

    let repo = InMemoryNotificationOutboxRepository::new();
    let (fenced_entry, _) = repo
        .enqueue_idempotent(NewNotificationOutbox {
            dedupe_key: "dedupe-fence".to_owned(),
            case_id: None,
            workflow_id: None,
            trace_id: "trace-fence".to_owned(),
            channel: NotificationChannel::Line,
            event_kind: NotificationEventKind::WorkflowUpdate,
            recipient_id: "U-N-2".to_owned(),
            message: "fence test".to_owned(),
            max_attempts: 3,
            next_attempt_at: Utc::now() - chrono::Duration::seconds(180),
        })
        .await
        .unwrap();
    let t0 = Utc::now() - chrono::Duration::seconds(120);
    let claimed_old = repo.claim_due_batch("worker-a", t0, 10, 10).await.unwrap();
    assert_eq!(claimed_old.len(), 1);
    assert_eq!(claimed_old[0].id, fenced_entry.id);
    // Lease expired: worker-b reclaims it.
    let claimed_new = repo
        .claim_due_batch("worker-b", Utc::now(), 60, 10)
        .await
        .unwrap();
    assert_eq!(claimed_new.len(), 1);
    // worker-a cannot finalize after losing its lease.
    assert!(matches!(
        repo.mark_sent(fenced_entry.id, "worker-a", "LINE_PUSH", Utc::now())
            .await,
        Err(DomainError::Conflict(_))
    ));
    let finalized = repo
        .mark_sent(fenced_entry.id, "worker-b", "LINE_PUSH", Utc::now())
        .await
        .unwrap();
    assert_eq!(finalized.status, NotificationStatus::Sent);

    let counts = repo.count_by_status().await.unwrap();
    assert_eq!(counts.sent, 1);
    assert_eq!(counts.pending, 0);
    assert_eq!(counts.dead_letter, 0);
}

#[tokio::test]
async fn atomic_settlement_and_outbox_rollback_on_invalid_case_transition() {
    use domain::{
        NewNotificationOutbox, NotificationChannel, NotificationEventKind,
        NotificationOutboxRepository,
    };

    let orders = InMemoryOrderRepository::new();
    let order = orders
        .create(
            "ORD-OUTBOX-RB",
            "U-RB",
            Money::new(1_000, Currency::Twd).unwrap(),
            OrderStatus::Paid,
            None,
        )
        .await
        .unwrap();
    let cases = InMemoryRefundCaseRepository::new();
    let case = cases
        .create(CreateRefundCase {
            case_no: "CASE-OUTBOX-RB".to_owned(),
            order_id: Some(order.id),
            workflow_id: "wf-outbox-rb".to_owned(),
            customer_line_id: "U-RB".to_owned(),
            requested_amount: Some(Money::new(500, Currency::Twd).unwrap()),
            reason: Some("rollback".to_owned()),
            status: RefundCaseStatus::AutoRejected,
            risk_level: RiskLevel::Low,
            initiator_user_id: None,
        })
        .await
        .unwrap();
    let txs = InMemoryRefundTransactionRepository::new();
    let tx = txs
        .create_pending(
            case.id,
            "idem-outbox-rb",
            Money::new(500, Currency::Twd).unwrap(),
        )
        .await
        .unwrap();
    let outbox = InMemoryNotificationOutboxRepository::new();
    let settlement =
        InMemoryRefundSettlementRepository::new(orders.clone(), cases.clone(), txs.clone())
            .with_notification_outbox(outbox.clone());

    let res = settlement
        .settle_succeeded_refund(SettleRefundCommand {
            tx_id: tx.id,
            case_id: case.id,
            provider_tx_id: "pgw-rb".to_owned(),
            reconciled_at: None,
            allow_failed_manual_review_resolution: false,
            audit_entry: None,
            outbox_notification: Some(NewNotificationOutbox {
                dedupe_key: "case-rb:REFUND_SUCCEEDED".to_owned(),
                case_id: Some(case.id),
                workflow_id: Some(case.workflow_id.clone()),
                trace_id: "trace-rb".to_owned(),
                channel: NotificationChannel::Line,
                event_kind: NotificationEventKind::RefundSucceeded,
                recipient_id: "U-RB".to_owned(),
                message: "should not persist".to_owned(),
                max_attempts: 5,
                next_attempt_at: Utc::now(),
            }),
        })
        .await;
    assert!(matches!(
        res,
        Err(DomainError::InvalidStateTransition { .. })
    ));
    assert_eq!(outbox.list_by_case(case.id).await.unwrap().len(), 0);
}

#[test]
fn line_retry_key_for_notification_is_deterministic_rfc4122_uuid_v4() {
    let notif_id = Uuid::now_v7();
    let k1 = line_retry_key_for_notification(notif_id);
    let k2 = line_retry_key_for_notification(notif_id);
    assert_eq!(k1, k2);
    let parsed = Uuid::parse_str(&k1).unwrap();
    assert_eq!(parsed.get_version_num(), 4);
}

async fn spawn_one_shot_http_server(
    status_line: &'static str,
    body: &'static str,
) -> (String, tokio::task::JoinHandle<Option<String>>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut buf = vec![0u8; 4096];
        let n = socket.read(&mut buf).await.unwrap();
        let raw = String::from_utf8_lossy(&buf[..n]).into_owned();
        let retry_key = raw.lines().find_map(|line| {
            let (name, val) = line.split_once(':')?;
            name.eq_ignore_ascii_case("x-line-retry-key")
                .then(|| val.trim().to_owned())
        });
        let resp = format!(
            "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        socket.write_all(resp.as_bytes()).await.unwrap();
        retry_key
    });
    (format!("http://{addr}"), handle)
}

#[tokio::test]
async fn http_payment_gateway_requires_explicit_confirmation_before_releasing_refund() {
    use domain::{GatewayError, GatewayQueryResult, GatewayRefundRequest};
    use infrastructure::HttpPaymentGateway;

    for (status, body, confirmed_absent) in [
        ("404 Not Found", "{}", false),
        ("200 OK", r#"{"status":"PENDING"}"#, false),
        (
            "200 OK",
            r#"{"status":"SUCCEEDED","amount_minor":700}"#,
            false,
        ),
        ("200 OK", r#"{"status":"NOT_FOUND"}"#, true),
    ] {
        let (url, server) = spawn_one_shot_http_server(status, body).await;
        let gateway =
            HttpPaymentGateway::new(url, SecretString::from("test-key".to_owned())).unwrap();
        let result = gateway
            .query_refund_by_idempotency_key("refund-case-test")
            .await;
        if confirmed_absent {
            assert!(matches!(result, Ok(GatewayQueryResult::NotFound)));
        } else {
            assert!(matches!(result, Err(GatewayError::TransientUnavailable(_))));
        }
        server.await.unwrap();
    }

    for status in ["409 Conflict", "503 Service Unavailable"] {
        let (url, server) = spawn_one_shot_http_server(status, "{}").await;
        let gateway =
            HttpPaymentGateway::new(url, SecretString::from("test-key".to_owned())).unwrap();
        let result = gateway
            .execute_refund(GatewayRefundRequest {
                provider_idempotency_key: "refund-case-test".to_owned(),
                order_no: "ORD-TEST".to_owned(),
                amount: Money::new(700, Currency::Twd).unwrap(),
                reason: "test".to_owned(),
            })
            .await;
        assert!(matches!(
            result,
            Err(GatewayError::TimeoutUnknownOutcome(_))
        ));
        server.await.unwrap();
    }
}

async fn deliver_via_stub_line_http(
    outbox_repo: std::sync::Arc<InMemoryNotificationOutboxRepository>,
    audit_repo: std::sync::Arc<InMemoryAuditLogRepository>,
    status_line: &'static str,
    body: &'static str,
    dedupe_key: &str,
) -> (DeliveryAttemptResult, Option<String>) {
    use std::sync::Arc;

    use domain::{NewNotificationOutbox, NotificationChannel, NotificationEventKind};

    let (url, server) = spawn_one_shot_http_server(status_line, body).await;
    let notifier = Arc::new(
        HttpLineNotifier::new(SecretString::from("test-line-token".to_owned()))
            .unwrap()
            .with_base_url(url),
    );
    let cfg = NotificationOutboxConfig {
        max_attempts: 5,
        ..NotificationOutboxConfig::default()
    };
    let svc = NotificationOutboxService::new(outbox_repo, notifier, audit_repo, "w", cfg);
    let res = svc
        .enqueue_and_deliver_now(
            NewNotificationOutbox {
                dedupe_key: dedupe_key.to_owned(),
                case_id: None,
                workflow_id: None,
                trace_id: format!("t-{dedupe_key}"),
                channel: NotificationChannel::Line,
                event_kind: NotificationEventKind::WorkflowUpdate,
                recipient_id: "U-LINE-TEST".to_owned(),
                message: "hello".to_owned(),
                max_attempts: 5,
                next_attempt_at: Utc::now(),
            },
            None,
            false,
        )
        .await
        .unwrap();
    let captured_key = server.await.unwrap();
    (res, captured_key)
}

#[tokio::test]
async fn http_line_notifier_sends_retry_key_and_classifies_4xx_vs_429_503() {
    use std::sync::Arc;

    use domain::NotificationStatus;

    let outbox_repo = Arc::new(InMemoryNotificationOutboxRepository::new());
    let audit_repo = Arc::new(InMemoryAuditLogRepository::new());

    // 1. 200 OK sends deterministic X-Line-Retry-Key matching notification ID.
    let (ok_res, captured_key) = deliver_via_stub_line_http(
        outbox_repo.clone(),
        audit_repo.clone(),
        "200 OK",
        "{}",
        "http-line:ok",
    )
    .await;
    let ok_entry = ok_res.into_entry();
    assert_eq!(ok_entry.status, NotificationStatus::Sent);
    assert_eq!(
        captured_key.as_deref(),
        Some(line_retry_key_for_notification(ok_entry.id).as_str())
    );

    // 2. Permanent 400 Bad Request dead-letters immediately on attempt 1.
    let (bad_res, _) = deliver_via_stub_line_http(
        outbox_repo.clone(),
        audit_repo.clone(),
        "400 Bad Request",
        r#"{"message":"bad user"}"#,
        "http-line:400",
    )
    .await;
    assert!(matches!(
        bad_res,
        DeliveryAttemptResult::DeadLettered { .. }
    ));
    let bad_entry = bad_res.into_entry();
    assert_eq!(bad_entry.status, NotificationStatus::DeadLetter);
    assert_eq!(bad_entry.attempt_count, 1);

    // 3. 429 Too Many Requests and 503 Service Unavailable schedule retry (Pending).
    for (idx, status_line) in [
        ("429", "429 Too Many Requests"),
        ("503", "503 Service Unavailable"),
    ] {
        let (res, _) = deliver_via_stub_line_http(
            outbox_repo.clone(),
            audit_repo.clone(),
            status_line,
            r#"{"message":"busy"}"#,
            &format!("http-line:{idx}"),
        )
        .await;
        assert!(matches!(res, DeliveryAttemptResult::FailedRetryable { .. }));
        let entry = res.into_entry();
        assert_eq!(entry.status, NotificationStatus::Pending);
        assert_eq!(entry.attempt_count, 1);
    }
}

#[tokio::test]
async fn notification_outbox_purge_terminal_before_preserves_pending_and_recent() {
    use domain::{
        NewNotificationOutbox, NotificationChannel, NotificationEventKind,
        NotificationOutboxRepository, NotificationStatus,
    };

    let repo = InMemoryNotificationOutboxRepository::new();
    let old_ts = Utc::now() - Duration::days(45);
    let cutoff = Utc::now() - Duration::days(30);

    let make = |key: &str| NewNotificationOutbox {
        dedupe_key: key.to_owned(),
        case_id: None,
        workflow_id: None,
        trace_id: format!("t-{key}"),
        channel: NotificationChannel::Line,
        event_kind: NotificationEventKind::WorkflowUpdate,
        recipient_id: "U-GC".to_owned(),
        message: "gc".to_owned(),
        max_attempts: 3,
        next_attempt_at: old_ts,
    };

    let (old_sent, _) = repo.enqueue_idempotent(make("old-sent")).await.unwrap();
    let (old_dlq, _) = repo.enqueue_idempotent(make("old-dlq")).await.unwrap();
    let (recent_sent, _) = repo.enqueue_idempotent(make("recent-sent")).await.unwrap();
    let (pending, _) = repo.enqueue_idempotent(make("pending")).await.unwrap();

    for id in [old_sent.id, old_dlq.id, recent_sent.id] {
        let _ = repo
            .claim_by_id_for_immediate_delivery(id, "gc-w", old_ts, 60, None)
            .await
            .unwrap();
    }
    let _ = repo
        .mark_sent(old_sent.id, "gc-w", "LINE_PUSH", old_ts)
        .await
        .unwrap();
    let _ = repo
        .mark_attempt_failed(old_dlq.id, "gc-w", "400", old_ts, true, old_ts)
        .await
        .unwrap();
    let _ = repo
        .mark_sent(recent_sent.id, "gc-w", "LINE_PUSH", Utc::now())
        .await
        .unwrap();

    let purged = repo.purge_terminal_before(cutoff, 100).await.unwrap();
    assert_eq!(purged, 2);
    assert!(repo.find_by_id(old_sent.id).await.unwrap().is_none());
    assert!(repo.find_by_id(old_dlq.id).await.unwrap().is_none());
    assert_eq!(
        repo.find_by_id(recent_sent.id)
            .await
            .unwrap()
            .unwrap()
            .status,
        NotificationStatus::Sent
    );
    assert_eq!(
        repo.find_by_id(pending.id).await.unwrap().unwrap().status,
        NotificationStatus::Pending
    );
}

#[tokio::test]
async fn attachment_gc_purges_only_old_unlinked_orphans_and_blobs() {
    use std::sync::Arc;

    use domain::{AttachmentStorage, CaseAttachmentRepository, CreateCaseAttachment};

    let attachments = Arc::new(InMemoryCaseAttachmentRepository::new());
    let storage = Arc::new(InMemoryAttachmentStorage::new());
    let audit_logs = Arc::new(InMemoryAuditLogRepository::new());

    let orphan_old = attachments
        .create(CreateCaseAttachment {
            case_id: None,
            workflow_id: "wf-orphan-old".to_owned(),
            customer_line_id: "U-1".to_owned(),
            line_message_id: "msg-orphan-old".to_owned(),
            content_type: "image/png".to_owned(),
            size_bytes: 16,
            sha256: "abc".to_owned(),
            storage_key: "evidence/u1/orphan-old.png".to_owned(),
        })
        .await
        .unwrap();
    storage
        .put(&orphan_old.storage_key, "image/png", b"old-blob".to_vec())
        .await
        .unwrap();

    let linked_old = attachments
        .create(CreateCaseAttachment {
            case_id: Some(Uuid::now_v7()),
            workflow_id: "wf-linked-old".to_owned(),
            customer_line_id: "U-1".to_owned(),
            line_message_id: "msg-linked-old".to_owned(),
            content_type: "image/png".to_owned(),
            size_bytes: 16,
            sha256: "def".to_owned(),
            storage_key: "evidence/u1/linked-old.png".to_owned(),
        })
        .await
        .unwrap();
    storage
        .put(&linked_old.storage_key, "image/png", b"linked".to_vec())
        .await
        .unwrap();

    let gc = AttachmentIngestionService::new(attachments.clone(), storage.clone(), audit_logs);

    // Cutoff in the past leaves both records untouched.
    assert_eq!(
        gc.purge_expired_orphans(Utc::now() - Duration::days(1), 10)
            .await
            .unwrap(),
        0
    );
    // Cutoff in the future deletes only the unlinked orphan and its blob.
    assert_eq!(
        gc.purge_expired_orphans(Utc::now() + Duration::seconds(5), 10)
            .await
            .unwrap(),
        1
    );
    assert!(
        attachments
            .find_by_id(orphan_old.id)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        storage
            .get(&orphan_old.storage_key)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        attachments
            .find_by_id(linked_old.id)
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        storage
            .get(&linked_old.storage_key)
            .await
            .unwrap()
            .is_some()
    );
}

#[tokio::test]
async fn in_memory_settlement_reserve_bumps_version_on_order_bind_and_rejects_missing_linked_order()
{
    let orders = InMemoryOrderRepository::new();
    let order = orders
        .create(
            "ORD-PARITY-1",
            "U-PARITY",
            Money::new(1_000, Currency::Twd).unwrap(),
            OrderStatus::Paid,
            None,
        )
        .await
        .unwrap();
    let cases = InMemoryRefundCaseRepository::new();
    let txs = InMemoryRefundTransactionRepository::new();
    let settlement = InMemoryRefundSettlementRepository::new(orders.clone(), cases.clone(), txs);

    let unbound_case = cases
        .create(CreateRefundCase {
            case_no: "CASE-PARITY-1".to_owned(),
            order_id: None,
            workflow_id: "wf-parity-1".to_owned(),
            customer_line_id: "U-PARITY".to_owned(),
            requested_amount: Some(Money::new(500, Currency::Twd).unwrap()),
            reason: Some("test".to_owned()),
            status: RefundCaseStatus::RefundExecuting,
            risk_level: RiskLevel::Low,
            initiator_user_id: None,
        })
        .await
        .unwrap();
    assert_eq!(unbound_case.version, 1);

    let _ = settlement
        .reserve_refund(ReserveRefundCommand {
            case_id: unbound_case.id,
            order_id: order.id,
            provider_idempotency_key: "idem-parity-1".to_owned(),
            amount: Money::new(500, Currency::Twd).unwrap(),
        })
        .await
        .unwrap();
    let bound = cases.find_by_id(unbound_case.id).await.unwrap().unwrap();
    assert_eq!(bound.order_id, Some(order.id));
    assert_eq!(bound.version, 2);

    // A case referencing a non-existent order returns NotFound on CloseRejected.
    let missing_order_case = cases
        .create(CreateRefundCase {
            case_no: "CASE-PARITY-MISSING".to_owned(),
            order_id: Some(Uuid::new_v4()),
            workflow_id: "wf-parity-missing".to_owned(),
            customer_line_id: "U-PARITY".to_owned(),
            requested_amount: Some(Money::new(500, Currency::Twd).unwrap()),
            reason: Some("test".to_owned()),
            status: RefundCaseStatus::FailedManualReview,
            risk_level: RiskLevel::High,
            initiator_user_id: None,
        })
        .await
        .unwrap();
    let res = settlement
        .resolve_manual_review(ManualResolveCaseCommand {
            case_id: missing_order_case.id,
            resolution: ManualResolutionKind::CloseRejected,
            outbox_notification: None,
            audit_entry: None,
        })
        .await;
    assert!(matches!(res, Err(DomainError::NotFound(_))));
}

#[tokio::test]
async fn refund_tx_update_status_clears_failure_reason_on_retry_to_pending() {
    let txs = InMemoryRefundTransactionRepository::new();
    let tx = txs
        .create_pending(
            Uuid::new_v4(),
            "idem-clear-reason",
            Money::new(300, Currency::Twd).unwrap(),
        )
        .await
        .unwrap();
    let timed_out = txs
        .update_status(
            tx.id,
            RefundTxStatus::UnknownTimeout,
            None,
            Some("gateway timeout".to_owned()),
            true,
            None,
        )
        .await
        .unwrap();
    assert_eq!(timed_out.failure_reason.as_deref(), Some("gateway timeout"));

    let retried = txs
        .update_status(tx.id, RefundTxStatus::Pending, None, None, false, None)
        .await
        .unwrap();
    assert_eq!(retried.status, RefundTxStatus::Pending);
    assert_eq!(retried.failure_reason, None);
}

#[tokio::test]
async fn in_memory_idempotency_and_revocation_purge_oldest_first_and_clamp_batch_limit() {
    let now = Utc::now();
    let idem = InMemoryIdempotencyStore::new();
    for (key, age_secs) in [("k-newer", 5_i64), ("k-oldest", 60_i64)] {
        let IdempotencyBeginResult::Acquired { lease_token } =
            idem.begin("scope", key, "fp", 60).await.unwrap()
        else {
            panic!("expected acquired");
        };
        let ttl = -age_secs;
        idem.complete("scope", key, lease_token, 200, json!({}), ttl)
            .await
            .unwrap();
    }
    // batch_limit = 0 clamps to 1 and deletes the oldest expired key first.
    assert_eq!(idem.purge_expired(now, 0).await.unwrap(), 1);
    assert!(matches!(
        idem.begin("scope", "k-oldest", "fp", 60).await.unwrap(),
        IdempotencyBeginResult::Acquired { .. }
    ));
    assert_eq!(idem.purge_expired(now, 10).await.unwrap(), 1);

    let rev = InMemoryTokenRevocationStore::new();
    let oldest_jti = Uuid::new_v4();
    let newer_jti = Uuid::new_v4();
    rev.revoke(newer_jti, now - Duration::seconds(5))
        .await
        .unwrap();
    rev.revoke(oldest_jti, now - Duration::seconds(60))
        .await
        .unwrap();
    assert_eq!(rev.purge_expired(now, 0).await.unwrap(), 1);
    assert!(!rev.is_revoked(oldest_jti).await.unwrap());
    assert_eq!(rev.purge_expired(now, 10).await.unwrap(), 1);
}
