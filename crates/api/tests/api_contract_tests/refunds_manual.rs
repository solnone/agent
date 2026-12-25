#![allow(unused_imports)]

use std::sync::Arc;

use api::{InMemoryTestContext, build_router, state::AppState};
use async_trait::async_trait;
use axum::{
    Router,
    body::Body,
    http::{Method, Request, StatusCode},
};
use chrono::{Duration, Utc};
use domain::{
    ApprovalTask, ApprovalTaskRepository, AuditLogRepository, CaseAttachmentRepository,
    CreateRefundCase, Currency, DomainError, GatewayRefundRequest, Money, OrderRepository,
    OrderStatus, PaymentGateway, RefundCase, RefundCaseRepository, RefundCaseStatus,
    RefundTransactionRepository, RefundTxStatus, RiskLevel, User, UserRepository, UserRole,
};
use infrastructure::{FaultMode, PasswordService, compute_line_signature, seed_demo_data};
use secrecy::SecretString;
use serde_json::{Value, json};
use tower::ServiceExt;

use crate::support::*;

#[tokio::test]
async fn refund_execute_idempotency_and_timeout_reconciliation_zero_double_refund() {
    let (ctx, router) = setup_app(true).unwrap();
    seed_demo_data(&ctx.users, &ctx.orders).await.unwrap();

    let service_tok = login_as(&router, "service@internal.local", "Service123!")
        .await
        .unwrap();
    let reviewer_tok = login_as(&router, "reviewer@example.com", "Reviewer123!")
        .await
        .unwrap();

    let order = ctx
        .orders
        .find_by_order_no("ORD-2026-001")
        .await
        .unwrap()
        .unwrap();
    let case = create_test_refund_case(&ctx, "CASE-RECON-1", "wf-recon-1", Some(order.id), 3_500)
        .await
        .unwrap();

    let exec_body = json!({
        "case_id": case.id,
        "order_no": "ORD-2026-001",
        "amount_minor": 3500,
        "currency": "TWD",
        "reason": "shipping cancellation"
    });

    // Missing Idempotency-Key -> 400; non-service role -> 403
    let (missing_st, _, _) = send_json(
        &router,
        Method::POST,
        "/api/v1/internal/refunds/execute",
        Some(&service_tok),
        &[],
        Some(exec_body.clone()),
    )
    .await
    .unwrap();
    assert_eq!(missing_st, StatusCode::BAD_REQUEST);

    let (forbidden_st, _, _) = send_json(
        &router,
        Method::POST,
        "/api/v1/internal/refunds/execute",
        Some(&reviewer_tok),
        &[("idempotency-key", "exec-key-1")],
        Some(exec_body.clone()),
    )
    .await
    .unwrap();
    assert_eq!(forbidden_st, StatusCode::FORBIDDEN);

    // TimeoutAfterCommit -> 504 -> retry blocked -> reconcile -> SUCCEEDED (committed count = 1)
    ctx.payment_gateway
        .enqueue_fault(FaultMode::TimeoutAfterCommit);
    let (timeout_st, timeout_body, _) = send_json(
        &router,
        Method::POST,
        "/api/v1/internal/refunds/execute",
        Some(&service_tok),
        &[("idempotency-key", "exec-key-timeout-1")],
        Some(exec_body.clone()),
    )
    .await
    .unwrap();
    assert_eq!(timeout_st, StatusCode::GATEWAY_TIMEOUT);
    let tx_id = timeout_body["error"]["details"]["tx_id"]
        .as_str()
        .unwrap()
        .to_owned();

    let (blocked_st, _, _) = send_json(
        &router,
        Method::POST,
        "/api/v1/internal/refunds/execute",
        Some(&service_tok),
        &[("idempotency-key", "exec-key-timeout-2")],
        Some(exec_body),
    )
    .await
    .unwrap();
    assert_eq!(blocked_st, StatusCode::GATEWAY_TIMEOUT);
    assert_eq!(ctx.payment_gateway.committed_refund_count(), 1);

    let (recon_st, recon_body, _) = send_json(
        &router,
        Method::POST,
        &format!("/api/v1/internal/refunds/{tx_id}/reconcile"),
        Some(&service_tok),
        &[],
        None,
    )
    .await
    .unwrap();
    assert_eq!(recon_st, StatusCode::OK);
    assert_eq!(recon_body["status"], "SUCCEEDED");
    assert_eq!(
        recon_body["reconciliation_outcome"],
        "CONFIRMED_SUCCEEDED_NO_RETRY"
    );
    assert_eq!(ctx.payment_gateway.committed_refund_count(), 1);

    let updated_order = ctx
        .orders
        .find_by_order_no("ORD-2026-001")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(updated_order.status, OrderStatus::Refunded);
    assert_eq!(updated_order.refunded.minor(), 3_500);
}

#[tokio::test]
async fn refund_execute_rejects_idempotency_payload_mismatch() {
    let (ctx, router) = setup_app(true).unwrap();
    seed_demo_data(&ctx.users, &ctx.orders).await.unwrap();
    let service_tok = login_as(&router, "service@internal.local", "Service123!")
        .await
        .unwrap();

    let case2 = create_test_refund_case(&ctx, "CASE-IDEM-2", "wf-idem-2", None, 1_200)
        .await
        .unwrap();

    let (ok_st, _, _) = send_json(
        &router,
        Method::POST,
        "/api/v1/internal/refunds/execute",
        Some(&service_tok),
        &[("idempotency-key", "exec-key-ok-2")],
        Some(json!({
            "case_id": case2.id,
            "order_no": "ORD-2026-002",
            "amount_minor": 1200,
            "currency": "TWD",
            "reason": "wrong size"
        })),
    )
    .await
    .unwrap();
    assert_eq!(ok_st, StatusCode::OK);
    let order = ctx
        .orders
        .find_by_order_no("ORD-2026-002")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(order.refunded.minor(), 1_200);

    let (mismatch_st, mismatch_body, _) = send_json(
        &router,
        Method::POST,
        "/api/v1/internal/refunds/execute",
        Some(&service_tok),
        &[("idempotency-key", "exec-key-ok-2")],
        Some(json!({
            "case_id": case2.id,
            "order_no": "ORD-2026-002",
            "amount_minor": 999,
            "currency": "TWD",
            "reason": "tampered"
        })),
    )
    .await
    .unwrap();
    assert_eq!(mismatch_st, StatusCode::CONFLICT);
    assert_eq!(
        mismatch_body["error"]["code"],
        "IDEMPOTENCY_PAYLOAD_MISMATCH"
    );
}

#[tokio::test]
async fn refund_timeout_before_commit_reconcile_not_found_and_safe_retry() {
    let (ctx, router) = setup_app(true).unwrap();
    seed_demo_data(&ctx.users, &ctx.orders).await.unwrap();
    let service_tok = login_as(&router, "service@internal.local", "Service123!")
        .await
        .unwrap();

    let order = ctx
        .orders
        .find_by_order_no("ORD-2026-002")
        .await
        .unwrap()
        .unwrap();
    let case = create_test_refund_case(&ctx, "CASE-BEFORE-1", "wf-before-1", Some(order.id), 1_200)
        .await
        .unwrap();

    let exec_body = json!({
        "case_id": case.id,
        "order_no": "ORD-2026-002",
        "amount_minor": 1200,
        "currency": "TWD",
        "reason": "timeout before commit test"
    });

    // 1. Timeout BEFORE gateway commits -> 504 + cache-control: no-store
    ctx.payment_gateway
        .enqueue_fault(FaultMode::TimeoutBeforeCommit);
    let (timeout_st, timeout_body, timeout_headers) = send_json(
        &router,
        Method::POST,
        "/api/v1/internal/refunds/execute",
        Some(&service_tok),
        &[("idempotency-key", "before-key-1")],
        Some(exec_body.clone()),
    )
    .await
    .unwrap();
    assert_eq!(timeout_st, StatusCode::GATEWAY_TIMEOUT);
    assert_eq!(timeout_headers["cache-control"], "no-store");
    let tx_id = timeout_body["error"]["details"]["tx_id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(ctx.payment_gateway.committed_refund_count(), 0);

    // 2. Reconcile discovers gateway never received it -> NOT_FOUND_SAFE_TO_RETRY (tx back to PENDING)
    let (recon_st, recon_body, _) = send_json(
        &router,
        Method::POST,
        &format!("/api/v1/internal/refunds/{tx_id}/reconcile"),
        Some(&service_tok),
        &[],
        None,
    )
    .await
    .unwrap();
    assert_eq!(recon_st, StatusCode::OK);
    assert_eq!(recon_body["status"], "PENDING");
    assert_eq!(
        recon_body["reconciliation_outcome"],
        "NOT_FOUND_SAFE_TO_RETRY"
    );

    // 3. Safe retry reuses the same PENDING tx & provider_idempotency_key -> SUCCEEDED once!
    let (retry_st, retry_body, _) = send_json(
        &router,
        Method::POST,
        "/api/v1/internal/refunds/execute",
        Some(&service_tok),
        &[("idempotency-key", "before-key-2")],
        Some(exec_body),
    )
    .await
    .unwrap();
    assert_eq!(retry_st, StatusCode::OK);
    assert_eq!(retry_body["status"], "SUCCEEDED");
    assert_eq!(ctx.payment_gateway.committed_refund_count(), 1);
}

#[tokio::test]
async fn refund_execute_hard_decline_blocks_retry_and_reconcile_rejects_already_failed() {
    let (ctx, router) = setup_app(true).unwrap();
    seed_demo_data(&ctx.users, &ctx.orders).await.unwrap();
    let service_tok = login_as(&router, "service@internal.local", "Service123!")
        .await
        .unwrap();

    let order = ctx
        .orders
        .find_by_order_no("ORD-2026-002")
        .await
        .unwrap()
        .unwrap();
    let case = create_test_refund_case(&ctx, "CASE-DECL-1", "wf-decl-1", Some(order.id), 1_200)
        .await
        .unwrap();

    let exec_body = json!({
        "case_id": case.id,
        "order_no": "ORD-2026-002",
        "amount_minor": 1200,
        "currency": "TWD",
        "reason": "hard decline test"
    });

    ctx.payment_gateway
        .enqueue_fault(FaultMode::HardDecline("card expired".to_owned()));
    let (decl_st, decl_body, _) = send_json(
        &router,
        Method::POST,
        "/api/v1/internal/refunds/execute",
        Some(&service_tok),
        &[("idempotency-key", "decl-key-1")],
        Some(exec_body.clone()),
    )
    .await
    .unwrap();
    assert_eq!(decl_st, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(decl_body["error"]["code"], "GATEWAY_DECLINED");

    let (retry_st, retry_body, _) = send_json(
        &router,
        Method::POST,
        "/api/v1/internal/refunds/execute",
        Some(&service_tok),
        &[("idempotency-key", "decl-key-2")],
        Some(exec_body),
    )
    .await
    .unwrap();
    assert_eq!(retry_st, StatusCode::CONFLICT);
    assert_eq!(retry_body["error"]["code"], "CONFLICT");

    let tx = ctx
        .refund_txs
        .find_by_idempotency_key(&format!("refund-case-{}", case.id))
        .await
        .unwrap()
        .unwrap();
    let (recon_st, recon_body, _) = send_json(
        &router,
        Method::POST,
        &format!("/api/v1/internal/refunds/{}/reconcile", tx.id),
        Some(&service_tok),
        &[],
        None,
    )
    .await
    .unwrap();
    assert_eq!(recon_st, StatusCode::CONFLICT);
    assert_eq!(recon_body["error"]["code"], "INVALID_STATE_TRANSITION");
}

#[tokio::test]
async fn refund_reconcile_confirms_failed_from_unknown_timeout() {
    let (ctx, router) = setup_app(true).unwrap();
    seed_demo_data(&ctx.users, &ctx.orders).await.unwrap();
    let service_tok = login_as(&router, "service@internal.local", "Service123!")
        .await
        .unwrap();

    let order = ctx
        .orders
        .find_by_order_no("ORD-2026-002")
        .await
        .unwrap()
        .unwrap();
    let case = ctx
        .cases
        .create(CreateRefundCase {
            case_no: "CASE-RECON-FAIL-1".to_owned(),
            order_id: Some(order.id),
            workflow_id: "wf-recon-fail-1".to_owned(),
            customer_line_id: "U-DEMO-CUSTOMER".to_owned(),
            requested_amount: Some(Money::new(1_200, Currency::Twd).unwrap()),
            reason: Some("reconcile failed test".to_owned()),
            status: RefundCaseStatus::Reconciling,
            risk_level: RiskLevel::Low,
            initiator_user_id: None,
        })
        .await
        .unwrap();

    let prov_key = "refund-case-recon-fail";
    ctx.payment_gateway
        .enqueue_fault(FaultMode::HardDecline("acquirer rejected".to_owned()));
    let _ = ctx
        .payment_gateway
        .execute_refund(GatewayRefundRequest {
            provider_idempotency_key: prov_key.to_owned(),
            order_no: "ORD-2026-002".to_owned(),
            amount: Money::new(1_200, Currency::Twd).unwrap(),
            reason: "seed failure".to_owned(),
        })
        .await;

    let tx = ctx
        .refund_txs
        .create_pending(case.id, prov_key, Money::new(1_200, Currency::Twd).unwrap())
        .await
        .unwrap();
    ctx.refund_txs
        .update_status(
            tx.id,
            RefundTxStatus::UnknownTimeout,
            None,
            None,
            false,
            None,
        )
        .await
        .unwrap();

    let (recon_st, recon_body, _) = send_json(
        &router,
        Method::POST,
        &format!("/api/v1/internal/refunds/{}/reconcile", tx.id),
        Some(&service_tok),
        &[],
        None,
    )
    .await
    .unwrap();
    assert_eq!(recon_st, StatusCode::OK);
    assert_eq!(recon_body["status"], "FAILED");
    assert_eq!(recon_body["reconciliation_outcome"], "CONFIRMED_FAILED");
}

#[tokio::test]
async fn reconcile_pending_tx_not_found_is_safe_noop_for_active_case() {
    let (ctx, router) = setup_app(true).unwrap();
    seed_demo_data(&ctx.users, &ctx.orders).await.unwrap();
    let service_tok = login_as(&router, "service@internal.local", "Service123!")
        .await
        .unwrap();
    let case = create_test_refund_case(&ctx, "CASE-RECON-PEND-ACT", "wf-rpa", None, 800)
        .await
        .unwrap();
    let tx = ctx
        .refund_txs
        .create_pending(
            case.id,
            &format!("refund-case-{}", case.id),
            Money::new(800, Currency::Twd).unwrap(),
        )
        .await
        .unwrap();

    let (st, body, _) = send_json(
        &router,
        Method::POST,
        &format!("/api/v1/internal/refunds/{}/reconcile", tx.id),
        Some(&service_tok),
        &[],
        None,
    )
    .await
    .unwrap();
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body["status"], "PENDING");
    assert_eq!(body["reconciliation_outcome"], "NOT_FOUND_SAFE_TO_RETRY");
    let fresh_tx = ctx.refund_txs.find_by_id(tx.id).await.unwrap().unwrap();
    assert_eq!(fresh_tx.status, RefundTxStatus::Pending);
}

#[tokio::test]
async fn reconcile_from_failed_manual_review_unknown_timeout_confirms_succeeded() {
    let (ctx, router) = setup_app(true).unwrap();
    seed_demo_data(&ctx.users, &ctx.orders).await.unwrap();
    let service_tok = login_as(&router, "service@internal.local", "Service123!")
        .await
        .unwrap();
    let (case, order) = seed_manual_review_case(
        &ctx,
        "CASE-MR-RECON-OK",
        RefundCaseStatus::FailedManualReview,
        Some(RefundTxStatus::UnknownTimeout),
        None,
    )
    .await
    .unwrap();
    let tx = ctx
        .refund_txs
        .find_by_idempotency_key(&format!("refund-case-{}", case.id))
        .await
        .unwrap()
        .unwrap();

    // Register the already-committed gateway refund under the same idempotency key.
    ctx.payment_gateway
        .execute_refund(GatewayRefundRequest {
            provider_idempotency_key: tx.provider_idempotency_key.clone(),
            order_no: order.order_no.clone(),
            amount: Money::new(1_500, Currency::Twd).unwrap(),
            reason: "already committed".to_owned(),
        })
        .await
        .unwrap();

    let (st, body, _) = send_json(
        &router,
        Method::POST,
        &format!("/api/v1/internal/refunds/{}/reconcile", tx.id),
        Some(&service_tok),
        &[],
        None,
    )
    .await
    .unwrap();
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body["status"], "SUCCEEDED");
    assert_eq!(
        body["reconciliation_outcome"],
        "CONFIRMED_SUCCEEDED_NO_RETRY"
    );
    assert_eq!(
        ctx.cases.find_by_id(case.id).await.unwrap().unwrap().status,
        RefundCaseStatus::Refunded
    );
    assert_eq!(
        ctx.orders
            .find_by_order_no(&order.order_no)
            .await
            .unwrap()
            .unwrap()
            .refunded
            .minor(),
        1_500
    );
}

#[tokio::test]
async fn reconcile_from_failed_manual_review_pending_not_found_unblocks_manual_resolution() {
    let (ctx, router) = setup_app(true).unwrap();
    seed_demo_data(&ctx.users, &ctx.orders).await.unwrap();
    let service_tok = login_as(&router, "service@internal.local", "Service123!")
        .await
        .unwrap();
    let finance_tok = login_as(&router, "finance@example.com", "Finance123!")
        .await
        .unwrap();
    let (case, order) = seed_manual_review_case(
        &ctx,
        "CASE-MR-RECON-PEND",
        RefundCaseStatus::FailedManualReview,
        Some(RefundTxStatus::Pending),
        None,
    )
    .await
    .unwrap();
    let tx = ctx
        .refund_txs
        .find_by_idempotency_key(&format!("refund-case-{}", case.id))
        .await
        .unwrap()
        .unwrap();

    let (recon_st, recon_body, _) = send_json(
        &router,
        Method::POST,
        &format!("/api/v1/internal/refunds/{}/reconcile", tx.id),
        Some(&service_tok),
        &[],
        None,
    )
    .await
    .unwrap();
    assert_eq!(recon_st, StatusCode::OK);
    assert_eq!(recon_body["status"], "FAILED");
    assert_eq!(recon_body["reconciliation_outcome"], "CONFIRMED_FAILED");
    assert_eq!(
        ctx.refund_txs
            .find_by_id(tx.id)
            .await
            .unwrap()
            .unwrap()
            .status,
        RefundTxStatus::Failed
    );
    assert_eq!(
        ctx.cases.find_by_id(case.id).await.unwrap().unwrap().status,
        RefundCaseStatus::FailedManualReview
    );

    let (mr_st, mr_body, _) = send_json(
        &router,
        Method::POST,
        &format!("/api/v1/cases/{}/manual-resolution", case.id),
        Some(&finance_tok),
        &[("idempotency-key", "k-after-reconcile")],
        Some(json!({
            "resolution": "CLOSE_REJECTED",
            "note": "gateway had no record of the refund"
        })),
    )
    .await
    .unwrap();
    assert_eq!(mr_st, StatusCode::OK);
    assert_eq!(mr_body["case"]["status"], "HUMAN_REJECTED");
    assert_eq!(
        ctx.orders
            .find_by_order_no(&order.order_no)
            .await
            .unwrap()
            .unwrap()
            .refunded
            .minor(),
        0
    );
}

#[tokio::test]
async fn manual_resolution_mark_refunded_settles_notifies_and_replays() {
    let (ctx, router) = setup_app(false).unwrap();
    seed_demo_data(&ctx.users, &ctx.orders).await.unwrap();
    let (case, order) = seed_manual_review_case(
        &ctx,
        "CASE-MR-PAY",
        RefundCaseStatus::FailedManualReview,
        Some(RefundTxStatus::Failed),
        None,
    )
    .await
    .unwrap();
    let finance_tok = login_as(&router, "finance@example.com", "Finance123!")
        .await
        .unwrap();
    let url = format!("/api/v1/cases/{}/manual-resolution", case.id);
    let payload = json!({
        "resolution": "MARK_REFUNDED",
        "manual_reference": "BANK-WIRE-20261222-001",
        "note": "manual transfer completed",
        "notify_customer": true
    });

    let (st1, body1, _) = send_json(
        &router,
        Method::POST,
        &url,
        Some(&finance_tok),
        &[("idempotency-key", "mr-pay-key-1")],
        Some(payload.clone()),
    )
    .await
    .unwrap();
    assert_eq!(st1, StatusCode::OK);
    assert_eq!(body1["case"]["status"], "REFUNDED");
    assert_eq!(body1["order_status"], "PARTIALLY_REFUNDED");
    assert_eq!(body1["order_refunded_minor"], 1_500);
    assert_eq!(body1["customer_notified"], true);

    let (st_replay, body_replay, _) = send_json(
        &router,
        Method::POST,
        &url,
        Some(&finance_tok),
        &[("idempotency-key", "mr-pay-key-1")],
        Some(payload.clone()),
    )
    .await
    .unwrap();
    assert_eq!(st_replay, StatusCode::OK);
    assert_eq!(body_replay, body1);

    // Distinct idempotency key cannot double-settle an already resolved case.
    let (st_dup, _, _) = send_json(
        &router,
        Method::POST,
        &url,
        Some(&finance_tok),
        &[("idempotency-key", "mr-pay-key-2")],
        Some(payload),
    )
    .await
    .unwrap();
    assert_eq!(st_dup, StatusCode::CONFLICT);

    let fresh_order = ctx
        .orders
        .find_by_order_no(&order.order_no)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(fresh_order.refunded.minor(), 1_500);
    assert_eq!(ctx.line_notifier.messages().len(), 1);
    assert!(
        ctx.line_notifier.messages()[0]
            .text
            .contains("BANK-WIRE-20261222-001")
    );

    let (verify_st, verify_body, _) = send_json(
        &router,
        Method::GET,
        "/api/v1/audit-logs/verify",
        Some(&finance_tok),
        &[],
        None,
    )
    .await
    .unwrap();
    assert_eq!(verify_st, StatusCode::OK);
    assert_eq!(verify_body["valid"], true);
}

async fn assert_manual_resolution_status(
    router: &Router,
    case_id: uuid::Uuid,
    token: &str,
    headers: &[(&str, &str)],
    body: Value,
    expected: StatusCode,
) -> TestResult {
    let (st, _, _) = send_json(
        router,
        Method::POST,
        &format!("/api/v1/cases/{case_id}/manual-resolution"),
        Some(token),
        headers,
        Some(body),
    )
    .await?;
    assert_eq!(st, expected);
    Ok(())
}

#[tokio::test]
async fn manual_resolution_enforces_rbac_and_validation_guards() {
    let (ctx, router) = setup_app(false).unwrap();
    seed_demo_data(&ctx.users, &ctx.orders).await.unwrap();
    let finance = ctx
        .users
        .find_by_email("finance@example.com")
        .await
        .unwrap()
        .unwrap();
    let finance_tok = login_as(&router, "finance@example.com", "Finance123!")
        .await
        .unwrap();
    let reviewer_tok = login_as(&router, "reviewer@example.com", "Reviewer123!")
        .await
        .unwrap();
    let (case_rej, _) = seed_manual_review_case(
        &ctx,
        "CASE-MR-VAL",
        RefundCaseStatus::FailedManualReview,
        None,
        None,
    )
    .await
    .unwrap();
    assert_manual_resolution_status(
        &router,
        case_rej.id,
        &reviewer_tok,
        &[("idempotency-key", "k-rb")],
        json!({ "resolution": "CLOSE_REJECTED", "note": "nope" }),
        StatusCode::FORBIDDEN,
    )
    .await
    .unwrap();
    assert_manual_resolution_status(
        &router,
        case_rej.id,
        &finance_tok,
        &[],
        json!({ "resolution": "CLOSE_REJECTED", "note": "no key" }),
        StatusCode::BAD_REQUEST,
    )
    .await
    .unwrap();
    assert_manual_resolution_status(
        &router,
        case_rej.id,
        &finance_tok,
        &[("idempotency-key", "k-noref")],
        json!({ "resolution": "MARK_REFUNDED" }),
        StatusCode::BAD_REQUEST,
    )
    .await
    .unwrap();
    assert_manual_resolution_status(
        &router,
        case_rej.id,
        &finance_tok,
        &[("idempotency-key", "k-nonote")],
        json!({ "resolution": "CLOSE_REJECTED" }),
        StatusCode::BAD_REQUEST,
    )
    .await
    .unwrap();

    let (own_case, _) = seed_manual_review_case(
        &ctx,
        "CASE-MR-OWN",
        RefundCaseStatus::FailedManualReview,
        None,
        Some(finance.id),
    )
    .await
    .unwrap();
    assert_manual_resolution_status(
        &router,
        own_case.id,
        &finance_tok,
        &[("idempotency-key", "k-mc")],
        json!({ "resolution": "CLOSE_REJECTED", "note": "self close" }),
        StatusCode::FORBIDDEN,
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn manual_resolution_close_rejected_leaves_order_untouched() {
    let (ctx, router) = setup_app(false).unwrap();
    seed_demo_data(&ctx.users, &ctx.orders).await.unwrap();
    let finance_tok = login_as(&router, "finance@example.com", "Finance123!")
        .await
        .unwrap();
    let (case_rej, order_rej) = seed_manual_review_case(
        &ctx,
        "CASE-MR-REJ",
        RefundCaseStatus::FailedManualReview,
        None,
        None,
    )
    .await
    .unwrap();

    let (ok_st, ok_body, _) = send_json(
        &router,
        Method::POST,
        &format!("/api/v1/cases/{}/manual-resolution", case_rej.id),
        Some(&finance_tok),
        &[("idempotency-key", "k-rej-ok")],
        Some(json!({ "resolution": "CLOSE_REJECTED", "note": "policy exception denied", "notify_customer": false })),
    )
    .await
    .unwrap();
    assert_eq!(ok_st, StatusCode::OK);
    assert_eq!(ok_body["case"]["status"], "HUMAN_REJECTED");
    assert_eq!(ok_body["order_refunded_minor"], 0);
    assert_eq!(ok_body["customer_notified"], false);
    assert_eq!(
        ctx.orders
            .find_by_order_no(&order_rej.order_no)
            .await
            .unwrap()
            .unwrap()
            .refunded
            .minor(),
        0
    );
}

#[tokio::test]
async fn manual_resolution_blocks_unresolved_gateway_transactions() {
    let (ctx, router) = setup_app(false).unwrap();
    seed_demo_data(&ctx.users, &ctx.orders).await.unwrap();
    let finance_tok = login_as(&router, "finance@example.com", "Finance123!")
        .await
        .unwrap();

    for (tx_label, tx_status) in [
        ("PENDING", RefundTxStatus::Pending),
        ("UNKNOWN", RefundTxStatus::UnknownTimeout),
    ] {
        for (res_label, body) in [
            (
                "MARK",
                json!({ "resolution": "MARK_REFUNDED", "manual_reference": "REF-UNRESOLVED" }),
            ),
            (
                "REJECT",
                json!({ "resolution": "CLOSE_REJECTED", "note": "must reconcile first" }),
            ),
        ] {
            let case_no = format!("CASE-MR-UNRES-{tx_label}-{res_label}");
            let (blocked_case, order) = seed_manual_review_case(
                &ctx,
                &case_no,
                RefundCaseStatus::FailedManualReview,
                Some(tx_status),
                None,
            )
            .await
            .unwrap();
            let idem_key = format!("k-unres-{tx_label}-{res_label}-{}", blocked_case.id);
            let (st, _, _) = send_json(
                &router,
                Method::POST,
                &format!("/api/v1/cases/{}/manual-resolution", blocked_case.id),
                Some(&finance_tok),
                &[("idempotency-key", &idem_key)],
                Some(body),
            )
            .await
            .unwrap();
            assert_eq!(st, StatusCode::CONFLICT, "{case_no}");
            let fresh_order = ctx
                .orders
                .find_by_order_no(&order.order_no)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(fresh_order.refunded.minor(), 0, "{case_no}");
        }
    }
}

#[tokio::test]
async fn manual_resolution_blocks_non_manual_status_succeeded_tx_and_checks_ui() {
    let (ctx, router) = setup_app(false).unwrap();
    seed_demo_data(&ctx.users, &ctx.orders).await.unwrap();
    let finance_tok = login_as(&router, "finance@example.com", "Finance123!")
        .await
        .unwrap();

    let (non_mr_case, _) = seed_manual_review_case(
        &ctx,
        "CASE-MR-NON",
        RefundCaseStatus::PendingHumanApproval,
        None,
        None,
    )
    .await
    .unwrap();
    let (non_mr_st, _, _) = send_json(
        &router,
        Method::POST,
        &format!("/api/v1/cases/{}/manual-resolution", non_mr_case.id),
        Some(&finance_tok),
        &[("idempotency-key", "k-nonmr")],
        Some(json!({ "resolution": "CLOSE_REJECTED", "note": "wrong state" })),
    )
    .await
    .unwrap();
    assert_eq!(non_mr_st, StatusCode::CONFLICT);

    let (succ_case, _) = seed_manual_review_case(
        &ctx,
        "CASE-MR-SUCC-TX",
        RefundCaseStatus::FailedManualReview,
        Some(RefundTxStatus::Succeeded),
        None,
    )
    .await
    .unwrap();
    let (succ_st, _, _) = send_json(
        &router,
        Method::POST,
        &format!("/api/v1/cases/{}/manual-resolution", succ_case.id),
        Some(&finance_tok),
        &[("idempotency-key", "k-succtx")],
        Some(json!({ "resolution": "MARK_REFUNDED", "manual_reference": "REF-DUP" })),
    )
    .await
    .unwrap();
    assert_eq!(succ_st, StatusCode::CONFLICT);

    let (spec_st, spec_body, _) = send_json(
        &router,
        Method::GET,
        "/api-docs/openapi.json",
        None,
        &[],
        None,
    )
    .await
    .unwrap();
    assert_eq!(spec_st, StatusCode::OK);
    assert!(spec_body["paths"].get("/api/v1/cases").is_some());
    assert!(
        spec_body["paths"]
            .get("/api/v1/cases/{case_id}/transactions")
            .is_some()
    );
    assert!(
        spec_body["paths"]
            .get("/api/v1/cases/{case_id}/manual-resolution")
            .is_some()
    );

    let (dashboard_st, dashboard_body, _) =
        send_json(&router, Method::GET, "/ops", None, &[], None)
            .await
            .unwrap();
    assert_eq!(dashboard_st, StatusCode::OK);
    let html = dashboard_body.as_str().unwrap();
    assert!(html.contains("manualReviewCard"));
    assert!(html.contains("caseTransactions"));
    assert!(html.contains("caseNotifications"));
}

#[tokio::test]
async fn admin_refund_execution_enforces_maker_checker_and_records_human_actor() {
    let (ctx, router) = setup_app(true).unwrap();
    seed_demo_data(&ctx.users, &ctx.orders).await.unwrap();

    let admin_tok = login_as(&router, "admin@example.com", "Admin123!")
        .await
        .unwrap();
    let admin_user = ctx
        .users
        .find_by_email("admin@example.com")
        .await
        .unwrap()
        .unwrap();
    let order = ctx
        .orders
        .find_by_order_no("ORD-2026-002")
        .await
        .unwrap()
        .unwrap();

    // Case initiated by the same ADMIN must be rejected by Maker-Checker.
    let self_case = ctx
        .cases
        .create(CreateRefundCase {
            case_no: "CASE-SELF-1".to_owned(),
            order_id: Some(order.id),
            workflow_id: "wf-self-1".to_owned(),
            customer_line_id: order.customer_line_id.clone(),
            requested_amount: Some(Money::new(500, Currency::Twd).unwrap()),
            reason: Some("self test".to_owned()),
            status: RefundCaseStatus::PendingHumanApproval,
            risk_level: RiskLevel::High,
            initiator_user_id: Some(admin_user.id),
        })
        .await
        .unwrap();

    let (mc_st, _, _) = send_json(
        &router,
        Method::POST,
        "/api/v1/internal/refunds/execute",
        Some(&admin_tok),
        &[("idempotency-key", "mc-block-1")],
        Some(json!({
            "case_id": self_case.id,
            "order_no": "ORD-2026-002",
            "amount_minor": 500,
            "currency": "TWD",
            "reason": "self test"
        })),
    )
    .await
    .unwrap();
    assert_eq!(mc_st, StatusCode::FORBIDDEN);

    // Case initiated by someone else succeeds and attributes the human ADMIN user ID in audit logs.
    let other_case =
        create_test_refund_case(&ctx, "CASE-ADMIN-OK", "wf-admin-ok", Some(order.id), 500)
            .await
            .unwrap();
    let (ok_st, _, _) = send_json(
        &router,
        Method::POST,
        "/api/v1/internal/refunds/execute",
        Some(&admin_tok),
        &[("idempotency-key", "admin-exec-1")],
        Some(json!({
            "case_id": other_case.id,
            "order_no": "ORD-2026-002",
            "amount_minor": 500,
            "currency": "TWD",
            "reason": "admin approved"
        })),
    )
    .await
    .unwrap();
    assert_eq!(ok_st, StatusCode::OK);

    let logs = ctx
        .audit_logs
        .list_by_entity("refund_case", &other_case.id.to_string())
        .await
        .unwrap();
    let exec_log = logs
        .iter()
        .find(|e| e.action == "REFUND_EXECUTED_SUCCEEDED")
        .unwrap();
    assert_eq!(exec_log.actor_type, domain::ActorType::Human);
    assert_eq!(exec_log.actor_id, admin_user.id.to_string());
}

async fn post_reconcile(
    router: &Router,
    tx_id: uuid::Uuid,
    token: &str,
) -> TestResult<(StatusCode, Value)> {
    let (status, body, _) = send_json(
        router,
        Method::POST,
        &format!("/api/v1/internal/refunds/{tx_id}/reconcile"),
        Some(token),
        &[],
        None,
    )
    .await?;
    Ok((status, body))
}

#[tokio::test]
async fn finance_approver_can_reconcile_but_cannot_execute_and_reconcile_uses_order_no() {
    let (ctx, router) = setup_app(false).unwrap();
    seed_demo_data(&ctx.users, &ctx.orders).await.unwrap();

    let finance_tok = login_as(&router, "finance@example.com", "Finance123!")
        .await
        .unwrap();
    let reviewer_tok = login_as(&router, "reviewer@example.com", "Reviewer123!")
        .await
        .unwrap();

    let (case, order) = seed_manual_review_case(
        &ctx,
        "CASE-FIN-RECON-1",
        RefundCaseStatus::FailedManualReview,
        Some(RefundTxStatus::UnknownTimeout),
        None,
    )
    .await
    .unwrap();
    let tx = ctx
        .refund_txs
        .find_by_idempotency_key(&format!("refund-case-{}", case.id))
        .await
        .unwrap()
        .unwrap();

    // FINANCE_APPROVER still cannot execute refunds directly; REFUND_REVIEWER cannot reconcile.
    let (exec_st, _, _) = send_json(
        &router,
        Method::POST,
        "/api/v1/internal/refunds/execute",
        Some(&finance_tok),
        &[("idempotency-key", "fin-exec-blocked")],
        Some(json!({
            "case_id": case.id,
            "order_no": order.order_no,
            "amount_minor": 1500,
            "currency": "TWD",
            "reason": "should be forbidden"
        })),
    )
    .await
    .unwrap();
    assert_eq!(exec_st, StatusCode::FORBIDDEN);
    assert_eq!(
        post_reconcile(&router, tx.id, &reviewer_tok)
            .await
            .unwrap()
            .0,
        StatusCode::FORBIDDEN
    );

    ctx.payment_gateway
        .execute_refund(GatewayRefundRequest {
            provider_idempotency_key: tx.provider_idempotency_key.clone(),
            order_no: order.order_no.clone(),
            amount: Money::new(1_500, Currency::Twd).unwrap(),
            reason: "already committed".to_owned(),
        })
        .await
        .unwrap();

    let (st1, body1) = post_reconcile(&router, tx.id, &finance_tok).await.unwrap();
    assert_eq!(st1, StatusCode::OK);
    assert_eq!(body1["status"], "SUCCEEDED");
    assert_eq!(body1["order_status"], "PARTIALLY_REFUNDED");
    assert_eq!(
        body1["reconciliation_outcome"],
        "CONFIRMED_SUCCEEDED_NO_RETRY"
    );

    let notifs = ctx
        .state
        .notification_outbox
        .list_by_case(case.id)
        .await
        .unwrap();
    assert_eq!(notifs.len(), 1);
    assert!(notifs[0].message.contains(&order.order_no));

    // Second reconcile returns the real order_status (not "UNCHANGED").
    let (st2, body2) = post_reconcile(&router, tx.id, &finance_tok).await.unwrap();
    assert_eq!(st2, StatusCode::OK);
    assert_eq!(body2["status"], "SUCCEEDED");
    assert_eq!(body2["order_status"], "PARTIALLY_REFUNDED");
    assert_eq!(body2["reconciliation_outcome"], "ALREADY_SUCCEEDED");
}
