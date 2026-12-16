//! Chaos & high-concurrency fault-injection tests for Role 3 & Role 4 Business APIs.

use api::{InMemoryTestContext, build_router, state::AppState};
use axum::{
    Router,
    body::Body,
    http::{Method, Request, StatusCode},
};
use chrono::{Duration, Utc};
use domain::{
    ApprovalStatus, ApprovalTaskRepository, AuditLogRepository, CreateRefundCase, Currency, Money,
    OrderRepository, OrderStatus, RefundCase, RefundCaseRepository, RefundCaseStatus, RiskLevel,
    UserRole,
};
use infrastructure::{FaultMode, compute_line_signature, seed_demo_data, verify_audit_chain};
use secrecy::SecretString;
use serde_json::{Value, json};
use tower::ServiceExt;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const TEST_JWT_SECRET: &str = "chaos-test-jwt-secret-must-be-at-least-32-bytes";
const TEST_LINE_SECRET: &str = "chaos-test-line-secret";

fn setup_app() -> TestResult<(InMemoryTestContext, Router)> {
    let ctx = AppState::in_memory_for_test(TEST_JWT_SECRET, TEST_LINE_SECRET, true)?;
    let router = build_router(ctx.state.clone());
    Ok((ctx, router))
}

async fn send_json(
    router: &Router,
    method: Method,
    uri: &str,
    token: Option<&str>,
    extra_headers: &[(&str, &str)],
    body: Option<Value>,
) -> TestResult<(StatusCode, Value)> {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(tok) = token {
        builder = builder.header("authorization", format!("Bearer {tok}"));
    }
    for (k, v) in extra_headers {
        builder = builder.header(*k, *v);
    }
    let req_body = if let Some(val) = body {
        builder = builder.header("content-type", "application/json");
        Body::from(serde_json::to_vec(&val)?)
    } else {
        Body::empty()
    };

    let response = router.clone().oneshot(builder.body(req_body)?).await?;
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX).await?;
    let parsed = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()))
    };
    Ok((status, parsed))
}

async fn login_as(router: &Router, email: &str, password: &str) -> TestResult<String> {
    let (status, body) = send_json(
        router,
        Method::POST,
        "/api/v1/auth/login",
        None,
        &[],
        Some(json!({ "email": email, "password": password })),
    )
    .await?;
    if status != StatusCode::OK {
        return Err(format!("login failed for {email}: {status} {body}").into());
    }
    body["access_token"]
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| "missing access_token".into())
}

async fn create_executing_case(
    ctx: &InMemoryTestContext,
    order_no: &str,
    case_no: &str,
    minor: i64,
) -> TestResult<RefundCase> {
    let order = ctx
        .orders
        .find_by_order_no(order_no)
        .await?
        .ok_or_else(|| format!("missing {order_no}"))?;
    let case = ctx
        .cases
        .create(CreateRefundCase {
            case_no: case_no.to_owned(),
            order_id: Some(order.id),
            workflow_id: format!("wf-{case_no}"),
            customer_line_id: order.customer_line_id,
            requested_amount: Some(Money::new(minor, Currency::Twd)?),
            reason: Some("chaos stress test".to_owned()),
            status: RefundCaseStatus::RefundExecuting,
            risk_level: RiskLevel::Low,
            initiator_user_id: None,
        })
        .await?;
    Ok(case)
}

#[tokio::test]
async fn concurrent_50_way_refund_retry_storm_never_double_refunds() {
    let (ctx, router) = setup_app().unwrap();
    seed_demo_data(&ctx.users, &ctx.orders).await.unwrap();
    let service_tok = login_as(&router, "service@internal.local", "Service123!")
        .await
        .unwrap();
    let case = create_executing_case(&ctx, "ORD-2026-002", "CHAOS-STORM-1", 1_200)
        .await
        .unwrap();

    let payload = json!({
        "case_id": case.id,
        "order_no": "ORD-2026-002",
        "amount_minor": 1200,
        "currency": "TWD",
        "reason": "50-way storm"
    });

    let mut handles = Vec::with_capacity(50);
    for idx in 0..50usize {
        let r = router.clone();
        let tok = service_tok.clone();
        let body = payload.clone();
        let idem_key = if idx < 25 {
            "storm-shared-key".to_owned()
        } else {
            format!("storm-unique-{idx}")
        };
        handles.push(tokio::spawn(async move {
            send_json(
                &r,
                Method::POST,
                "/api/v1/internal/refunds/execute",
                Some(&tok),
                &[("idempotency-key", &idem_key)],
                Some(body),
            )
            .await
            .map(|(st, _)| st)
            .map_err(|err| err.to_string())
        }));
    }

    let mut ok_count = 0usize;
    for handle in handles {
        let status = handle.await.unwrap().unwrap();
        assert_ne!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert!(status == StatusCode::OK || status == StatusCode::CONFLICT);
        if status == StatusCode::OK {
            ok_count += 1;
        }
    }
    assert!(ok_count >= 1);
    assert_eq!(ctx.payment_gateway.committed_refund_count(), 1);

    let order = ctx
        .orders
        .find_by_order_no("ORD-2026-002")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(order.status, OrderStatus::Refunded);
    assert_eq!(order.refunded.minor(), 1_200);

    let logs = ctx.audit_logs.list_all_ordered(1_000).await.unwrap();
    verify_audit_chain(&logs).unwrap();
}

#[tokio::test]
async fn concurrent_50_way_duplicate_line_webhook_storm_dispatches_once() {
    let (ctx, router) = setup_app().unwrap();
    let payload = json!({
        "events": [{
            "type": "message",
            "webhookEventId": "evt-storm-dedup-001",
            "replyToken": "reply-storm",
            "source": { "userId": "U-DEMO-CUSTOMER" },
            "message": { "type": "text", "text": "我要退款 ORD-2026-001" }
        }]
    });
    let raw_bytes = serde_json::to_vec(&payload).unwrap();
    let sig = compute_line_signature(&SecretString::from(TEST_LINE_SECRET.to_owned()), &raw_bytes)
        .unwrap();

    let mut handles = Vec::with_capacity(50);
    for _ in 0..50 {
        let r = router.clone();
        let bytes = raw_bytes.clone();
        let s = sig.clone();
        handles.push(tokio::spawn(async move {
            let req = Request::builder()
                .method(Method::POST)
                .uri("/webhooks/line")
                .header("content-type", "application/json")
                .header("x-line-signature", s)
                .body(Body::from(bytes))
                .map_err(|err| err.to_string())?;
            let Ok(resp) = r.oneshot(req).await;
            let status = resp.status();
            let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
                .await
                .map_err(|err| err.to_string())?;
            let parsed: Value = serde_json::from_slice(&body).map_err(|err| err.to_string())?;
            Ok::<(StatusCode, Value), String>((status, parsed))
        }));
    }

    let mut processed_total = 0u64;
    let mut dedup_total = 0u64;
    for handle in handles {
        let (st, body) = handle.await.unwrap().unwrap();
        assert_eq!(st, StatusCode::OK);
        processed_total += body["processed"].as_u64().unwrap();
        dedup_total += body["deduplicated"].as_u64().unwrap();
    }
    assert_eq!(processed_total, 1);
    assert_eq!(dedup_total, 49);
    assert_eq!(ctx.workflow_dispatcher.line_messages().len(), 1);
}

#[tokio::test]
async fn concurrent_approval_decision_race_allows_exactly_one_winner() {
    let (ctx, router) = setup_app().unwrap();
    seed_demo_data(&ctx.users, &ctx.orders).await.unwrap();
    let finance_tok = login_as(&router, "finance@example.com", "Finance123!")
        .await
        .unwrap();
    let admin_tok = login_as(&router, "admin@example.com", "Admin123!")
        .await
        .unwrap();

    let order = ctx
        .orders
        .find_by_order_no("ORD-2026-003")
        .await
        .unwrap()
        .unwrap();
    let case = ctx
        .cases
        .create(CreateRefundCase {
            case_no: "CHAOS-APPROVAL-RACE".to_owned(),
            order_id: Some(order.id),
            workflow_id: "wf-chaos-approval".to_owned(),
            customer_line_id: order.customer_line_id,
            requested_amount: Some(Money::new(25_000, Currency::Twd).unwrap()),
            reason: Some("approval race".to_owned()),
            status: RefundCaseStatus::PendingHumanApproval,
            risk_level: RiskLevel::Critical,
            initiator_user_id: None,
        })
        .await
        .unwrap();
    let task = ctx
        .approvals
        .create(
            case.id,
            UserRole::FinanceApprover,
            Utc::now() + Duration::hours(4),
        )
        .await
        .unwrap();

    let mut handles = Vec::with_capacity(20);
    for idx in 0..20usize {
        let r = router.clone();
        let (tok, decision) = if idx % 2 == 0 {
            (finance_tok.clone(), "APPROVE")
        } else {
            (admin_tok.clone(), "REJECT")
        };
        let uri = format!("/api/v1/approvals/{}/decision", task.id);
        let key = format!("race-approval-{idx}");
        handles.push(tokio::spawn(async move {
            send_json(
                &r,
                Method::POST,
                &uri,
                Some(&tok),
                &[("idempotency-key", &key)],
                Some(json!({ "decision": decision, "note": "race" })),
            )
            .await
            .map(|(st, _)| st)
            .map_err(|err| err.to_string())
        }));
    }

    let mut wins = 0usize;
    let mut conflicts = 0usize;
    for handle in handles {
        match handle.await.unwrap().unwrap() {
            StatusCode::OK => wins += 1,
            StatusCode::CONFLICT => conflicts += 1,
            other => panic!("unexpected status in approval race: {other}"),
        }
    }
    assert_eq!(wins, 1);
    assert_eq!(conflicts, 19);

    let saved = ctx.approvals.find_by_id(task.id).await.unwrap().unwrap();
    assert!(matches!(
        saved.status,
        ApprovalStatus::Approved | ApprovalStatus::Rejected
    ));
    let logs = ctx.audit_logs.list_all_ordered(1_000).await.unwrap();
    verify_audit_chain(&logs).unwrap();
}

async fn post_reconcile(
    router: &Router,
    tok: &str,
    tx_id: &str,
) -> TestResult<(StatusCode, Value)> {
    send_json(
        router,
        Method::POST,
        &format!("/api/v1/internal/refunds/{tx_id}/reconcile"),
        Some(tok),
        &[],
        None,
    )
    .await
}

#[tokio::test]
async fn cascading_fault_sequence_503_timeout_before_commit_timeout_after_commit() {
    let (ctx, router) = setup_app().unwrap();
    seed_demo_data(&ctx.users, &ctx.orders).await.unwrap();
    let service_tok = login_as(&router, "service@internal.local", "Service123!")
        .await
        .unwrap();
    let case = create_executing_case(&ctx, "ORD-2026-002", "CHAOS-CASCADE-1", 1_200)
        .await
        .unwrap();

    ctx.payment_gateway.enqueue_fault(FaultMode::Transient503);
    ctx.payment_gateway
        .enqueue_fault(FaultMode::TimeoutBeforeCommit);
    ctx.payment_gateway
        .enqueue_fault(FaultMode::TimeoutAfterCommit);

    let exec_body = json!({
        "case_id": case.id,
        "order_no": "ORD-2026-002",
        "amount_minor": 1200,
        "currency": "TWD",
        "reason": "cascading faults"
    });
    let uri = "/api/v1/internal/refunds/execute";

    // 1. Transient 503 -> tx stays Pending, committed == 0.
    let (st_503, _) = send_json(
        &router,
        Method::POST,
        uri,
        Some(&service_tok),
        &[("idempotency-key", "cascade-1")],
        Some(exec_body.clone()),
    )
    .await
    .unwrap();
    assert_eq!(st_503, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(ctx.payment_gateway.committed_refund_count(), 0);

    // 2. TimeoutBeforeCommit -> 504 -> reconcile returns NOT_FOUND_SAFE_TO_RETRY.
    let (st_before, body_before) = send_json(
        &router,
        Method::POST,
        uri,
        Some(&service_tok),
        &[("idempotency-key", "cascade-2")],
        Some(exec_body.clone()),
    )
    .await
    .unwrap();
    assert_eq!(st_before, StatusCode::GATEWAY_TIMEOUT);
    let tx_id = body_before["error"]["details"]["tx_id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(ctx.payment_gateway.committed_refund_count(), 0);

    let (st_rec1, body_rec1) = post_reconcile(&router, &service_tok, &tx_id).await.unwrap();
    assert_eq!(st_rec1, StatusCode::OK);
    assert_eq!(
        body_rec1["reconciliation_outcome"],
        "NOT_FOUND_SAFE_TO_RETRY"
    );

    // 3. TimeoutAfterCommit -> 504 (gateway committed == 1) -> reconcile confirms without double-refund.
    let (st_after, _) = send_json(
        &router,
        Method::POST,
        uri,
        Some(&service_tok),
        &[("idempotency-key", "cascade-3")],
        Some(exec_body),
    )
    .await
    .unwrap();
    assert_eq!(st_after, StatusCode::GATEWAY_TIMEOUT);
    assert_eq!(ctx.payment_gateway.committed_refund_count(), 1);

    let (st_rec2, body_rec2) = post_reconcile(&router, &service_tok, &tx_id).await.unwrap();
    assert_eq!(st_rec2, StatusCode::OK);
    assert_eq!(body_rec2["status"], "SUCCEEDED");
    assert_eq!(
        body_rec2["reconciliation_outcome"],
        "CONFIRMED_SUCCEEDED_NO_RETRY"
    );
    assert_eq!(ctx.payment_gateway.committed_refund_count(), 1);

    let order = ctx
        .orders
        .find_by_order_no("ORD-2026-002")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(order.status, OrderStatus::Refunded);
    let logs = ctx.audit_logs.list_all_ordered(1_000).await.unwrap();
    verify_audit_chain(&logs).unwrap();
}
