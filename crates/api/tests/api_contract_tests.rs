//! Router-level contract tests verifying AuthN/RBAC, Maker-Checker, LINE HMAC + dedup,
//! multi-layer idempotency, timeout reconciliation, `OpenAPI`, and `/ops` dashboard.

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
    ApprovalTask, ApprovalTaskRepository, CaseAttachmentRepository, CreateRefundCase, Currency,
    DomainError, GatewayRefundRequest, Money, OrderRepository, OrderStatus, PaymentGateway,
    RefundCase, RefundCaseRepository, RefundCaseStatus, RefundTransactionRepository,
    RefundTxStatus, RiskLevel, User, UserRepository, UserRole,
};
use infrastructure::{FaultMode, PasswordService, compute_line_signature, seed_demo_data};
use secrecy::SecretString;
use serde_json::{Value, json};
use tower::ServiceExt;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const TEST_JWT_SECRET: &str = "test-jwt-secret-must-be-at-least-32-bytes-long";
const TEST_LINE_SECRET: &str = "test-line-channel-secret";

fn setup_app(enable_simulator: bool) -> TestResult<(InMemoryTestContext, Router)> {
    let ctx = AppState::in_memory_for_test(TEST_JWT_SECRET, TEST_LINE_SECRET, enable_simulator)?;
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
) -> TestResult<(StatusCode, Value, axum::http::HeaderMap)> {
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
    let headers = response.headers().clone();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX).await?;
    let parsed = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()))
    };
    Ok((status, parsed, headers))
}

async fn login_as(router: &Router, email: &str, password: &str) -> TestResult<String> {
    let (status, body, _) = send_json(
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
    let token = body["access_token"]
        .as_str()
        .ok_or("missing access_token")?
        .to_owned();
    Ok(token)
}

async fn seed_rbac_approval_task(
    ctx: &InMemoryTestContext,
    initiator_id: uuid::Uuid,
) -> TestResult<ApprovalTask> {
    let order = ctx
        .orders
        .find_by_order_no("ORD-2026-003")
        .await?
        .ok_or("missing ORD-2026-003")?;
    let case = ctx
        .cases
        .create(CreateRefundCase {
            case_no: "CASE-RBAC-1".to_owned(),
            order_id: Some(order.id),
            workflow_id: "wf-rbac-1".to_owned(),
            customer_line_id: order.customer_line_id,
            requested_amount: Some(Money::new(25_000, Currency::Twd)?),
            reason: Some("high value".to_owned()),
            status: RefundCaseStatus::PendingHumanApproval,
            risk_level: RiskLevel::Critical,
            initiator_user_id: Some(initiator_id),
        })
        .await?;
    let task = ctx
        .approvals
        .create(
            case.id,
            UserRole::FinanceApprover,
            Utc::now() + Duration::hours(4),
        )
        .await?;
    Ok(task)
}

async fn create_test_refund_case(
    ctx: &InMemoryTestContext,
    case_no: &str,
    workflow_id: &str,
    order_id: Option<uuid::Uuid>,
    minor: i64,
) -> TestResult<RefundCase> {
    let case = ctx
        .cases
        .create(CreateRefundCase {
            case_no: case_no.to_owned(),
            order_id,
            workflow_id: workflow_id.to_owned(),
            customer_line_id: "U-DEMO-CUSTOMER".to_owned(),
            requested_amount: Some(Money::new(minor, Currency::Twd)?),
            reason: Some("customer refund".to_owned()),
            status: RefundCaseStatus::RefundExecuting,
            risk_level: RiskLevel::High,
            initiator_user_id: None,
        })
        .await?;
    Ok(case)
}

async fn send_signed_line_webhook(
    router: &Router,
    raw_body: &[u8],
) -> TestResult<(StatusCode, Value)> {
    let sig = compute_line_signature(&SecretString::from(TEST_LINE_SECRET.to_owned()), raw_body)?;
    let resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/webhooks/line")
                .header("content-type", "application/json")
                .header("x-line-signature", sig)
                .body(Body::from(raw_body.to_vec()))?,
        )
        .await?;
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX).await?;
    let body = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()))
    };
    Ok((status, body))
}

#[tokio::test]
async fn health_ready_metrics_and_swagger_endpoints_respond_ok() {
    let (_ctx, router) = setup_app(true).unwrap();

    for uri in ["/healthz", "/readyz", "/metrics", "/api-docs/openapi.json"] {
        let (status, _, headers) = send_json(&router, Method::GET, uri, None, &[], None)
            .await
            .unwrap();
        assert_eq!(status, StatusCode::OK, "endpoint {uri} failed");
        assert_eq!(headers["x-content-type-options"], "nosniff");
        assert_eq!(headers["x-frame-options"], "DENY");
        assert_eq!(headers["referrer-policy"], "no-referrer");
        assert!(headers.contains_key("x-request-id"));
    }
}

#[tokio::test]
async fn auth_login_rbac_maker_checker_and_approval_idempotency() {
    let (ctx, router) = setup_app(true).unwrap();
    seed_demo_data(&ctx.users, &ctx.orders).await.unwrap();

    let pw = PasswordService::hash_password(&SecretString::from("Support123!".to_owned())).unwrap();
    ctx.users
        .create("support@example.com", &pw, UserRole::CustomerSupport)
        .await
        .unwrap();
    let initiator = ctx
        .users
        .create("initiator@example.com", &pw, UserRole::RefundReviewer)
        .await
        .unwrap();

    let (bad_status, _, _) = send_json(
        &router,
        Method::POST,
        "/api/v1/auth/login",
        None,
        &[],
        Some(json!({ "email": "reviewer@example.com", "password": "wrong" })),
    )
    .await
    .unwrap();
    assert_eq!(bad_status, StatusCode::UNAUTHORIZED);

    let (unauth_status, _, _) =
        send_json(&router, Method::GET, "/api/v1/approvals", None, &[], None)
            .await
            .unwrap();
    assert_eq!(unauth_status, StatusCode::UNAUTHORIZED);

    let support_tok = login_as(&router, "support@example.com", "Support123!")
        .await
        .unwrap();
    let reviewer_tok = login_as(&router, "reviewer@example.com", "Reviewer123!")
        .await
        .unwrap();
    let finance_tok = login_as(&router, "finance@example.com", "Finance123!")
        .await
        .unwrap();
    let initiator_tok = login_as(&router, "initiator@example.com", "Support123!")
        .await
        .unwrap();

    let (forbidden_list, _, _) = send_json(
        &router,
        Method::GET,
        "/api/v1/approvals",
        Some(&support_tok),
        &[],
        None,
    )
    .await
    .unwrap();
    assert_eq!(forbidden_list, StatusCode::FORBIDDEN);

    let task = seed_rbac_approval_task(&ctx, initiator.id).await.unwrap();
    let decision_uri = format!("/api/v1/approvals/{}/decision", task.id);

    // RefundReviewer cannot approve FinanceApprover task; initiator cannot self-approve
    for tok in [&reviewer_tok, &initiator_tok] {
        let (st, _, _) = send_json(
            &router,
            Method::POST,
            &decision_uri,
            Some(tok),
            &[],
            Some(json!({ "decision": "APPROVE", "note": "blocked" })),
        )
        .await
        .unwrap();
        assert_eq!(st, StatusCode::FORBIDDEN);
    }

    // FinanceApprover succeeds with Idempotency-Key, and replay returns cached 200 without re-dispatch
    for _ in 0..2 {
        let (st, body, _) = send_json(
            &router,
            Method::POST,
            &decision_uri,
            Some(&finance_tok),
            &[("idempotency-key", "approve-key-1")],
            Some(json!({ "decision": "APPROVE", "note": "finance verified" })),
        )
        .await
        .unwrap();
        assert_eq!(st, StatusCode::OK);
        assert_eq!(body["status"], "APPROVED");
    }
    assert_eq!(ctx.workflow_dispatcher.human_decisions().len(), 1);
}

#[tokio::test]
async fn line_webhook_hmac_verification_and_event_deduplication() {
    let (ctx, router) = setup_app(true).unwrap();

    let payload = json!({
        "events": [{
            "type": "message",
            "webhookEventId": "evt-line-001",
            "replyToken": "reply-tok-001",
            "source": { "userId": "U-DEMO-CUSTOMER" },
            "message": { "type": "text", "text": "不好意思，這筆訂單還能退款嗎？" }
        }]
    });
    let raw_bytes = serde_json::to_vec(&payload).unwrap();
    let valid_sig =
        compute_line_signature(&SecretString::from(TEST_LINE_SECRET.to_owned()), &raw_bytes)
            .unwrap();

    // Missing or invalid signature -> 401
    let bad_req = Request::builder()
        .method(Method::POST)
        .uri("/webhooks/line")
        .header("content-type", "application/json")
        .header("x-line-signature", "invalid-sig")
        .body(Body::from(raw_bytes.clone()))
        .unwrap();
    let bad_resp = router.clone().oneshot(bad_req).await.unwrap();
    assert_eq!(bad_resp.status(), StatusCode::UNAUTHORIZED);

    // Valid signature -> processed: 1
    let good_req = Request::builder()
        .method(Method::POST)
        .uri("/webhooks/line")
        .header("content-type", "application/json")
        .header("x-line-signature", valid_sig.clone())
        .body(Body::from(raw_bytes.clone()))
        .unwrap();
    let good_resp = router.clone().oneshot(good_req).await.unwrap();
    assert_eq!(good_resp.status(), StatusCode::OK);
    let body_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(good_resp.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(body_json["processed"], 1);
    assert_eq!(body_json["deduplicated"], 0);

    // Duplicate webhookEventId -> deduplicated: 1, workflow dispatched only once
    let dup_req = Request::builder()
        .method(Method::POST)
        .uri("/webhooks/line")
        .header("content-type", "application/json")
        .header("x-line-signature", valid_sig)
        .body(Body::from(raw_bytes))
        .unwrap();
    let dup_resp = router.clone().oneshot(dup_req).await.unwrap();
    assert_eq!(dup_resp.status(), StatusCode::OK);
    let dup_json: Value = serde_json::from_slice(
        &axum::body::to_bytes(dup_resp.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(dup_json["processed"], 0);
    assert_eq!(dup_json["deduplicated"], 1);
    assert_eq!(ctx.workflow_dispatcher.line_messages().len(), 1);
}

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

async fn assert_get_status(router: &Router, uri: &str, expected: StatusCode) -> TestResult<()> {
    let resp = router
        .clone()
        .oneshot(Request::builder().uri(uri).body(Body::empty())?)
        .await?;
    assert_eq!(resp.status(), expected, "unexpected status for GET {uri}");
    Ok(())
}

fn assert_ops_common_hardening_and_order_ui(html: &str) {
    for id in [
        "caseDetailCard",
        "orderOpsCard",
        "recentLineUsers",
        "orderCustomerLineId",
        "createOrderSection",
        "createOrderBtn",
    ] {
        assert!(html.contains(id), "expected /ops HTML to contain '{id}'");
    }
    assert!(!html.contains("onclick="));
    assert!(!html.contains("style="));
    assert!(!html.contains("Admin123!"));
}

async fn fetch_ops_html(router: &Router) -> TestResult<String> {
    let resp = router
        .clone()
        .oneshot(Request::builder().uri("/ops").body(Body::empty())?)
        .await?;
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX).await?;
    Ok(String::from_utf8(bytes.to_vec())?)
}

#[tokio::test]
async fn audit_log_chain_verification_ops_dashboard_and_simulator_toggle() {
    let (ctx, router) = setup_app(true).unwrap();
    seed_demo_data(&ctx.users, &ctx.orders).await.unwrap();

    let (sim_status, sim_body, _) = send_json(
        &router,
        Method::POST,
        "/dev/line-simulator/send",
        None,
        &[],
        Some(json!({
            "customer_line_id": "U-DEMO-CUSTOMER",
            "text": "訂單 ORD-2026-001 我想退款"
        })),
    )
    .await
    .unwrap();
    assert_eq!(sim_status, StatusCode::OK);
    assert_eq!(sim_body["deduplicated"], false);

    let auditor_tok = login_as(&router, "auditor@example.com", "Auditor123!")
        .await
        .unwrap();
    let (verify_status, verify_body, _) = send_json(
        &router,
        Method::GET,
        "/api/v1/audit-logs/verify",
        Some(&auditor_tok),
        &[],
        None,
    )
    .await
    .unwrap();
    assert_eq!(verify_status, StatusCode::OK);
    assert_eq!(verify_body["valid"], true);
    assert!(verify_body["checked_entries"].as_u64().unwrap() >= 2);

    let (ord_st, _, _) = send_json(
        &router,
        Method::GET,
        "/api/v1/orders/ORD-2026-001",
        Some(&auditor_tok),
        &[],
        None,
    )
    .await
    .unwrap();
    assert_eq!(ord_st, StatusCode::OK);

    let (aud_elig_st, _, _) = send_json(
        &router,
        Method::POST,
        "/api/v1/orders/ORD-2026-001/eligibility",
        Some(&auditor_tok),
        &[],
        Some(json!({ "requested_minor": 3500, "currency": "TWD" })),
    )
    .await
    .unwrap();
    assert_eq!(aud_elig_st, StatusCode::FORBIDDEN);

    let dev_ops_html = fetch_ops_html(&router).await.unwrap();
    assert_ops_common_hardening_and_order_ui(&dev_ops_html);
    assert!(dev_ops_html.contains(r#"src="/ops/assets/ops.js""#));
    assert!(dev_ops_html.contains(r#"src="/ops/assets/simulator.js""#));
    assert_get_status(&router, "/ops/assets/ops.js", StatusCode::OK)
        .await
        .unwrap();
    assert_get_status(&router, "/ops/assets/simulator.js", StatusCode::OK)
        .await
        .unwrap();

    let (_prod_ctx, prod_router) = setup_app(false).unwrap();
    let prod_ops_html = fetch_ops_html(&prod_router).await.unwrap();
    assert_ops_common_hardening_and_order_ui(&prod_ops_html);
    assert!(!prod_ops_html.contains("simulator.js"));
    assert!(!prod_ops_html.contains("Reviewer123!"));
    assert_get_status(
        &prod_router,
        "/ops/assets/simulator.js",
        StatusCode::NOT_FOUND,
    )
    .await
    .unwrap();
    assert!(!prod_ops_html.contains("Local LINE Simulator"));
    assert!(!prod_ops_html.contains("/dev/line-simulator/"));

    let (prod_sim_status, _, headers) = send_json(
        &prod_router,
        Method::POST,
        "/dev/line-simulator/send",
        None,
        &[],
        Some(json!({ "customer_line_id": "U1", "text": "hi" })),
    )
    .await
    .unwrap();
    assert_eq!(prod_sim_status, StatusCode::NOT_FOUND);
    assert!(!headers.contains_key("cache-control"));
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
async fn workflow_status_endpoint_enforces_auth_rbac_and_returns_404_when_temporal_disabled() {
    let (ctx, router) = setup_app(true).unwrap();
    seed_demo_data(&ctx.users, &ctx.orders).await.unwrap();

    let support_hash =
        PasswordService::hash_password(&SecretString::from("Support123!".to_owned())).unwrap();
    ctx.users
        .create(
            "support@example.com",
            &support_hash,
            UserRole::CustomerSupport,
        )
        .await
        .unwrap();

    // Missing JWT -> 401
    let (unauth_st, _, _) = send_json(
        &router,
        Method::GET,
        "/api/v1/workflows/refund-U-DEMO-CUSTOMER-active/status",
        None,
        &[],
        None,
    )
    .await
    .unwrap();
    assert_eq!(unauth_st, StatusCode::UNAUTHORIZED);

    // CustomerSupport -> 403
    let support_tok = login_as(&router, "support@example.com", "Support123!")
        .await
        .unwrap();
    let (forbidden_st, _, _) = send_json(
        &router,
        Method::GET,
        "/api/v1/workflows/refund-U-DEMO-CUSTOMER-active/status",
        Some(&support_tok),
        &[],
        None,
    )
    .await
    .unwrap();
    assert_eq!(forbidden_st, StatusCode::FORBIDDEN);

    // RefundReviewer with RecordingWorkflowDispatcher -> 404
    let reviewer_tok = login_as(&router, "reviewer@example.com", "Reviewer123!")
        .await
        .unwrap();
    let (not_found_st, _, _) = send_json(
        &router,
        Method::GET,
        "/api/v1/workflows/refund-U-DEMO-CUSTOMER-active/status",
        Some(&reviewer_tok),
        &[],
        None,
    )
    .await
    .unwrap();
    assert_eq!(not_found_st, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn auth_login_rejects_unknown_email_and_disabled_user() {
    struct DisabledUserRepo {
        user: User,
    }

    #[async_trait]
    impl UserRepository for DisabledUserRepo {
        async fn find_by_email(&self, email: &str) -> Result<Option<User>, DomainError> {
            Ok((self.user.email == email).then(|| self.user.clone()))
        }

        async fn find_by_id(&self, id: uuid::Uuid) -> Result<Option<User>, DomainError> {
            Ok((self.user.id == id).then(|| self.user.clone()))
        }

        async fn list(&self, _limit: u64, _offset: u64) -> Result<Vec<User>, DomainError> {
            Ok(vec![self.user.clone()])
        }

        async fn create(
            &self,
            _email: &str,
            _password_hash: &str,
            _role: UserRole,
        ) -> Result<User, DomainError> {
            Err(DomainError::Conflict("read-only test repo".to_owned()))
        }

        async fn update(
            &self,
            id: uuid::Uuid,
            _patch: domain::UpdateUserCommand,
        ) -> Result<User, DomainError> {
            Err(DomainError::NotFound(format!("user {id} not found")))
        }
    }

    let (mut ctx, router) = setup_app(true).unwrap();
    seed_demo_data(&ctx.users, &ctx.orders).await.unwrap();

    // Nonexistent email -> 401
    let (unknown_st, _, _) = send_json(
        &router,
        Method::POST,
        "/api/v1/auth/login",
        None,
        &[],
        Some(json!({ "email": "nobody@example.com", "password": "Password123!" })),
    )
    .await
    .unwrap();
    assert_eq!(unknown_st, StatusCode::UNAUTHORIZED);

    // Disabled user with valid password -> 403
    let pw_hash =
        PasswordService::hash_password(&SecretString::from("Disabled123!".to_owned())).unwrap();
    let now = Utc::now();
    ctx.state.users = Arc::new(DisabledUserRepo {
        user: User {
            id: uuid::Uuid::new_v4(),
            email: "disabled@example.com".to_owned(),
            password_hash: pw_hash,
            role: UserRole::RefundReviewer,
            is_active: false,
            created_at: now,
            updated_at: now,
        },
    });
    let disabled_router = build_router(ctx.state);

    let (disabled_st, disabled_body, _) = send_json(
        &disabled_router,
        Method::POST,
        "/api/v1/auth/login",
        None,
        &[],
        Some(json!({ "email": "disabled@example.com", "password": "Disabled123!" })),
    )
    .await
    .unwrap();
    assert_eq!(disabled_st, StatusCode::FORBIDDEN);
    assert_eq!(disabled_body["error"]["code"], "FORBIDDEN");
}

#[tokio::test]
async fn orders_eligibility_endpoint_evaluates_and_validates_inputs() {
    let (ctx, router) = setup_app(true).unwrap();
    seed_demo_data(&ctx.users, &ctx.orders).await.unwrap();

    let reviewer_tok = login_as(&router, "reviewer@example.com", "Reviewer123!")
        .await
        .unwrap();

    let (st_auto, body_auto, _) = send_json(
        &router,
        Method::POST,
        "/api/v1/orders/ORD-2026-002/eligibility",
        Some(&reviewer_tok),
        &[],
        Some(json!({ "requested_minor": 1200, "currency": "TWD" })),
    )
    .await
    .unwrap();
    assert_eq!(st_auto, StatusCode::OK);
    assert_eq!(body_auto["decision"], "AUTO_APPROVE");

    let (st_zero, body_zero, _) = send_json(
        &router,
        Method::POST,
        "/api/v1/orders/ORD-2026-002/eligibility",
        Some(&reviewer_tok),
        &[],
        Some(json!({ "requested_minor": 0, "currency": "TWD" })),
    )
    .await
    .unwrap();
    assert_eq!(st_zero, StatusCode::OK);
    assert_eq!(body_zero["decision"], "INELIGIBLE");
    assert_eq!(body_zero["ineligibility_code"], "INVALID_AMOUNT");

    let (st_neg, _, _) = send_json(
        &router,
        Method::POST,
        "/api/v1/orders/ORD-2026-002/eligibility",
        Some(&reviewer_tok),
        &[],
        Some(json!({ "requested_minor": -10, "currency": "TWD" })),
    )
    .await
    .unwrap();
    assert_eq!(st_neg, StatusCode::BAD_REQUEST);

    let (st_cur, _, _) = send_json(
        &router,
        Method::POST,
        "/api/v1/orders/ORD-2026-002/eligibility",
        Some(&reviewer_tok),
        &[],
        Some(json!({ "requested_minor": 100, "currency": "EUR" })),
    )
    .await
    .unwrap();
    assert_eq!(st_cur, StatusCode::BAD_REQUEST);

    let (st_rev, body_rev, _) = send_json(
        &router,
        Method::POST,
        "/api/v1/orders/ORD-2026-001/eligibility",
        Some(&reviewer_tok),
        &[],
        Some(json!({ "requested_minor": 3500, "currency": "TWD" })),
    )
    .await
    .unwrap();
    assert_eq!(st_rev, StatusCode::OK);
    assert_eq!(body_rev["decision"], "NEEDS_HUMAN_REVIEW");
    assert_eq!(body_rev["required_role"], "REFUND_REVIEWER");

    let (st_ord_404, _, _) = send_json(
        &router,
        Method::POST,
        "/api/v1/orders/ORD-UNKNOWN/eligibility",
        Some(&reviewer_tok),
        &[],
        Some(json!({ "requested_minor": 100, "currency": "TWD" })),
    )
    .await
    .unwrap();
    assert_eq!(st_ord_404, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn cases_and_audit_filter_endpoints_return_expected_results() {
    let (ctx, router) = setup_app(true).unwrap();
    seed_demo_data(&ctx.users, &ctx.orders).await.unwrap();

    let reviewer_tok = login_as(&router, "reviewer@example.com", "Reviewer123!")
        .await
        .unwrap();
    let auditor_tok = login_as(&router, "auditor@example.com", "Auditor123!")
        .await
        .unwrap();

    let case = create_test_refund_case(&ctx, "CASE-GET-1", "wf-get-1", None, 1_200)
        .await
        .unwrap();
    let (st_case, body_case, _) = send_json(
        &router,
        Method::GET,
        &format!("/api/v1/cases/{}", case.id),
        Some(&reviewer_tok),
        &[],
        None,
    )
    .await
    .unwrap();
    assert_eq!(st_case, StatusCode::OK);
    assert_eq!(body_case["case_no"], "CASE-GET-1");

    let (st_case_404, _, _) = send_json(
        &router,
        Method::GET,
        &format!("/api/v1/cases/{}", uuid::Uuid::new_v4()),
        Some(&reviewer_tok),
        &[],
        None,
    )
    .await
    .unwrap();
    assert_eq!(st_case_404, StatusCode::NOT_FOUND);

    let (st_sim, _, _) = send_json(
        &router,
        Method::POST,
        "/dev/line-simulator/send",
        None,
        &[],
        Some(json!({
            "customer_line_id": "U-DEMO-CUSTOMER",
            "text": "想詢問退款",
            "event_id": "evt-audit-filter-1"
        })),
    )
    .await
    .unwrap();
    assert_eq!(st_sim, StatusCode::OK);

    let (st_audit, body_audit, _) = send_json(
        &router,
        Method::GET,
        "/api/v1/audit-logs?entity_type=line_event&entity_id=evt-audit-filter-1",
        Some(&auditor_tok),
        &[],
        None,
    )
    .await
    .unwrap();
    assert_eq!(st_audit, StatusCode::OK);
    let entries = body_audit.as_array().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["entity_type"], "line_event");
    assert_eq!(entries[0]["entity_id"], "evt-audit-filter-1");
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
async fn line_webhook_skips_non_text_events_and_rejects_malformed_json() {
    let (_ctx, router) = setup_app(true).unwrap();

    let non_text_payload = json!({
        "events": [
            {
                "type": "follow",
                "webhookEventId": "evt-follow-1",
                "source": { "userId": "U1" }
            },
            {
                "type": "message",
                "webhookEventId": "evt-image-1",
                "source": { "userId": "U1" },
                "message": { "type": "image" }
            }
        ]
    });
    let non_text_bytes = serde_json::to_vec(&non_text_payload).unwrap();
    let (non_text_st, non_text_json) = send_signed_line_webhook(&router, &non_text_bytes)
        .await
        .unwrap();
    assert_eq!(non_text_st, StatusCode::OK);
    assert_eq!(non_text_json["processed"], 0);
    assert_eq!(non_text_json["deduplicated"], 0);

    let (bad_json_st, _) = send_signed_line_webhook(&router, b"{not valid json")
        .await
        .unwrap();
    assert_eq!(bad_json_st, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn line_webhook_records_follow_event_idempotently_without_dispatching_workflow() {
    let (ctx, router) = setup_app(false).unwrap();
    seed_demo_data(&ctx.users, &ctx.orders).await.unwrap();

    let follow_payload = json!({
        "events": [{
            "type": "follow",
            "webhookEventId": "evt-follow-discover-1",
            "source": { "userId": "U-NEW-FOLLOWER" }
        }]
    });
    let raw_bytes = serde_json::to_vec(&follow_payload).unwrap();

    for _ in 0..2 {
        let (status, body) = send_signed_line_webhook(&router, &raw_bytes).await.unwrap();
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["processed"], 0);
        assert_eq!(body["deduplicated"], 0);
    }

    assert_eq!(
        ctx.workflow_dispatcher.line_messages(),
        [] as [api::workflow_port::DispatchedLineMessage; 0]
    );

    let admin_tok = login_as(&router, "admin@example.com", "Admin123!")
        .await
        .unwrap();
    let (audit_st, audit_body, _) = send_json(
        &router,
        Method::GET,
        "/api/v1/audit-logs?entity_type=line_event&entity_id=evt-follow-discover-1",
        Some(&admin_tok),
        &[],
        None,
    )
    .await
    .unwrap();
    assert_eq!(audit_st, StatusCode::OK);
    let entries = audit_body.as_array().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["action"], "LINE_USER_FOLLOWED");
    assert_eq!(entries[0]["actor_type"], "CUSTOMER");
    assert_eq!(entries[0]["actor_id"], "U-NEW-FOLLOWER");
}

#[tokio::test]
async fn orders_create_enforces_rbac_validation_and_conflicts() {
    let (ctx, router) = setup_app(false).unwrap();
    seed_demo_data(&ctx.users, &ctx.orders).await.unwrap();

    let admin_tok = login_as(&router, "admin@example.com", "Admin123!")
        .await
        .unwrap();
    let reviewer_tok = login_as(&router, "reviewer@example.com", "Reviewer123!")
        .await
        .unwrap();

    // Reviewer cannot create orders (403 Forbidden)
    let (forbidden_st, _, _) = send_json(
        &router,
        Method::POST,
        "/api/v1/orders",
        Some(&reviewer_tok),
        &[],
        Some(json!({
            "order_no": "ORD-NEW-001",
            "customer_line_id": "U-NEW-CUST",
            "amount_minor": 2500,
            "currency": "TWD"
        })),
    )
    .await
    .unwrap();
    assert_eq!(forbidden_st, StatusCode::FORBIDDEN);

    // Validation errors return 400 Bad Request
    for bad_payload in [
        json!({"order_no": "ORD-BAD-1", "customer_line_id": "U-NEW", "amount_minor": 0, "currency": "TWD"}),
        json!({"order_no": "ORD-BAD-2", "customer_line_id": "U-NEW", "amount_minor": 1000, "currency": "TWD", "status": "UNKNOWN"}),
        json!({"order_no": "ORD-BAD-3", "customer_line_id": "U-NEW", "amount_minor": 1000, "currency": "TWD", "status": "REFUNDED"}),
        json!({"order_no": "   ", "customer_line_id": "U-NEW", "amount_minor": 1000, "currency": "TWD"}),
    ] {
        let (bad_st, _, _) = send_json(
            &router,
            Method::POST,
            "/api/v1/orders",
            Some(&admin_tok),
            &[],
            Some(bad_payload),
        )
        .await
        .unwrap();
        assert_eq!(bad_st, StatusCode::BAD_REQUEST);
    }

    // Admin creates a new order (201 Created)
    let (created_st, created_body, _) = send_json(
        &router,
        Method::POST,
        "/api/v1/orders",
        Some(&admin_tok),
        &[],
        Some(json!({
            "order_no": "ORD-NEW-001",
            "customer_line_id": "U-NEW-CUST",
            "amount_minor": 2500,
            "currency": "TWD",
            "status": "SHIPPING"
        })),
    )
    .await
    .unwrap();
    assert_eq!(created_st, StatusCode::CREATED);
    assert_eq!(created_body["order_no"], "ORD-NEW-001");
    assert_eq!(created_body["customer_line_id"], "U-NEW-CUST");
    assert_eq!(created_body["amount_minor"], 2500);
    assert_eq!(created_body["remaining_refundable_minor"], 2500);
    assert_eq!(created_body["status"], "SHIPPING");

    // Duplicate order_no returns 409 Conflict
    let (dup_st, _, _) = send_json(
        &router,
        Method::POST,
        "/api/v1/orders",
        Some(&admin_tok),
        &[],
        Some(json!({
            "order_no": "ORD-NEW-001",
            "customer_line_id": "U-NEW-CUST",
            "amount_minor": 2500,
            "currency": "TWD"
        })),
    )
    .await
    .unwrap();
    assert_eq!(dup_st, StatusCode::CONFLICT);
}

#[tokio::test]
async fn orders_list_returns_customer_orders_and_validates_query() {
    let (ctx, router) = setup_app(false).unwrap();
    seed_demo_data(&ctx.users, &ctx.orders).await.unwrap();

    let reviewer_tok = login_as(&router, "reviewer@example.com", "Reviewer123!")
        .await
        .unwrap();

    let (list_st, list_body, _) = send_json(
        &router,
        Method::GET,
        "/api/v1/orders?customer_line_id=U-DEMO-CUSTOMER",
        Some(&reviewer_tok),
        &[],
        None,
    )
    .await
    .unwrap();
    assert_eq!(list_st, StatusCode::OK);
    let list_arr = list_body.as_array().unwrap();
    assert_eq!(list_arr.len(), 3);

    let (empty_q_st, _, _) = send_json(
        &router,
        Method::GET,
        "/api/v1/orders?customer_line_id=%20",
        Some(&reviewer_tok),
        &[],
        None,
    )
    .await
    .unwrap();
    assert_eq!(empty_q_st, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn openapi_hides_simulator_when_disabled_and_audit_rejects_partial_filter() {
    let (ctx, router) = setup_app(false).unwrap();
    seed_demo_data(&ctx.users, &ctx.orders).await.unwrap();

    let auditor_tok = login_as(&router, "auditor@example.com", "Auditor123!")
        .await
        .unwrap();

    // OpenAPI in non-simulator mode omits /dev/line-simulator/send.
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
    assert!(spec_body["paths"].get("/dev/line-simulator/send").is_none());
    assert!(
        spec_body["paths"]
            .get("/dev/line-simulator/send-image")
            .is_none()
    );

    // Partial audit filter is rejected with 400 Bad Request.
    let (partial_st, _, _) = send_json(
        &router,
        Method::GET,
        "/api/v1/audit-logs?entity_type=order",
        Some(&auditor_tok),
        &[],
        None,
    )
    .await
    .unwrap();
    assert_eq!(partial_st, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn approvals_idempotency_is_isolated_by_actor() {
    let (ctx, router) = setup_app(false).unwrap();
    seed_demo_data(&ctx.users, &ctx.orders).await.unwrap();

    let finance_tok = login_as(&router, "finance@example.com", "Finance123!")
        .await
        .unwrap();
    let reviewer_tok = login_as(&router, "reviewer@example.com", "Reviewer123!")
        .await
        .unwrap();

    let first_case =
        create_test_refund_case(&ctx, "CASE-IDEM-ACTOR", "wf-idem-actor", None, 25_000)
            .await
            .unwrap();
    let first_task = ctx
        .approvals
        .create(
            first_case.id,
            UserRole::FinanceApprover,
            Utc::now() + chrono::Duration::hours(1),
        )
        .await
        .unwrap();

    let (approved_status, _, _) = send_json(
        &router,
        Method::POST,
        &format!("/api/v1/approvals/{}/decision", first_task.id),
        Some(&finance_tok),
        &[("idempotency-key", "shared-k")],
        Some(json!({ "decision": "APPROVE", "note": "ok" })),
    )
    .await
    .unwrap();
    assert_eq!(approved_status, StatusCode::OK);

    // Reviewer replaying the same Idempotency-Key must NOT get FinanceApprover's cached 200 OK.
    let (conflict_status, _, _) = send_json(
        &router,
        Method::POST,
        &format!("/api/v1/approvals/{}/decision", first_task.id),
        Some(&reviewer_tok),
        &[("idempotency-key", "shared-k")],
        Some(json!({ "decision": "APPROVE", "note": "ok" })),
    )
    .await
    .unwrap();
    assert_eq!(conflict_status, StatusCode::CONFLICT);

    // On a pending FinanceApprover task, Reviewer is rejected (403), then FinanceApprover succeeds (200).
    let second_case =
        create_test_refund_case(&ctx, "CASE-IDEM-ACTOR-2", "wf-idem-actor-2", None, 25_000)
            .await
            .unwrap();
    let second_task = ctx
        .approvals
        .create(
            second_case.id,
            UserRole::FinanceApprover,
            Utc::now() + chrono::Duration::hours(1),
        )
        .await
        .unwrap();

    let (forbidden_status, _, _) = send_json(
        &router,
        Method::POST,
        &format!("/api/v1/approvals/{}/decision", second_task.id),
        Some(&reviewer_tok),
        &[("idempotency-key", "shared-k-2")],
        Some(json!({ "decision": "APPROVE", "note": "ok" })),
    )
    .await
    .unwrap();
    assert_eq!(forbidden_status, StatusCode::FORBIDDEN);

    let (second_approved_status, _, _) = send_json(
        &router,
        Method::POST,
        &format!("/api/v1/approvals/{}/decision", second_task.id),
        Some(&finance_tok),
        &[("idempotency-key", "shared-k-2")],
        Some(json!({ "decision": "APPROVE", "note": "ok" })),
    )
    .await
    .unwrap();
    assert_eq!(second_approved_status, StatusCode::OK);
}

#[tokio::test]
async fn operational_endpoints_can_be_disabled_in_production() {
    let mut ctx = AppState::in_memory_for_test(TEST_JWT_SECRET, TEST_LINE_SECRET, false).unwrap();
    ctx.state.operational_endpoints = infrastructure::OperationalEndpointsConfig::all_disabled();
    let router = build_router(ctx.state);

    for disabled_uri in ["/swagger-ui", "/api-docs/openapi.json", "/metrics", "/ops"] {
        let resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri(disabled_uri)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::NOT_FOUND,
            "expected 404 for disabled endpoint {disabled_uri}"
        );
    }

    for enabled_uri in ["/healthz", "/readyz"] {
        let resp = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri(enabled_uri)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "expected 200 for enabled probe {enabled_uri}"
        );
    }
}

#[tokio::test]
async fn readyz_returns_503_when_workflow_engine_unhealthy() {
    let (ctx, router) = setup_app(false).unwrap();

    ctx.workflow_dispatcher
        .set_health_error(Some("temporal unreachable".to_owned()));
    let unhealthy = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/readyz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unhealthy.status(), StatusCode::SERVICE_UNAVAILABLE);

    ctx.workflow_dispatcher.set_health_error(None);
    let healthy = router
        .oneshot(
            Request::builder()
                .uri("/readyz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(healthy.status(), StatusCode::OK);
}

#[tokio::test]
async fn login_rate_limiter_isolates_by_ip_and_blocks_stuffing() {
    let mut ctx = AppState::in_memory_for_test(TEST_JWT_SECRET, TEST_LINE_SECRET, false).unwrap();
    ctx.state.login_rate_limiter =
        api::middleware::LoginRateLimiter::new(2, std::time::Duration::from_secs(60));
    ctx.state.trusted_proxy_cidrs =
        vec![infrastructure::TrustedProxyCidr::parse("10.0.0.0/8").unwrap()];
    seed_demo_data(&ctx.users, &ctx.orders).await.unwrap();
    let router = build_router(ctx.state).layer(axum::Extension(axum::extract::ConnectInfo(
        std::net::SocketAddr::from(([10, 0, 0, 1], 443)),
    )));

    for attempt in 0..2 {
        let (st, _, _) = send_json(
            &router,
            Method::POST,
            "/api/v1/auth/login",
            None,
            &[("x-forwarded-for", "203.0.113.10")],
            Some(json!({ "email": "reviewer@example.com", "password": "wrong-password" })),
        )
        .await
        .unwrap();
        assert_eq!(
            st,
            StatusCode::UNAUTHORIZED,
            "attempt {attempt} should return 401"
        );
    }

    let (limited_st, _, _) = send_json(
        &router,
        Method::POST,
        "/api/v1/auth/login",
        None,
        &[("x-forwarded-for", "203.0.113.10")],
        Some(json!({ "email": "reviewer@example.com", "password": "wrong-password" })),
    )
    .await
    .unwrap();
    assert_eq!(limited_st, StatusCode::TOO_MANY_REQUESTS);

    // Prepending a spoofed leftmost X-Forwarded-For IP must still hit the 203.0.113.10 bucket.
    let (spoofed_st, _, _) = send_json(
        &router,
        Method::POST,
        "/api/v1/auth/login",
        None,
        &[("x-forwarded-for", "198.51.100.99, 203.0.113.10")],
        Some(json!({ "email": "reviewer@example.com", "password": "wrong-password" })),
    )
    .await
    .unwrap();
    assert_eq!(spoofed_st, StatusCode::TOO_MANY_REQUESTS);

    // Same account from a different IP must not be locked out.
    let (other_ip_st, _, _) = send_json(
        &router,
        Method::POST,
        "/api/v1/auth/login",
        None,
        &[("x-forwarded-for", "203.0.113.11")],
        Some(json!({ "email": "reviewer@example.com", "password": "Reviewer123!" })),
    )
    .await
    .unwrap();
    assert_eq!(other_ip_st, StatusCode::OK);
}

async fn send_sim_message(
    router: &Router,
    text: &str,
    event_id: &str,
) -> TestResult<(StatusCode, Value)> {
    let (st, body, _) = send_json(
        router,
        Method::POST,
        "/dev/line-simulator/send",
        None,
        &[],
        Some(json!({
            "customer_line_id": "U-DEMO-CUSTOMER",
            "text": text,
            "event_id": event_id
        })),
    )
    .await?;
    Ok((st, body))
}

#[tokio::test]
async fn line_webhook_routes_concurrent_orders_and_replays_exact_workflow_id() {
    let (ctx, router) = setup_app(true).unwrap();
    seed_demo_data(&ctx.users, &ctx.orders).await.unwrap();

    // 1. Order-scoped message routes to dedicated workflow for ORD-2026-001.
    let (st1, body1) = send_sim_message(
        &router,
        "我想申請訂單 ORD-2026-001 退款，商品破損",
        "evt-ord1-001",
    )
    .await
    .unwrap();
    assert_eq!(st1, StatusCode::OK);
    assert_eq!(body1["workflow_id"], "refund-U-DEMO-CUSTOMER-ORD-2026-001");
    assert_eq!(body1["deduplicated"], false);

    // 2. Replaying the same event_id returns cached order-scoped workflow_id, not "active".
    let (st_dup, body_dup) = send_sim_message(
        &router,
        "我想申請訂單 ORD-2026-001 退款，商品破損",
        "evt-ord1-001",
    )
    .await
    .unwrap();
    assert_eq!(st_dup, StatusCode::OK);
    assert_eq!(
        body_dup["workflow_id"],
        "refund-U-DEMO-CUSTOMER-ORD-2026-001"
    );
    assert_eq!(body_dup["deduplicated"], true);

    // 3. While ORD-2026-001 awaits human approval, ORD-2026-002 starts concurrently on its own workflow.
    let ord1 = ctx
        .orders
        .find_by_order_no("ORD-2026-001")
        .await
        .unwrap()
        .unwrap();
    let ord2 = ctx
        .orders
        .find_by_order_no("ORD-2026-002")
        .await
        .unwrap()
        .unwrap();
    for (case_no, wf, order_id, status) in [
        (
            "CASE-CONC-1",
            "refund-U-DEMO-CUSTOMER-ORD-2026-001",
            ord1.id,
            RefundCaseStatus::PendingHumanApproval,
        ),
        (
            "CASE-CONC-2",
            "refund-U-DEMO-CUSTOMER-ORD-2026-002",
            ord2.id,
            RefundCaseStatus::WaitingCustomerInfo,
        ),
    ] {
        ctx.cases
            .create(CreateRefundCase {
                case_no: case_no.to_owned(),
                order_id: Some(order_id),
                workflow_id: wf.to_owned(),
                customer_line_id: "U-DEMO-CUSTOMER".to_owned(),
                requested_amount: Some(ord1.amount),
                reason: Some("damaged".to_owned()),
                status,
                risk_level: RiskLevel::High,
                initiator_user_id: None,
            })
            .await
            .unwrap();
    }

    let (st2, body2) = send_sim_message(&router, "另外 ORD-2026-002 也想辦理退貨", "evt-ord2-001")
        .await
        .unwrap();
    assert_eq!(st2, StatusCode::OK);
    assert_eq!(body2["workflow_id"], "refund-U-DEMO-CUSTOMER-ORD-2026-002");
    assert_eq!(body2["deduplicated"], false);

    // 4. Follow-up message without order number routes to the case awaiting customer info.
    let (st_followup, body_followup) =
        send_sim_message(&router, "外包裝破損，這是補充說明", "evt-ord2-followup")
            .await
            .unwrap();
    assert_eq!(st_followup, StatusCode::OK);
    assert_eq!(
        body_followup["workflow_id"],
        "refund-U-DEMO-CUSTOMER-ORD-2026-002"
    );
    assert_eq!(body_followup["deduplicated"], false);
}

#[tokio::test]
async fn line_image_evidence_webhook_stores_validates_and_serves_to_reviewers() {
    let (ctx, router) = setup_app(true).unwrap();
    seed_demo_data(&ctx.users, &ctx.orders).await.unwrap();
    let ord2 = ctx
        .orders
        .find_by_order_no("ORD-2026-002")
        .await
        .unwrap()
        .unwrap();
    let target_wf = "refund-U-DEMO-CUSTOMER-ORD-2026-002";
    let case = ctx
        .cases
        .create(CreateRefundCase {
            case_no: "CASE-IMG-1".to_owned(),
            order_id: Some(ord2.id),
            workflow_id: target_wf.to_owned(),
            customer_line_id: "U-DEMO-CUSTOMER".to_owned(),
            requested_amount: Some(ord2.amount),
            reason: Some("damaged".to_owned()),
            status: RefundCaseStatus::WaitingCustomerInfo,
            risk_level: RiskLevel::High,
            initiator_user_id: None,
        })
        .await
        .unwrap();

    let png_bytes = b"\x89PNG\r\n\x1A\n\x00\x00\x00\rIHDR\x00\x00\x00\x01".to_vec();
    let expected_sha = infrastructure::sha256_hex(&png_bytes);
    ctx.line_content_fetcher
        .insert_content("msg-img-001", "image/png", png_bytes.clone());

    let img_payload =
        image_webhook_bytes("evt-img-valid-001", "msg-img-001", Some("reply-img-001")).unwrap();
    let (st, res) = send_signed_line_webhook(&router, &img_payload)
        .await
        .unwrap();
    assert_eq!(st, StatusCode::OK);
    assert_eq!(res["processed"], 1);
    assert_eq!(res["workflow_ids"][0], target_wf);

    let (dup_st, dup_res) = send_signed_line_webhook(&router, &img_payload)
        .await
        .unwrap();
    assert_eq!(dup_st, StatusCode::OK);
    assert_eq!(dup_res["deduplicated"], 1);

    let dispatched = ctx.workflow_dispatcher.line_messages();
    assert_eq!(dispatched.len(), 1);
    assert_eq!(dispatched[0].workflow_id, target_wf);
    assert!(dispatched[0].text.contains("[顧客已上傳佐證圖片]"));

    let reviewer_tok = login_as(&router, "reviewer@example.com", "Reviewer123!")
        .await
        .unwrap();
    let (list_st, list_body, _) = send_json(
        &router,
        Method::GET,
        &format!("/api/v1/cases/{}/attachments", case.id),
        Some(&reviewer_tok),
        &[],
        None,
    )
    .await
    .unwrap();
    assert_eq!(list_st, StatusCode::OK);
    let items = list_body.as_array().unwrap();
    assert_eq!(items.len(), 1);
    let att_id = items[0]["id"].as_str().unwrap();
    assert_eq!(items[0]["content_type"], "image/png");
    assert_eq!(items[0]["sha256"], expected_sha);

    assert_attachment_content_auth_and_bytes(&router, att_id, &reviewer_tok, &png_bytes)
        .await
        .unwrap();

    // Spoofed HTML bytes declared as image/png are rejected with 400 and never persisted.
    ctx.line_content_fetcher.insert_content(
        "msg-img-bad",
        "image/png",
        b"<html><script>alert(1)</script></html>".to_vec(),
    );
    let bad_payload = image_webhook_bytes("evt-img-bad-001", "msg-img-bad", None).unwrap();
    let (bad_st, _) = send_signed_line_webhook(&router, &bad_payload)
        .await
        .unwrap();
    assert_eq!(bad_st, StatusCode::BAD_REQUEST);
    assert!(
        ctx.attachments
            .find_by_line_message_id("msg-img-bad")
            .await
            .unwrap()
            .is_none()
    );
}

fn image_webhook_bytes(
    event_id: &str,
    message_id: &str,
    reply_token: Option<&str>,
) -> TestResult<Vec<u8>> {
    let mut event = json!({
        "type": "message",
        "webhookEventId": event_id,
        "source": { "userId": "U-DEMO-CUSTOMER" },
        "message": { "type": "image", "id": message_id }
    });
    if let Some(tok) = reply_token {
        event["replyToken"] = Value::String(tok.to_owned());
    }
    Ok(serde_json::to_vec(&json!({ "events": [event] }))?)
}

async fn assert_attachment_content_auth_and_bytes(
    router: &Router,
    att_id: &str,
    reviewer_tok: &str,
    expected_bytes: &[u8],
) -> TestResult {
    let uri = format!("/api/v1/attachments/{att_id}/content");
    let unauth_resp = router
        .clone()
        .oneshot(Request::builder().uri(&uri).body(Body::empty())?)
        .await?;
    assert_eq!(unauth_resp.status(), StatusCode::UNAUTHORIZED);

    let content_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .uri(&uri)
                .header("authorization", format!("Bearer {reviewer_tok}"))
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(content_resp.status(), StatusCode::OK);
    assert_eq!(
        content_resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok()),
        Some("image/png")
    );
    let fetched = axum::body::to_bytes(content_resp.into_body(), usize::MAX).await?;
    assert_eq!(fetched.as_ref(), expected_bytes);
    Ok(())
}

async fn seed_terminal_case_with_attachment(
    ctx: &InMemoryTestContext,
    workflow_id: &str,
) -> TestResult<domain::CaseAttachment> {
    use domain::CreateCaseAttachment;

    let case_old = ctx
        .cases
        .create(CreateRefundCase {
            case_no: "CASE-ISO-OLD".to_owned(),
            order_id: None,
            workflow_id: workflow_id.to_owned(),
            customer_line_id: "U-DEMO-CUSTOMER".to_owned(),
            requested_amount: None,
            reason: Some("old".to_owned()),
            status: RefundCaseStatus::Refunded,
            risk_level: RiskLevel::Low,
            initiator_user_id: None,
        })
        .await?;
    let old_att = ctx
        .attachments
        .create(CreateCaseAttachment {
            case_id: Some(case_old.id),
            workflow_id: workflow_id.to_owned(),
            customer_line_id: "U-DEMO-CUSTOMER".to_owned(),
            line_message_id: "msg-old-001".to_owned(),
            content_type: "image/png".to_owned(),
            size_bytes: 16,
            sha256: "oldsha".to_owned(),
            storage_key: "evidence/U-DEMO-CUSTOMER/old.png".to_owned(),
        })
        .await?;
    Ok(old_att)
}

#[tokio::test]
async fn line_simulator_image_endpoint_and_case_attachment_isolation() {
    use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};

    let (ctx, router) = setup_app(true).unwrap();
    seed_demo_data(&ctx.users, &ctx.orders).await.unwrap();
    let active_wf = "refund-U-DEMO-CUSTOMER-active";

    // Invalid base64 is rejected with 400.
    let (bad_st, _, _) = send_json(
        &router,
        Method::POST,
        "/dev/line-simulator/send-image",
        None,
        &[],
        Some(json!({
            "customer_line_id": "U-DEMO-CUSTOMER",
            "content_type": "image/png",
            "content_base64": "!!!not-base64!!!"
        })),
    )
    .await
    .unwrap();
    assert_eq!(bad_st, StatusCode::BAD_REQUEST);

    // Terminal case on the default workflow must NOT capture newly uploaded images.
    let old_att = seed_terminal_case_with_attachment(&ctx, active_wf)
        .await
        .unwrap();

    let png_b64 = BASE64_STANDARD.encode(b"\x89PNG\r\n\x1A\n\x00\x00\x00\rIHDR\x00\x00\x00\x01");
    let sim_body = json!({
        "customer_line_id": "U-DEMO-CUSTOMER",
        "content_type": "image/png",
        "content_base64": png_b64,
        "event_id": "evt-sim-img-1",
        "message_id": "msg-sim-img-1"
    });
    let (ok_st, ok_body, _) = send_json(
        &router,
        Method::POST,
        "/dev/line-simulator/send-image",
        None,
        &[],
        Some(sim_body.clone()),
    )
    .await
    .unwrap();
    assert_eq!(ok_st, StatusCode::OK);
    assert_eq!(ok_body["deduplicated"], false);
    let new_att_id = ok_body["attachment_id"].as_str().unwrap();

    let (dup_st, dup_body, _) = send_json(
        &router,
        Method::POST,
        "/dev/line-simulator/send-image",
        None,
        &[],
        Some(sim_body),
    )
    .await
    .unwrap();
    assert_eq!(dup_st, StatusCode::OK);
    assert_eq!(dup_body["deduplicated"], true);
    assert_eq!(dup_body["attachment_id"], new_att_id);

    let stored_new = ctx
        .attachments
        .find_by_line_message_id("msg-sim-img-1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored_new.case_id, None);

    let case_new = ctx
        .cases
        .create(CreateRefundCase {
            case_no: "CASE-ISO-NEW".to_owned(),
            order_id: None,
            workflow_id: active_wf.to_owned(),
            customer_line_id: "U-DEMO-CUSTOMER".to_owned(),
            requested_amount: None,
            reason: Some("new".to_owned()),
            status: RefundCaseStatus::PendingHumanApproval,
            risk_level: RiskLevel::Medium,
            initiator_user_id: None,
        })
        .await
        .unwrap();
    let reviewer_tok = login_as(&router, "reviewer@example.com", "Reviewer123!")
        .await
        .unwrap();
    let (list_st, list_body, _) = send_json(
        &router,
        Method::GET,
        &format!("/api/v1/cases/{}/attachments", case_new.id),
        Some(&reviewer_tok),
        &[],
        None,
    )
    .await
    .unwrap();
    assert_eq!(list_st, StatusCode::OK);
    let ids: Vec<&str> = list_body
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|item| item["id"].as_str())
        .collect();
    assert_eq!(ids, vec![new_att_id]);
    assert!(!ids.contains(&old_att.id.to_string().as_str()));
}

#[tokio::test]
async fn line_image_webhook_dispatches_async_when_supported_by_workflow_engine() {
    let (ctx, router) = setup_app(true).unwrap();
    ctx.workflow_dispatcher.set_async_image_ingestion(true);
    // Intentionally do NOT register content in line_content_fetcher:
    // webhook must dispatch message_id asynchronously without downloading media inline.
    let img_payload = image_webhook_bytes(
        "evt-img-async-001",
        "msg-img-async-001",
        Some("reply-async"),
    )
    .unwrap();
    let (st, res) = send_signed_line_webhook(&router, &img_payload)
        .await
        .unwrap();
    assert_eq!(st, StatusCode::OK);
    assert_eq!(res["processed"], 1);

    let dispatched = ctx.workflow_dispatcher.line_messages();
    assert_eq!(dispatched.len(), 1);
    assert_eq!(
        dispatched[0].image_message_id.as_deref(),
        Some("msg-img-async-001")
    );
    assert_eq!(dispatched[0].reply_token.as_deref(), Some("reply-async"));
    assert!(
        ctx.attachments
            .find_by_line_message_id("msg-img-async-001")
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn simulator_image_route_allows_large_png_while_text_route_keeps_256k_limit() {
    use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};

    let (_ctx, router) = setup_app(true).unwrap();
    let mut large_png = b"\x89PNG\r\n\x1A\n\x00\x00\x00\rIHDR\x00\x00\x00\x01".to_vec();
    large_png.resize(300 * 1024, 0u8);
    let large_b64 = BASE64_STANDARD.encode(&large_png);

    let (img_st, img_body, _) = send_json(
        &router,
        Method::POST,
        "/dev/line-simulator/send-image",
        None,
        &[],
        Some(json!({
            "customer_line_id": "U-DEMO-CUSTOMER",
            "content_type": "image/png",
            "content_base64": large_b64,
            "event_id": "evt-sim-large-img-1",
            "message_id": "msg-sim-large-img-1"
        })),
    )
    .await
    .unwrap();
    assert_eq!(img_st, StatusCode::OK);
    assert!(img_body["attachment_id"].as_str().is_some());

    let oversized_text = "x".repeat(300 * 1024);
    let (txt_st, _, _) = send_json(
        &router,
        Method::POST,
        "/dev/line-simulator/send",
        None,
        &[],
        Some(json!({
            "customer_line_id": "U-DEMO-CUSTOMER",
            "text": oversized_text,
            "event_id": "evt-sim-large-txt-1"
        })),
    )
    .await
    .unwrap();
    assert_eq!(txt_st, StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn approvals_list_includes_case_context_and_attachment_count() {
    let (ctx, router) = setup_app(true).unwrap();
    seed_demo_data(&ctx.users, &ctx.orders).await.unwrap();

    let ord = ctx
        .orders
        .find_by_order_no("ORD-2026-001")
        .await
        .unwrap()
        .unwrap();
    let case = ctx
        .cases
        .create(CreateRefundCase {
            case_no: "CASE-CTX-001".to_owned(),
            order_id: Some(ord.id),
            workflow_id: "wf-ctx-001".to_owned(),
            customer_line_id: "U-CTX-CUSTOMER".to_owned(),
            requested_amount: Some(Money::new(3_500, Currency::Twd).unwrap()),
            reason: Some("外包裝破損".to_owned()),
            status: RefundCaseStatus::PendingHumanApproval,
            risk_level: RiskLevel::High,
            initiator_user_id: None,
        })
        .await
        .unwrap();
    ctx.approvals
        .create(
            case.id,
            UserRole::RefundReviewer,
            Utc::now() + Duration::hours(4),
        )
        .await
        .unwrap();
    ctx.attachments
        .create(domain::CreateCaseAttachment {
            case_id: Some(case.id),
            workflow_id: case.workflow_id.clone(),
            customer_line_id: case.customer_line_id.clone(),
            line_message_id: "msg-ctx-img-1".to_owned(),
            content_type: "image/png".to_owned(),
            size_bytes: 1234,
            sha256: "abc123".to_owned(),
            storage_key: "evidence/U-CTX-CUSTOMER/ctx.png".to_owned(),
        })
        .await
        .unwrap();

    let reviewer_tok = login_as(&router, "reviewer@example.com", "Reviewer123!")
        .await
        .unwrap();
    let (st, body, _) = send_json(
        &router,
        Method::GET,
        "/api/v1/approvals",
        Some(&reviewer_tok),
        &[],
        None,
    )
    .await
    .unwrap();
    assert_eq!(st, StatusCode::OK);
    let items = body.as_array().unwrap();
    assert_eq!(items.len(), 1);
    let item = &items[0];
    assert_eq!(item["case_no"], "CASE-CTX-001");
    assert_eq!(item["customer_line_id"], "U-CTX-CUSTOMER");
    assert_eq!(item["requested_minor"], 3_500);
    assert_eq!(item["currency"], "TWD");
    assert_eq!(item["reason"], "外包裝破損");
    assert_eq!(item["risk_level"], "HIGH");
    assert_eq!(item["attachment_count"], 1);
}

#[tokio::test]
async fn line_webhook_recovers_from_expired_in_progress_idempotency_lease() {
    use domain::IdempotencyStore;
    use infrastructure::sha256_hex;

    let (ctx, router) = setup_app(false).unwrap();
    let event_id = "evt-crash-lease-001";
    let customer = "U-DEMO-CUSTOMER";
    let text = "我要退款 ORD-2026-001";
    let fingerprint = sha256_hex(format!("{event_id}:{customer}:{text}").as_bytes());

    // Simulate a crashed process that left an InProgress row whose lease has expired.
    ctx.idempotency
        .begin("line:webhook", event_id, &fingerprint, 0)
        .await
        .unwrap();

    let payload = serde_json::to_vec(&json!({
        "events": [{
            "type": "message",
            "webhookEventId": event_id,
            "replyToken": "reply-crash-recovery",
            "source": { "userId": customer },
            "message": { "type": "text", "text": text }
        }]
    }))
    .unwrap();
    let sig =
        compute_line_signature(&SecretString::from(TEST_LINE_SECRET.to_owned()), &payload).unwrap();

    let resp = router
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/webhooks/line")
                .header("content-type", "application/json")
                .header("x-line-signature", &sig)
                .body(Body::from(payload.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value = serde_json::from_slice(
        &axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(body["processed"], 1);
    assert_eq!(body["deduplicated"], 0);
    assert_eq!(ctx.workflow_dispatcher.line_messages().len(), 1);

    // Subsequent retry hits the promoted full-TTL Completed replay record.
    let replay_resp = router
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/webhooks/line")
                .header("content-type", "application/json")
                .header("x-line-signature", sig)
                .body(Body::from(payload))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(replay_resp.status(), StatusCode::OK);
    let replay_body: Value = serde_json::from_slice(
        &axum::body::to_bytes(replay_resp.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(replay_body["processed"], 0);
    assert_eq!(replay_body["deduplicated"], 1);
    assert_eq!(ctx.workflow_dispatcher.line_messages().len(), 1);
}

#[tokio::test]
async fn login_returns_503_fail_closed_when_rate_limit_store_fails() {
    use api::middleware::LoginRateLimiter;
    use domain::{RateLimitDecision, RateLimitStore};

    struct FailingRateLimitStore;

    #[async_trait]
    impl RateLimitStore for FailingRateLimitStore {
        async fn check_and_record_many(
            &self,
            _buckets: &[(&str, u32)],
            _window_secs: u64,
        ) -> Result<RateLimitDecision, DomainError> {
            Err(DomainError::Infrastructure("db down".to_owned()))
        }

        async fn purge_expired(
            &self,
            _now: chrono::DateTime<Utc>,
            _batch_limit: u64,
        ) -> Result<u64, DomainError> {
            Ok(0)
        }
    }

    let ctx = AppState::in_memory_for_test(TEST_JWT_SECRET, TEST_LINE_SECRET, false).unwrap();
    let mut state = ctx.state.clone();
    state.login_rate_limiter =
        LoginRateLimiter::with_default_limits(Arc::new(FailingRateLimitStore));
    let router = build_router(state);

    let (status, body, headers) = send_json(
        &router,
        Method::POST,
        "/api/v1/auth/login",
        None,
        &[],
        Some(json!({ "email": "admin@example.com", "password": "any" })),
    )
    .await
    .unwrap();
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body["error"]["code"], "RATE_LIMIT_UNAVAILABLE");
    assert!(headers.get("retry-after").is_some());
    assert!(!body.to_string().contains("db down"));
}

#[tokio::test]
async fn verify_audit_logs_endpoint_enforces_hmac_key() {
    use domain::{ActorType, AuditLogRepository, NewAuditLog};
    use infrastructure::InMemoryAuditLogRepository;

    let matching_key = SecretString::from("contract-audit-hmac-key-at-least-32-bytes");
    let wrong_key = SecretString::from("mismatched-audit-hmac-key-at-least-32-bytes");
    let ctx = AppState::in_memory_for_test(TEST_JWT_SECRET, TEST_LINE_SECRET, false).unwrap();
    seed_demo_data(&ctx.users, &ctx.orders).await.unwrap();

    let keyed_audit = InMemoryAuditLogRepository::new().with_hmac_key(Some(matching_key.clone()));
    keyed_audit
        .append(NewAuditLog {
            trace_id: "trace-hmac-api".to_owned(),
            workflow_id: None,
            entity_type: "system".to_owned(),
            entity_id: "boot".to_owned(),
            actor_type: ActorType::System,
            actor_id: "test".to_owned(),
            action: "HMAC_BOOT".to_owned(),
            payload_json: json!({ "ok": true }),
        })
        .await
        .unwrap();

    let mut matching_state = ctx.state.clone();
    matching_state.audit_logs = Arc::new(keyed_audit.clone());
    matching_state.audit_hmac_key = Some(matching_key);
    let matching_router = build_router(matching_state);

    let auditor_tok = login_as(&matching_router, "auditor@example.com", "Auditor123!")
        .await
        .unwrap();
    let (ok_st, ok_body, _) = send_json(
        &matching_router,
        Method::GET,
        "/api/v1/audit-logs/verify",
        Some(&auditor_tok),
        &[],
        None,
    )
    .await
    .unwrap();
    assert_eq!(ok_st, StatusCode::OK);
    assert_eq!(ok_body["valid"], true);
    assert!(ok_body["checked_entries"].as_u64().unwrap() >= 1);

    let mut wrong_state = ctx.state.clone();
    wrong_state.audit_logs = Arc::new(keyed_audit);
    wrong_state.audit_hmac_key = Some(wrong_key);
    let wrong_router = build_router(wrong_state);

    let (bad_st, bad_body, _) = send_json(
        &wrong_router,
        Method::GET,
        "/api/v1/audit-logs/verify",
        Some(&auditor_tok),
        &[],
        None,
    )
    .await
    .unwrap();
    assert_eq!(bad_st, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(bad_body["error"]["code"], "AUDIT_TAMPER_DETECTED");
}

#[tokio::test]
async fn approval_queue_batch_enrichment_isolates_attachments_per_case() {
    let (ctx, router) = setup_app(false).unwrap();
    seed_demo_data(&ctx.users, &ctx.orders).await.unwrap();
    let shared_wf = "wf-batch-shared";

    let case_a = ctx
        .cases
        .create(CreateRefundCase {
            case_no: "CASE-BATCH-A".to_owned(),
            order_id: None,
            workflow_id: shared_wf.to_owned(),
            customer_line_id: "U-BATCH".to_owned(),
            requested_amount: None,
            reason: Some("reason a".to_owned()),
            status: RefundCaseStatus::PendingHumanApproval,
            risk_level: RiskLevel::Medium,
            initiator_user_id: None,
        })
        .await
        .unwrap();
    let case_b = ctx
        .cases
        .create(CreateRefundCase {
            case_no: "CASE-BATCH-B".to_owned(),
            order_id: None,
            workflow_id: shared_wf.to_owned(),
            customer_line_id: "U-BATCH".to_owned(),
            requested_amount: None,
            reason: Some("reason b".to_owned()),
            status: RefundCaseStatus::PendingHumanApproval,
            risk_level: RiskLevel::High,
            initiator_user_id: None,
        })
        .await
        .unwrap();

    ctx.approvals
        .create(
            case_a.id,
            UserRole::RefundReviewer,
            Utc::now() + Duration::hours(1),
        )
        .await
        .unwrap();
    ctx.approvals
        .create(
            case_b.id,
            UserRole::RefundReviewer,
            Utc::now() + Duration::hours(2),
        )
        .await
        .unwrap();

    // Case A has 1 bound attachment; Case B has 2 bound attachments; workflow has 1 unlinked attachment.
    for (msg_id, cid) in [
        ("msg-batch-a-1", Some(case_a.id)),
        ("msg-batch-b-1", Some(case_b.id)),
        ("msg-batch-b-2", Some(case_b.id)),
        ("msg-batch-unlinked", None),
    ] {
        ctx.attachments
            .create(domain::CreateCaseAttachment {
                case_id: cid,
                workflow_id: shared_wf.to_owned(),
                customer_line_id: "U-BATCH".to_owned(),
                line_message_id: msg_id.to_owned(),
                content_type: "image/png".to_owned(),
                size_bytes: 100,
                sha256: msg_id.to_owned(),
                storage_key: format!("evidence/U-BATCH/{msg_id}.png"),
            })
            .await
            .unwrap();
    }

    let reviewer_tok = login_as(&router, "reviewer@example.com", "Reviewer123!")
        .await
        .unwrap();
    let (st, body, _) = send_json(
        &router,
        Method::GET,
        "/api/v1/approvals",
        Some(&reviewer_tok),
        &[],
        None,
    )
    .await
    .unwrap();
    assert_eq!(st, StatusCode::OK);
    let items = body.as_array().unwrap();
    assert_eq!(items.len(), 2);
    let by_case_no: std::collections::HashMap<&str, u64> = items
        .iter()
        .map(|i| {
            (
                i["case_no"].as_str().unwrap(),
                i["attachment_count"].as_u64().unwrap(),
            )
        })
        .collect();
    assert_eq!(by_case_no.get("CASE-BATCH-A"), Some(&2)); // 1 bound + 1 unlinked
    assert_eq!(by_case_no.get("CASE-BATCH-B"), Some(&3)); // 2 bound + 1 unlinked
}

#[tokio::test]
async fn security_headers_include_hsts_and_path_appropriate_csp() {
    let (_ctx, router) = setup_app(false).unwrap();

    let api_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/orders")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        api_resp
            .headers()
            .get("strict-transport-security")
            .and_then(|v| v.to_str().ok()),
        Some("max-age=31536000; includeSubDomains")
    );
    assert_eq!(
        api_resp
            .headers()
            .get("content-security-policy")
            .and_then(|v| v.to_str().ok()),
        Some("default-src 'none'; frame-ancestors 'none'")
    );

    let ops_resp = router
        .oneshot(Request::builder().uri("/ops").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(ops_resp.status(), StatusCode::OK);
    let ops_csp = ops_resp
        .headers()
        .get("content-security-policy")
        .and_then(|v| v.to_str().ok())
        .unwrap();
    assert!(ops_csp.contains("default-src 'self'"));
    assert!(ops_csp.contains("script-src 'self'"));
    assert!(ops_csp.contains("style-src 'self'"));
    assert!(!ops_csp.contains("'unsafe-inline'"));
    assert!(ops_csp.contains("frame-ancestors 'none'"));
}

#[tokio::test]
async fn login_normalizes_email_casing_consistently() {
    let (ctx, router) = setup_app(false).unwrap();
    seed_demo_data(&ctx.users, &ctx.orders).await.unwrap();

    let (status, body, _) = send_json(
        &router,
        Method::POST,
        "/api/v1/auth/login",
        None,
        &[],
        Some(json!({ "email": "  ADMIN@EXAMPLE.COM  ", "password": "Admin123!" })),
    )
    .await
    .unwrap();
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["role"], "ADMIN");
}

#[tokio::test]
async fn metrics_endpoint_records_http_request_duration_histogram() {
    let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
    let handle = recorder.handle();
    if metrics::set_global_recorder(recorder).is_err() {
        return;
    }

    let ctx = AppState::in_memory_for_test(TEST_JWT_SECRET, TEST_LINE_SECRET, false).unwrap();
    let mut state = ctx.state.clone();
    state.metrics_handle = Some(handle);
    let router = build_router(state);

    let health_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/healthz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(health_resp.status(), StatusCode::OK);

    let metrics_resp = router
        .oneshot(
            Request::builder()
                .uri("/metrics")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(metrics_resp.status(), StatusCode::OK);
    let text = String::from_utf8(
        axum::body::to_bytes(metrics_resp.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(text.contains("http_requests_total"));
    assert!(text.contains("http_request_duration_seconds"));
}

#[tokio::test]
async fn metrics_endpoint_enforces_bearer_token_when_configured() {
    let ctx = AppState::in_memory_for_test(TEST_JWT_SECRET, TEST_LINE_SECRET, false).unwrap();
    let mut state = ctx.state.clone();
    state.metrics_bearer_token = Some(SecretString::from(
        "api-metrics-bearer-token-at-least-32-bytes".to_owned(),
    ));
    let router = build_router(state);

    let missing = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/metrics")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(missing.status(), StatusCode::UNAUTHORIZED);

    let wrong = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/metrics")
                .header(axum::http::header::AUTHORIZATION, "Bearer invalid-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(wrong.status(), StatusCode::UNAUTHORIZED);

    let ok = router
        .oneshot(
            Request::builder()
                .uri("/metrics")
                .header(
                    axum::http::header::AUTHORIZATION,
                    "Bearer api-metrics-bearer-token-at-least-32-bytes",
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok.status(), StatusCode::OK);
}

#[tokio::test]
async fn approvals_queue_supports_limit_and_offset_pagination() {
    use chrono::{Duration, Utc};
    use domain::{ApprovalTaskRepository, CreateRefundCase, RefundCaseRepository, RiskLevel};

    let ctx = AppState::in_memory_for_test(TEST_JWT_SECRET, TEST_LINE_SECRET, false).unwrap();
    seed_demo_data(&ctx.users, &ctx.orders).await.unwrap();
    let router = build_router(ctx.state.clone());

    let mut expected_case_nos = Vec::new();
    for idx in 0..4 {
        let case_no = format!("CASE-PAGE-{idx}");
        let case = ctx
            .cases
            .create(CreateRefundCase {
                case_no: case_no.clone(),
                order_id: None,
                workflow_id: format!("wf-page-{idx}"),
                customer_line_id: "U-PAGE".to_owned(),
                requested_amount: Some(Money::new(4_000, Currency::Twd).unwrap()),
                reason: Some("page test".to_owned()),
                status: RefundCaseStatus::PendingHumanApproval,
                risk_level: RiskLevel::High,
                initiator_user_id: None,
            })
            .await
            .unwrap();
        ctx.approvals
            .create(
                case.id,
                UserRole::RefundReviewer,
                Utc::now() + Duration::minutes(i64::from(idx) * 10 + 10),
            )
            .await
            .unwrap();
        expected_case_nos.push(case_no);
    }

    let reviewer_tok = login_as(&router, "reviewer@example.com", "Reviewer123!")
        .await
        .unwrap();
    let (status, body, _) = send_json(
        &router,
        Method::GET,
        "/api/v1/approvals?limit=2&offset=1",
        Some(&reviewer_tok),
        &[],
        None,
    )
    .await
    .unwrap();
    assert_eq!(status, StatusCode::OK);
    let rows = body.as_array().unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0]["case_no"], expected_case_nos[1]);
    assert_eq!(rows[1]["case_no"], expected_case_nos[2]);
}

#[tokio::test]
async fn audit_logs_and_verify_endpoints_support_windowed_cursor_pagination() {
    use domain::{ActorType, AuditLogRepository, NewAuditLog};

    let ctx = AppState::in_memory_for_test(TEST_JWT_SECRET, TEST_LINE_SECRET, false).unwrap();
    seed_demo_data(&ctx.users, &ctx.orders).await.unwrap();
    let router = build_router(ctx.state.clone());

    for idx in 0..5 {
        ctx.audit_logs
            .append(NewAuditLog {
                trace_id: format!("trace-aud-{idx}"),
                workflow_id: None,
                entity_type: "order".to_owned(),
                entity_id: "ORD-CURSOR-1".to_owned(),
                actor_type: ActorType::System,
                actor_id: "test".to_owned(),
                action: format!("STEP_{idx}"),
                payload_json: json!({ "idx": idx }),
            })
            .await
            .unwrap();
    }

    let auditor_tok = login_as(&router, "auditor@example.com", "Auditor123!")
        .await
        .unwrap();

    // Reject negative cursors.
    let (neg_st, _, _) = send_json(
        &router,
        Method::GET,
        "/api/v1/audit-logs?after_id=-1",
        Some(&auditor_tok),
        &[],
        None,
    )
    .await
    .unwrap();
    assert_eq!(neg_st, StatusCode::BAD_REQUEST);

    let (neg_verify_st, _, _) = send_json(
        &router,
        Method::GET,
        "/api/v1/audit-logs/verify?after_id=-5",
        Some(&auditor_tok),
        &[],
        None,
    )
    .await
    .unwrap();
    assert_eq!(neg_verify_st, StatusCode::BAD_REQUEST);

    // Entity filter paginates with after_id + limit.
    let (ent_st, ent_body, _) = send_json(
        &router,
        Method::GET,
        "/api/v1/audit-logs?entity_type=order&entity_id=ORD-CURSOR-1&after_id=2&limit=2",
        Some(&auditor_tok),
        &[],
        None,
    )
    .await
    .unwrap();
    assert_eq!(ent_st, StatusCode::OK);
    let ent_rows = ent_body.as_array().unwrap();
    assert_eq!(ent_rows.len(), 2);
    assert_eq!(ent_rows[0]["action"], "STEP_2");
    assert_eq!(ent_rows[1]["action"], "STEP_3");

    // Windowed verify resumes cleanly using last_checked_id until has_more == false.
    let (v1_st, v1_body, _) = send_json(
        &router,
        Method::GET,
        "/api/v1/audit-logs/verify?max_entries=3",
        Some(&auditor_tok),
        &[],
        None,
    )
    .await
    .unwrap();
    assert_eq!(v1_st, StatusCode::OK);
    assert_eq!(v1_body["valid"], true);
    assert_eq!(v1_body["checked_entries"], 3);
    assert_eq!(v1_body["has_more"], true);
    let cursor = v1_body["last_checked_id"].as_i64().unwrap();

    let (v2_st, v2_body, _) = send_json(
        &router,
        Method::GET,
        &format!("/api/v1/audit-logs/verify?after_id={cursor}&max_entries=10"),
        Some(&auditor_tok),
        &[],
        None,
    )
    .await
    .unwrap();
    assert_eq!(v2_st, StatusCode::OK);
    assert_eq!(v2_body["valid"], true);
    assert_eq!(v2_body["checked_entries"], 3); // 2 remaining order logs + 1 USER_LOGIN audit log
    assert_eq!(v2_body["has_more"], false);
}

#[tokio::test]
async fn auth_logout_revokes_token_and_key_rotation_verifies_previous_kid() {
    use infrastructure::JwtService;

    let old_secret = SecretString::from("old-api-jwt-secret-v1-at-least-32-bytes-long");
    let new_secret = SecretString::from("new-api-jwt-secret-v2-at-least-32-bytes-long");

    let ctx = AppState::in_memory_for_test(TEST_JWT_SECRET, TEST_LINE_SECRET, false).unwrap();
    seed_demo_data(&ctx.users, &ctx.orders).await.unwrap();
    let mut state = ctx.state.clone();
    state.jwt_service = JwtService::with_key_rotation(
        "v2",
        new_secret,
        vec![("v1".to_owned(), old_secret.clone())],
    )
    .unwrap();
    let router = build_router(state);

    // Token issued under previous key `v1` continues to authenticate after rotation to `v2`.
    let admin = ctx
        .users
        .find_by_email("admin@example.com")
        .await
        .unwrap()
        .unwrap();
    let v1_svc = JwtService::with_key_rotation("v1", old_secret, Vec::new()).unwrap();
    let v1_tok = v1_svc
        .issue_token(admin.id, &admin.email, admin.role, 3600)
        .unwrap();

    let (pre_st, _, _) = send_json(
        &router,
        Method::GET,
        "/api/v1/orders/ORD-2026-001",
        Some(&v1_tok),
        &[],
        None,
    )
    .await
    .unwrap();
    assert_eq!(pre_st, StatusCode::OK);

    // Logout immediately revokes the token's jti.
    let (out_st, out_body, _) = send_json(
        &router,
        Method::POST,
        "/api/v1/auth/logout",
        Some(&v1_tok),
        &[],
        None,
    )
    .await
    .unwrap();
    assert_eq!(out_st, StatusCode::OK);
    assert_eq!(out_body["revoked"], true);

    let (revoked_st, revoked_body, _) = send_json(
        &router,
        Method::GET,
        "/api/v1/orders/ORD-2026-001",
        Some(&v1_tok),
        &[],
        None,
    )
    .await
    .unwrap();
    assert_eq!(revoked_st, StatusCode::UNAUTHORIZED);
    assert!(
        revoked_body["error"]["message"]
            .as_str()
            .unwrap()
            .contains("revoked")
    );

    // Fresh login issues a new jti that works normally.
    let fresh_tok = login_as(&router, "admin@example.com", "Admin123!")
        .await
        .unwrap();
    let (fresh_st, _, _) = send_json(
        &router,
        Method::GET,
        "/api/v1/orders/ORD-2026-001",
        Some(&fresh_tok),
        &[],
        None,
    )
    .await
    .unwrap();
    assert_eq!(fresh_st, StatusCode::OK);
}

#[tokio::test]
async fn user_management_rbac_and_validation() {
    let (ctx, router) = setup_app(false).unwrap();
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

    for (email, password) in [
        ("reviewer@example.com", "Reviewer123!"),
        ("finance@example.com", "Finance123!"),
        ("auditor@example.com", "Auditor123!"),
        ("service@internal.local", "Service123!"),
    ] {
        let tok = login_as(&router, email, password).await.unwrap();
        let (list_st, _, _) =
            send_json(&router, Method::GET, "/api/v1/users", Some(&tok), &[], None)
                .await
                .unwrap();
        assert_eq!(list_st, StatusCode::FORBIDDEN, "GET /users for {email}");

        let (create_st, _, _) = send_json(
            &router,
            Method::POST,
            "/api/v1/users",
            Some(&tok),
            &[],
            Some(json!({
                "email": "blocked@example.com",
                "password": "ValidPassword123!",
                "role": "REFUND_REVIEWER"
            })),
        )
        .await
        .unwrap();
        assert_eq!(create_st, StatusCode::FORBIDDEN, "POST /users for {email}");

        let (patch_st, _, _) = send_json(
            &router,
            Method::PATCH,
            &format!("/api/v1/users/{}", admin_user.id),
            Some(&tok),
            &[],
            Some(json!({ "is_active": false })),
        )
        .await
        .unwrap();
        assert_eq!(patch_st, StatusCode::FORBIDDEN, "PATCH /users for {email}");
    }

    for bad_payload in [
        json!({ "email": "not-an-email", "password": "ValidPassword123!", "role": "AUDITOR" }),
        json!({ "email": "ok@example.com", "password": "short", "role": "AUDITOR" }),
        json!({ "email": "ok@example.com", "password": "ValidPassword123!", "role": "INVALID" }),
    ] {
        let (st, _, _) = send_json(
            &router,
            Method::POST,
            "/api/v1/users",
            Some(&admin_tok),
            &[],
            Some(bad_payload),
        )
        .await
        .unwrap();
        assert_eq!(st, StatusCode::BAD_REQUEST);
    }
}

async fn seed_admin_and_create_operator(
    ctx: &InMemoryTestContext,
    router: &Router,
    email: &str,
    password: &str,
    role: &str,
) -> TestResult<(String, String)> {
    seed_demo_data(&ctx.users, &ctx.orders).await?;
    let admin_tok = login_as(router, "admin@example.com", "Admin123!").await?;
    let (create_st, created, _) = send_json(
        router,
        Method::POST,
        "/api/v1/users",
        Some(&admin_tok),
        &[],
        Some(json!({ "email": email, "password": password, "role": role })),
    )
    .await?;
    assert_eq!(create_st, StatusCode::CREATED);
    assert!(created.get("password_hash").is_none());
    let id = created["id"]
        .as_str()
        .ok_or("missing created user id")?
        .to_owned();
    Ok((admin_tok, id))
}

async fn assert_user_audit_clean(
    ctx: &InMemoryTestContext,
    router: &Router,
    admin_tok: &str,
    forbidden_substrings: &[&str],
) -> TestResult {
    use domain::AuditLogRepository;

    let (verify_st, verify_body, _) = send_json(
        router,
        Method::GET,
        "/api/v1/audit-logs/verify",
        Some(admin_tok),
        &[],
        None,
    )
    .await?;
    assert_eq!(verify_st, StatusCode::OK);
    assert_eq!(verify_body["valid"], true);

    let audit_entries = ctx.audit_logs.list_all_ordered(200).await?;
    assert!(audit_entries.iter().any(|e| e.action == "USER_CREATED"));
    assert!(audit_entries.iter().any(|e| e.action == "USER_UPDATED"));
    for entry in &audit_entries {
        let serialized = serde_json::to_string(&entry.payload_json)?;
        for secret in forbidden_substrings {
            assert!(!serialized.contains(secret));
        }
    }
    Ok(())
}

#[tokio::test]
async fn user_management_create_list_and_duplicate() {
    let (ctx, router) = setup_app(false).unwrap();
    let (admin_tok, _) = seed_admin_and_create_operator(
        &ctx,
        &router,
        "  NewOps@Example.COM ",
        "InitialStrongPassword123!",
        "REFUND_REVIEWER",
    )
    .await
    .unwrap();

    let (dup_st, _, _) = send_json(
        &router,
        Method::POST,
        "/api/v1/users",
        Some(&admin_tok),
        &[],
        Some(json!({
            "email": "newops@example.com",
            "password": "AnotherStrongPassword123!",
            "role": "AUDITOR"
        })),
    )
    .await
    .unwrap();
    assert_eq!(dup_st, StatusCode::CONFLICT);

    let (list_st, list_body, _) = send_json(
        &router,
        Method::GET,
        "/api/v1/users?limit=100&offset=0",
        Some(&admin_tok),
        &[],
        None,
    )
    .await
    .unwrap();
    assert_eq!(list_st, StatusCode::OK);
    let listed = list_body.as_array().unwrap();
    assert!(
        listed
            .iter()
            .any(|u| u["email"] == "newops@example.com" && u["role"] == "REFUND_REVIEWER")
    );
    assert!(listed.iter().all(|u| u.get("password_hash").is_none()));
}

#[tokio::test]
async fn user_management_update_deactivate_and_audit() {
    let (ctx, router) = setup_app(false).unwrap();
    let (admin_tok, new_user_id) = seed_admin_and_create_operator(
        &ctx,
        &router,
        "newops@example.com",
        "InitialStrongPassword123!",
        "REFUND_REVIEWER",
    )
    .await
    .unwrap();

    let user_url = format!("/api/v1/users/{new_user_id}");
    let (empty_st, _, _) = send_json(
        &router,
        Method::PATCH,
        &user_url,
        Some(&admin_tok),
        &[],
        Some(json!({})),
    )
    .await
    .unwrap();
    assert_eq!(empty_st, StatusCode::BAD_REQUEST);

    let new_tok = login_as(&router, "newops@example.com", "InitialStrongPassword123!")
        .await
        .unwrap();
    let (upd_st, upd_body, _) = send_json(
        &router,
        Method::PATCH,
        &user_url,
        Some(&admin_tok),
        &[],
        Some(json!({ "role": "FINANCE_APPROVER", "password": "RotatedStrongPassword456!" })),
    )
    .await
    .unwrap();
    assert_eq!(upd_st, StatusCode::OK);
    assert_eq!(upd_body["role"], "FINANCE_APPROVER");
    assert!(upd_body.get("password_hash").is_none());

    let (stale_st, _, _) = send_json(
        &router,
        Method::GET,
        "/api/v1/orders/ORD-2026-001",
        Some(&new_tok),
        &[],
        None,
    )
    .await
    .unwrap();
    assert_eq!(stale_st, StatusCode::UNAUTHORIZED);

    let (old_pw_st, _, _) = send_json(
        &router,
        Method::POST,
        "/api/v1/auth/login",
        None,
        &[],
        Some(json!({ "email": "newops@example.com", "password": "InitialStrongPassword123!" })),
    )
    .await
    .unwrap();
    assert_eq!(old_pw_st, StatusCode::UNAUTHORIZED);

    let rotated_tok = login_as(&router, "newops@example.com", "RotatedStrongPassword456!")
        .await
        .unwrap();
    let (deact_st, deact_body, _) = send_json(
        &router,
        Method::PATCH,
        &user_url,
        Some(&admin_tok),
        &[],
        Some(json!({ "is_active": false })),
    )
    .await
    .unwrap();
    assert_eq!(deact_st, StatusCode::OK);
    assert_eq!(deact_body["is_active"], false);

    let (disabled_req_st, _, _) = send_json(
        &router,
        Method::GET,
        "/api/v1/orders/ORD-2026-001",
        Some(&rotated_tok),
        &[],
        None,
    )
    .await
    .unwrap();
    assert_eq!(disabled_req_st, StatusCode::FORBIDDEN);

    assert_user_audit_clean(
        &ctx,
        &router,
        &admin_tok,
        &[
            "InitialStrongPassword123!",
            "RotatedStrongPassword456!",
            "password_hash",
        ],
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn user_management_guards_openapi_and_ops_ui() {
    let (ctx, router) = setup_app(false).unwrap();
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

    for self_patch in [json!({ "is_active": false }), json!({ "role": "AUDITOR" })] {
        let (self_st, _, _) = send_json(
            &router,
            Method::PATCH,
            &format!("/api/v1/users/{}", admin_user.id),
            Some(&admin_tok),
            &[],
            Some(self_patch),
        )
        .await
        .unwrap();
        assert_eq!(self_st, StatusCode::CONFLICT);
    }

    let last_admin_err = ctx
        .users
        .update(
            admin_user.id,
            domain::UpdateUserCommand {
                is_active: Some(false),
                ..Default::default()
            },
        )
        .await;
    assert!(matches!(last_admin_err, Err(DomainError::Conflict(_))));
    let last_admin_demote_err = ctx
        .users
        .update(
            admin_user.id,
            domain::UpdateUserCommand {
                role: Some(UserRole::Auditor),
                ..Default::default()
            },
        )
        .await;
    assert!(matches!(
        last_admin_demote_err,
        Err(DomainError::Conflict(_))
    ));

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
    assert!(spec_body["paths"].get("/api/v1/users").is_some());
    assert!(spec_body["paths"].get("/api/v1/users/{user_id}").is_some());

    let (dashboard_st, dashboard_body, _) =
        send_json(&router, Method::GET, "/ops", None, &[], None)
            .await
            .unwrap();
    assert_eq!(dashboard_st, StatusCode::OK);
    assert!(dashboard_body.as_str().unwrap().contains("userOpsCard"));
}

async fn seed_manual_review_case(
    ctx: &InMemoryTestContext,
    case_no: &str,
    status: RefundCaseStatus,
    tx_status: Option<RefundTxStatus>,
    initiator_user_id: Option<uuid::Uuid>,
) -> TestResult<(RefundCase, domain::Order)> {
    let order = ctx
        .orders
        .create(
            &format!("ORD-{case_no}"),
            "U-MR-CUSTOMER",
            Money::new(4_000, Currency::Twd)?,
            OrderStatus::Paid,
            None,
        )
        .await?;
    let case = ctx
        .cases
        .create(CreateRefundCase {
            case_no: case_no.to_owned(),
            order_id: Some(order.id),
            workflow_id: format!("wf-{case_no}"),
            customer_line_id: order.customer_line_id.clone(),
            requested_amount: Some(Money::new(1_500, Currency::Twd)?),
            reason: Some("bank decline".to_owned()),
            status,
            risk_level: RiskLevel::High,
            initiator_user_id,
        })
        .await?;
    if let Some(st) = tx_status {
        let tx = ctx
            .refund_txs
            .create_pending(
                case.id,
                &format!("refund-case-{}", case.id),
                Money::new(1_500, Currency::Twd)?,
            )
            .await?;
        if st != RefundTxStatus::Pending {
            ctx.refund_txs
                .update_status(
                    tx.id,
                    st,
                    (st == RefundTxStatus::Succeeded).then(|| "pgw-already-ok".to_owned()),
                    (st == RefundTxStatus::Failed).then(|| "declined by issuer".to_owned()),
                    false,
                    None,
                )
                .await?;
        }
    }
    Ok((case, order))
}

#[tokio::test]
async fn cases_list_and_transactions_filtering_and_rbac() {
    let (ctx, router) = setup_app(false).unwrap();
    seed_demo_data(&ctx.users, &ctx.orders).await.unwrap();
    let (mr_case, _) = seed_manual_review_case(
        &ctx,
        "CASE-LIST-MR",
        RefundCaseStatus::FailedManualReview,
        Some(RefundTxStatus::Failed),
        None,
    )
    .await
    .unwrap();
    let (_, _) = seed_manual_review_case(
        &ctx,
        "CASE-LIST-PEND",
        RefundCaseStatus::PendingHumanApproval,
        None,
        None,
    )
    .await
    .unwrap();

    let reviewer_tok = login_as(&router, "reviewer@example.com", "Reviewer123!")
        .await
        .unwrap();
    let (list_st, list_body, _) = send_json(
        &router,
        Method::GET,
        "/api/v1/cases?status=FAILED_MANUAL_REVIEW&customer_line_id=U-MR-CUSTOMER",
        Some(&reviewer_tok),
        &[],
        None,
    )
    .await
    .unwrap();
    assert_eq!(list_st, StatusCode::OK);
    let rows = list_body.as_array().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["case_no"], "CASE-LIST-MR");

    let (bad_st, _, _) = send_json(
        &router,
        Method::GET,
        "/api/v1/cases?status=NOT_A_STATUS",
        Some(&reviewer_tok),
        &[],
        None,
    )
    .await
    .unwrap();
    assert_eq!(bad_st, StatusCode::BAD_REQUEST);

    let svc_tok = login_as(&router, "service@internal.local", "Service123!")
        .await
        .unwrap();
    let (forbidden_st, _, _) = send_json(
        &router,
        Method::GET,
        "/api/v1/cases",
        Some(&svc_tok),
        &[],
        None,
    )
    .await
    .unwrap();
    assert_eq!(forbidden_st, StatusCode::FORBIDDEN);

    let (tx_st, tx_body, _) = send_json(
        &router,
        Method::GET,
        &format!("/api/v1/cases/{}/transactions", mr_case.id),
        Some(&reviewer_tok),
        &[],
        None,
    )
    .await
    .unwrap();
    assert_eq!(tx_st, StatusCode::OK);
    let txs = tx_body.as_array().unwrap();
    assert_eq!(txs.len(), 1);
    assert_eq!(txs[0]["status"], "FAILED");
    assert_eq!(txs[0]["failure_reason"], "declined by issuer");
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

struct ToggleLineNotifier {
    fail: std::sync::atomic::AtomicBool,
    sent: std::sync::Mutex<Vec<String>>,
}

#[async_trait::async_trait]
impl domain::LineNotifier for ToggleLineNotifier {
    async fn reply_text(&self, _reply_token: &str, _text: &str) -> Result<(), domain::DomainError> {
        Err(domain::DomainError::Infrastructure(
            "no reply token".to_owned(),
        ))
    }

    async fn push_text(
        &self,
        _customer_line_id: &str,
        text: &str,
    ) -> Result<(), domain::DomainError> {
        if self.fail.load(std::sync::atomic::Ordering::Acquire) {
            return Err(domain::DomainError::Infrastructure(
                "LINE 503 outage".to_owned(),
            ));
        }
        let mut guard = self
            .sent
            .lock()
            .map_err(|err| domain::DomainError::Infrastructure(err.to_string()))?;
        guard.push(text.to_owned());
        Ok(())
    }
}

#[tokio::test]
async fn manual_resolution_outbox_persists_on_line_outage_and_retries_via_api() {
    use std::sync::atomic::AtomicBool;

    let (mut ctx, _) = setup_app(false).unwrap();
    let toggle_notifier = Arc::new(ToggleLineNotifier {
        fail: AtomicBool::new(true),
        sent: std::sync::Mutex::new(Vec::new()),
    });
    ctx.state.line_notifier = toggle_notifier.clone();
    let router = build_router(ctx.state.clone());
    seed_demo_data(&ctx.users, &ctx.orders).await.unwrap();

    let (case, _) = seed_manual_review_case(
        &ctx,
        "CASE-MR-OUTBOX",
        RefundCaseStatus::FailedManualReview,
        Some(RefundTxStatus::Failed),
        None,
    )
    .await
    .unwrap();
    let finance_tok = login_as(&router, "finance@example.com", "Finance123!")
        .await
        .unwrap();
    let auditor_tok = login_as(&router, "auditor@example.com", "Auditor123!")
        .await
        .unwrap();

    let (st, body, _) = send_json(
        &router,
        Method::POST,
        &format!("/api/v1/cases/{}/manual-resolution", case.id),
        Some(&finance_tok),
        &[("idempotency-key", "mr-outbox-1")],
        Some(json!({
            "resolution": "MARK_REFUNDED",
            "manual_reference": "BANK-REF-OUTBOX-1",
            "notify_customer": true
        })),
    )
    .await
    .unwrap();
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body["case"]["status"], "REFUNDED");
    assert_eq!(body["customer_notified"], false);
    assert_eq!(body["notification_status"], "PENDING");
    let notif_id = body["notification_id"].as_str().unwrap().to_owned();

    assert_outbox_endpoints_and_retry(
        &router,
        case.id,
        &notif_id,
        &auditor_tok,
        &finance_tok,
        &toggle_notifier,
    )
    .await
    .unwrap();
}

async fn assert_outbox_endpoints_and_retry(
    router: &Router,
    case_id: uuid::Uuid,
    notif_id: &str,
    auditor_tok: &str,
    finance_tok: &str,
    toggle_notifier: &Arc<ToggleLineNotifier>,
) -> TestResult {
    use std::sync::atomic::Ordering;

    let (case_n_st, case_n_body, _) = send_json(
        router,
        Method::GET,
        &format!("/api/v1/cases/{case_id}/notifications"),
        Some(auditor_tok),
        &[],
        None,
    )
    .await?;
    assert_eq!(case_n_st, StatusCode::OK);
    assert_eq!(case_n_body.as_array().map(Vec::len), Some(1));
    assert_eq!(case_n_body[0]["status"], "PENDING");

    let (list_st, list_body, _) = send_json(
        router,
        Method::GET,
        "/api/v1/notifications?status=PENDING",
        Some(finance_tok),
        &[],
        None,
    )
    .await?;
    assert_eq!(list_st, StatusCode::OK);
    assert_eq!(list_body.as_array().map(Vec::len), Some(1));

    let (forb_st, _, _) = send_json(
        router,
        Method::POST,
        &format!("/api/v1/notifications/{notif_id}/retry"),
        Some(auditor_tok),
        &[],
        None,
    )
    .await?;
    assert_eq!(forb_st, StatusCode::FORBIDDEN);

    toggle_notifier.fail.store(false, Ordering::Release);
    let (retry_st, retry_body, _) = send_json(
        router,
        Method::POST,
        &format!("/api/v1/notifications/{notif_id}/retry"),
        Some(finance_tok),
        &[],
        None,
    )
    .await?;
    assert_eq!(retry_st, StatusCode::OK);
    assert_eq!(retry_body["status"], "SENT");
    assert_eq!(retry_body["attempt_count"], 2);
    assert_eq!(retry_body["delivered_via"], "LINE_PUSH");
    assert_eq!(toggle_notifier.sent.lock().map(|g| g.len()).ok(), Some(1));

    let (dup_retry_st, _, _) = send_json(
        router,
        Method::POST,
        &format!("/api/v1/notifications/{notif_id}/retry"),
        Some(finance_tok),
        &[],
        None,
    )
    .await?;
    assert_eq!(dup_retry_st, StatusCode::CONFLICT);

    let (_, spec_body, _) = send_json(
        router,
        Method::GET,
        "/api-docs/openapi.json",
        None,
        &[],
        None,
    )
    .await?;
    for path in [
        "/api/v1/notifications",
        "/api/v1/cases/{case_id}/notifications",
        "/api/v1/notifications/{notification_id}/retry",
    ] {
        assert!(spec_body["paths"].get(path).is_some());
    }
    Ok(())
}
