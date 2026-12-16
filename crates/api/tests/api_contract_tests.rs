//! Router-level contract tests verifying AuthN/RBAC, Maker-Checker, LINE HMAC + dedup,
//! multi-layer idempotency, timeout reconciliation, `OpenAPI`, and `/ops` dashboard.

use api::{InMemoryTestContext, build_router, state::AppState};
use axum::{
    Router,
    body::Body,
    http::{Method, Request, StatusCode},
};
use chrono::{Duration, Utc};
use domain::{
    ApprovalTask, ApprovalTaskRepository, CreateRefundCase, Currency, Money, OrderRepository,
    OrderStatus, RefundCase, RefundCaseRepository, RefundCaseStatus, RiskLevel, UserRepository,
    UserRole,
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

    let ops_resp = router
        .clone()
        .oneshot(Request::builder().uri("/ops").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(ops_resp.status(), StatusCode::OK);

    let (_prod_ctx, prod_router) = setup_app(false).unwrap();
    let prod_ops_resp = prod_router
        .clone()
        .oneshot(Request::builder().uri("/ops").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(prod_ops_resp.status(), StatusCode::OK);
    let prod_ops_html = String::from_utf8(
        axum::body::to_bytes(prod_ops_resp.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(!prod_ops_html.contains("Reviewer123!"));
    assert!(!prod_ops_html.contains("Local LINE Simulator"));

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
