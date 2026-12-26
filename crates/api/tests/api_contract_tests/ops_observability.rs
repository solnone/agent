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
    ApprovalTask, ApprovalTaskRepository, CaseAttachmentRepository, CreateRefundCase, Currency,
    DomainError, GatewayRefundRequest, Money, OrderRepository, OrderStatus, PaymentGateway,
    RefundCase, RefundCaseRepository, RefundCaseStatus, RefundTransactionRepository,
    RefundTxStatus, RiskLevel, User, UserRepository, UserRole,
};
use infrastructure::{FaultMode, PasswordService, compute_line_signature, seed_demo_data};
use secrecy::SecretString;
use serde_json::{Value, json};
use tower::ServiceExt;

use crate::support::*;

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
        "notificationsCard",
        "notificationStatusFilter",
        "notificationRows",
        "batchRetryNotificationsBtn",
        "approvalsPrevBtn",
        "approvalsNextBtn",
        "notificationsPrevBtn",
        "casesPrevBtn",
        "usersPrevBtn",
        "orderOpsCard",
        "recentLineUsers",
        "orderCustomerLineId",
        "createOrderSection",
        "createOrderBtn",
        "resetPasswordDialog",
        "resetPasswordInput",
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

async fn assert_ops_module_assets(router: &Router) -> TestResult<()> {
    let ops_js_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/ops/assets/ops.js")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(ops_js_resp.status(), StatusCode::OK);
    let ops_js_bytes = axum::body::to_bytes(ops_js_resp.into_body(), usize::MAX).await?;
    let ops_js = String::from_utf8(ops_js_bytes.to_vec())?;
    assert!(
        !ops_js.contains("prompt("),
        "ops.js must not use plaintext prompt()"
    );
    for module in [
        "state.js",
        "api.js",
        "pagination.js",
        "notifications.js",
        "case_detail.js",
        "approvals.js",
        "cases.js",
        "orders.js",
        "users.js",
    ] {
        assert_get_status(
            router,
            &format!("/ops/assets/modules/{module}"),
            StatusCode::OK,
        )
        .await?;
    }
    assert_get_status(
        router,
        "/ops/assets/modules/unknown.js",
        StatusCode::NOT_FOUND,
    )
    .await?;

    let detail_js_resp = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/ops/assets/modules/case_detail.js")
                .body(Body::empty())?,
        )
        .await?;
    assert_eq!(detail_js_resp.status(), StatusCode::OK);
    let detail_js_bytes = axum::body::to_bytes(detail_js_resp.into_body(), usize::MAX).await?;
    let detail_js = String::from_utf8(detail_js_bytes.to_vec())?;
    assert!(detail_js.contains("reconcile-tx"));
    assert!(detail_js.contains("/api/v1/internal/refunds/"));
    Ok(())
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
    assert_ops_module_assets(&router).await.unwrap();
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
async fn readyz_returns_503_and_hides_internal_error_when_db_readiness_fails() {
    let (ctx, router) = setup_app(false).unwrap();

    ctx.db_readiness.set_error(Some(
        "pool 'session_lock' secret-pg-host refused".to_owned(),
    ));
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
    let body = String::from_utf8(
        axum::body::to_bytes(unhealthy.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(body.contains("backing dependencies unavailable"));
    assert!(!body.contains("secret-pg-host"));

    ctx.db_readiness.set_error(None);
    let recovered = router
        .oneshot(
            Request::builder()
                .uri("/readyz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(recovered.status(), StatusCode::OK);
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
        Some("default-src 'none'; base-uri 'none'; frame-ancestors 'none'")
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

    assert_per_shard_audit_verify(&router, &auditor_tok)
        .await
        .unwrap();
}

async fn assert_per_shard_audit_verify(router: &Router, auditor_tok: &str) -> TestResult {
    // Per-shard verification accepts shard_id >= 0 and rejects negative shard_id.
    let (bad_shard_st, _, _) = send_json(
        router,
        Method::GET,
        "/api/v1/audit-logs/verify?shard_id=-1",
        Some(auditor_tok),
        &[],
        None,
    )
    .await?;
    assert_eq!(bad_shard_st, StatusCode::BAD_REQUEST);

    let (shard_ok_st, shard_ok_body, _) = send_json(
        router,
        Method::GET,
        "/api/v1/audit-logs/verify?shard_id=0&max_entries=10",
        Some(auditor_tok),
        &[],
        None,
    )
    .await?;
    assert_eq!(shard_ok_st, StatusCode::OK);
    assert_eq!(shard_ok_body["valid"], true);
    assert_eq!(shard_ok_body["checked_entries"], 6);
    Ok(())
}

async fn fetch_audit_ids(router: &Router, token: &str, url: &str) -> TestResult<Vec<i64>> {
    let (status, body, _) = send_json(router, Method::GET, url, Some(token), &[], None).await?;
    assert_eq!(status, StatusCode::OK, "expected 200 for {url}");
    body.as_array()
        .ok_or("expected JSON array")?
        .iter()
        .map(|e| e["id"].as_i64().ok_or_else(|| "missing id".into()))
        .collect()
}

#[tokio::test]
async fn audit_logs_actions_filter_supports_order_and_cursor_pagination() {
    use domain::{ActorType, AuditLogRepository, NewAuditLog};

    let ctx = AppState::in_memory_for_test(TEST_JWT_SECRET, TEST_LINE_SECRET, false).unwrap();
    seed_demo_data(&ctx.users, &ctx.orders).await.unwrap();
    let router = build_router(ctx.state.clone());

    let mut ids = Vec::new();
    for idx in 1..=4 {
        let entry = ctx
            .audit_logs
            .append(NewAuditLog {
                trace_id: format!("trace-act-{idx}"),
                workflow_id: None,
                entity_type: "line_event".to_owned(),
                entity_id: format!("evt-{idx}"),
                actor_type: ActorType::Customer,
                actor_id: format!("U-{idx}"),
                action: "LINE_MESSAGE_RECEIVED".to_owned(),
                payload_json: json!({ "idx": idx }),
            })
            .await
            .unwrap();
        ids.push(entry.id);
    }

    let auditor_tok = login_as(&router, "auditor@example.com", "Auditor123!")
        .await
        .unwrap();

    assert_eq!(
        fetch_audit_ids(
            &router,
            &auditor_tok,
            "/api/v1/audit-logs?actions=LINE_MESSAGE_RECEIVED&order=desc",
        )
        .await
        .unwrap(),
        vec![ids[3], ids[2], ids[1], ids[0]]
    );
    assert_eq!(
        fetch_audit_ids(
            &router,
            &auditor_tok,
            "/api/v1/audit-logs?actions=LINE_MESSAGE_RECEIVED&order=asc",
        )
        .await
        .unwrap(),
        ids
    );
    assert_eq!(
        fetch_audit_ids(
            &router,
            &auditor_tok,
            &format!(
                "/api/v1/audit-logs?actions=LINE_MESSAGE_RECEIVED&order=asc&after_id={}",
                ids[1]
            ),
        )
        .await
        .unwrap(),
        vec![ids[2], ids[3]]
    );
    assert_eq!(
        fetch_audit_ids(
            &router,
            &auditor_tok,
            &format!(
                "/api/v1/audit-logs?actions=LINE_MESSAGE_RECEIVED&order=desc&before_id={}",
                ids[2]
            ),
        )
        .await
        .unwrap(),
        vec![ids[1], ids[0]]
    );

    // Invalid parameter combinations return 400 Bad Request.
    for bad_url in [
        "/api/v1/audit-logs?actions=LINE_MESSAGE_RECEIVED&order=sideways",
        "/api/v1/audit-logs?actions=LINE_MESSAGE_RECEIVED&before_id=0",
        "/api/v1/audit-logs?order=desc",
        "/api/v1/audit-logs?before_id=5",
    ] {
        let (st, _, _) = send_json(&router, Method::GET, bad_url, Some(&auditor_tok), &[], None)
            .await
            .unwrap();
        assert_eq!(st, StatusCode::BAD_REQUEST, "expected 400 for {bad_url}");
    }
}
