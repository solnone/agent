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

    // SQL-level pagination returns deterministic slices across limit/offset.
    let (p1_st, p1_body, _) = send_json(
        &router,
        Method::GET,
        "/api/v1/orders?customer_line_id=U-DEMO-CUSTOMER&limit=2&offset=0",
        Some(&reviewer_tok),
        &[],
        None,
    )
    .await
    .unwrap();
    assert_eq!(p1_st, StatusCode::OK);
    let p1 = p1_body.as_array().unwrap();
    assert_eq!(p1.len(), 2);

    let (p2_st, p2_body, _) = send_json(
        &router,
        Method::GET,
        "/api/v1/orders?customer_line_id=U-DEMO-CUSTOMER&limit=2&offset=2",
        Some(&reviewer_tok),
        &[],
        None,
    )
    .await
    .unwrap();
    assert_eq!(p2_st, StatusCode::OK);
    let p2 = p2_body.as_array().unwrap();
    assert_eq!(p2.len(), 1);
    assert_eq!(p1[0]["order_no"], list_arr[0]["order_no"]);
    assert_eq!(p1[1]["order_no"], list_arr[1]["order_no"]);
    assert_eq!(p2[0]["order_no"], list_arr[2]["order_no"]);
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
