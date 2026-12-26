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
async fn approval_decision_propagates_request_trace_id_to_workflow_dispatcher() {
    let (ctx, router) = setup_app(false).unwrap();
    seed_demo_data(&ctx.users, &ctx.orders).await.unwrap();

    let reviewer_tok = login_as(&router, "reviewer@example.com", "Reviewer123!")
        .await
        .unwrap();
    let case = create_test_refund_case(&ctx, "CASE-TRACE-PROP", "wf-trace-prop", None, 4_500)
        .await
        .unwrap();
    let task = ctx
        .approvals
        .create(
            case.id,
            UserRole::RefundReviewer,
            Utc::now() + Duration::hours(1),
        )
        .await
        .unwrap();

    let (status, _, headers) = send_json(
        &router,
        Method::POST,
        &format!("/api/v1/approvals/{}/decision", task.id),
        Some(&reviewer_tok),
        &[("x-request-id", "trace-human-approve-999")],
        Some(json!({ "decision": "APPROVE", "note": "verified" })),
    )
    .await
    .unwrap();
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers["x-request-id"], "trace-human-approve-999");

    let dispatched = ctx.workflow_dispatcher.human_decisions();
    assert_eq!(dispatched.len(), 1);
    assert_eq!(dispatched[0].trace_id, "trace-human-approve-999");
}

#[tokio::test]
async fn approvals_queue_excludes_unlinked_workflow_attachments_for_terminal_case() {
    use domain::CaseAttachmentRepository as _;

    let (ctx, router) = setup_app(false).unwrap();
    seed_demo_data(&ctx.users, &ctx.orders).await.unwrap();
    let reviewer_tok = login_as(&router, "reviewer@example.com", "Reviewer123!")
        .await
        .unwrap();

    let case = create_test_refund_case(&ctx, "CASE-TERM-ATT", "wf-shared-att", None, 4_000)
        .await
        .unwrap();
    let case = ctx
        .cases
        .update_status_optimistic(case.id, case.version, RefundCaseStatus::Refunded, None)
        .await
        .unwrap();
    assert!(case.status.is_terminal());

    ctx.attachments
        .create(domain::CreateCaseAttachment {
            case_id: None,
            workflow_id: "wf-shared-att".to_owned(),
            customer_line_id: "U-DEMO-CUSTOMER".to_owned(),
            line_message_id: "msg-unlinked-term".to_owned(),
            content_type: "image/png".to_owned(),
            size_bytes: 16,
            sha256: "a".repeat(64),
            storage_key: "evidence/U-DEMO-CUSTOMER/unlinked.png".to_owned(),
        })
        .await
        .unwrap();
    ctx.approvals
        .create(
            case.id,
            UserRole::RefundReviewer,
            Utc::now() + Duration::hours(1),
        )
        .await
        .unwrap();

    let (status, body, _) = send_json(
        &router,
        Method::GET,
        "/api/v1/approvals",
        Some(&reviewer_tok),
        &[],
        None,
    )
    .await
    .unwrap();
    assert_eq!(status, StatusCode::OK);
    let rows = body.as_array().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["attachment_count"], 0);
}
