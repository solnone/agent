#![allow(unused_imports, dead_code)]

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

pub(crate) type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

pub(crate) const TEST_JWT_SECRET: &str = "test-jwt-secret-must-be-at-least-32-bytes-long";
pub(crate) const TEST_LINE_SECRET: &str = "test-line-channel-secret";

pub(crate) fn setup_app(enable_simulator: bool) -> TestResult<(InMemoryTestContext, Router)> {
    let ctx = AppState::in_memory_for_test(TEST_JWT_SECRET, TEST_LINE_SECRET, enable_simulator)?;
    let router = build_router(ctx.state.clone());
    Ok((ctx, router))
}

pub(crate) async fn send_json(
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

pub(crate) async fn login_as(router: &Router, email: &str, password: &str) -> TestResult<String> {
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

pub(crate) async fn seed_rbac_approval_task(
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

pub(crate) async fn create_test_refund_case(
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

pub(crate) async fn send_signed_line_webhook(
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

pub(crate) async fn seed_manual_review_case(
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
