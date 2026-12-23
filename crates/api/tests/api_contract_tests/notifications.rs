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
