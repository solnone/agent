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

fn minimal_png(idat_payload: &[u8]) -> Vec<u8> {
    let mut out = b"\x89PNG\r\n\x1A\n".to_vec();
    for (chunk_type, data) in [
        (b"IHDR", &[0u8; 13][..]),
        (b"IDAT", idat_payload),
        (b"IEND", &[][..]),
    ] {
        let len = u32::try_from(data.len()).unwrap_or(0);
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(chunk_type);
        out.extend_from_slice(data);
        out.extend_from_slice(&[0u8; 4]);
    }
    out
}

fn jpeg_with_exif_gps() -> Vec<u8> {
    let mut jpeg = vec![0xFF, 0xD8];
    let exif = b"Exif\0\0GPS:25.0330,121.5654";
    let len = u16::try_from(exif.len() + 2).unwrap_or(0);
    jpeg.extend_from_slice(&[0xFF, 0xE1]);
    jpeg.extend_from_slice(&len.to_be_bytes());
    jpeg.extend_from_slice(exif);
    jpeg.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x04, 0x01, 0x02, 0xAA, 0xBB, 0xFF, 0xD9]);
    jpeg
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

    let png_bytes = minimal_png(&[1, 2, 3, 4]);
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

    let png_b64 = BASE64_STANDARD.encode(minimal_png(&[1, 2, 3, 4]));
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
    let large_png = minimal_png(&vec![0u8; 300 * 1024]);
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
async fn line_webhook_recovers_from_expired_in_progress_idempotency_lease() {
    use domain::IdempotencyStore;
    use infrastructure::sha256_hex;

    let (ctx, router) = setup_app(false).unwrap();
    let event_id = "evt-crash-lease-001";
    let customer = "U-DEMO-CUSTOMER";
    let text = "我要退款 ORD-2026-001";
    let fingerprint = sha256_hex(format!("{event_id}:{customer}:{text}").as_bytes());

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

    let request = || {
        Request::builder()
            .method(Method::POST)
            .uri("/webhooks/line")
            .header("content-type", "application/json")
            .header("x-line-signature", &sig)
            .body(Body::from(payload.clone()))
            .unwrap()
    };

    let domain::IdempotencyBeginResult::Acquired { lease_token } = ctx
        .idempotency
        .begin("line:webhook", event_id, &fingerprint, 60)
        .await
        .unwrap()
    else {
        panic!("expected Acquired");
    };
    let pending = router.clone().oneshot(request()).await.unwrap();
    assert_eq!(pending.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(ctx.workflow_dispatcher.line_messages().len(), 0);

    // Model expiry without waiting for the lease timeout.
    ctx.idempotency
        .release("line:webhook", event_id, lease_token)
        .await
        .unwrap();
    ctx.idempotency
        .begin("line:webhook", event_id, &fingerprint, 0)
        .await
        .unwrap();

    let resp = router.clone().oneshot(request()).await.unwrap();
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
    let replay_resp = router.oneshot(request()).await.unwrap();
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
async fn line_webhook_rate_limits_per_customer_without_blocking_other_customers() {
    let mut ctx = AppState::in_memory_for_test(TEST_JWT_SECRET, TEST_LINE_SECRET, false).unwrap();
    ctx.state.webhook_rate_limiter =
        api::rate_limiters::CustomerWebhookRateLimiter::new(1, std::time::Duration::from_secs(60));
    let router = build_router(ctx.state);

    let payload = json!({
        "events": [
            {
                "type": "message",
                "webhookEventId": "evt-rl-a1",
                "source": { "userId": "U-CUST-A" },
                "message": { "type": "text", "text": "hello 1" }
            },
            {
                "type": "message",
                "webhookEventId": "evt-rl-a2",
                "source": { "userId": "U-CUST-A" },
                "message": { "type": "text", "text": "hello 2" }
            },
            {
                "type": "message",
                "webhookEventId": "evt-rl-b1",
                "source": { "userId": "U-CUST-B" },
                "message": { "type": "text", "text": "hello b" }
            }
        ]
    });
    let raw_bytes = serde_json::to_vec(&payload).unwrap();
    let (status, body) = send_signed_line_webhook(&router, &raw_bytes).await.unwrap();
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["processed"], 2);
    assert_eq!(body["deduplicated"], 0);
    assert_eq!(body["rate_limited"], 1);
    assert_eq!(ctx.workflow_dispatcher.line_messages().len(), 2);
}

#[tokio::test]
async fn line_simulator_returns_429_with_retry_after_when_rate_limited() {
    let mut ctx = AppState::in_memory_for_test(TEST_JWT_SECRET, TEST_LINE_SECRET, true).unwrap();
    ctx.state.webhook_rate_limiter =
        api::rate_limiters::CustomerWebhookRateLimiter::new(1, std::time::Duration::from_secs(60));
    let router = build_router(ctx.state);

    let (first_st, _, _) = send_json(
        &router,
        Method::POST,
        "/dev/line-simulator/send",
        None,
        &[],
        Some(json!({
            "customer_line_id": "U-SIM-RL",
            "text": "我要退款",
            "event_id": "evt-sim-rl-1"
        })),
    )
    .await
    .unwrap();
    assert_eq!(first_st, StatusCode::OK);

    let (second_st, second_body, second_headers) = send_json(
        &router,
        Method::POST,
        "/dev/line-simulator/send",
        None,
        &[],
        Some(json!({
            "customer_line_id": "U-SIM-RL",
            "text": "再傳一次",
            "event_id": "evt-sim-rl-2"
        })),
    )
    .await
    .unwrap();
    assert_eq!(second_st, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(second_body["error"]["code"], "RATE_LIMITED");
    assert!(second_headers.contains_key("retry-after"));
}

#[tokio::test]
async fn line_webhook_routes_fake_order_no_to_active_workflow_instead_of_spawning() {
    let (ctx, router) = setup_app(false).unwrap();
    let payload = json!({
        "events": [{
            "type": "message",
            "webhookEventId": "evt-fake-ord-1",
            "source": { "userId": "U-ATTACKER" },
            "message": { "type": "text", "text": "我要退 ORD-FAKE-999" }
        }]
    });
    let raw_bytes = serde_json::to_vec(&payload).unwrap();
    let (status, body) = send_signed_line_webhook(&router, &raw_bytes).await.unwrap();
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["processed"], 1);
    assert_eq!(body["workflow_ids"][0], "refund-U-ATTACKER-active");
    assert_eq!(
        ctx.workflow_dispatcher.line_messages()[0].workflow_id,
        "refund-U-ATTACKER-active"
    );
}

#[tokio::test]
async fn simulator_image_upload_strips_jpeg_exif_before_storage_and_audits() {
    use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
    use domain::{AttachmentStorage, AuditLogRepository};

    let (ctx, router) = setup_app(true).unwrap();
    seed_demo_data(&ctx.users, &ctx.orders).await.unwrap();

    let dirty_jpeg = jpeg_with_exif_gps();
    assert!(dirty_jpeg.windows(3).any(|w| w == b"GPS"));
    let dirty_b64 = BASE64_STANDARD.encode(&dirty_jpeg);

    let (st, body, _) = send_json(
        &router,
        Method::POST,
        "/dev/line-simulator/send-image",
        None,
        &[],
        Some(json!({
            "customer_line_id": "U-DEMO-CUSTOMER",
            "content_type": "image/jpeg",
            "content_base64": dirty_b64,
            "event_id": "evt-sim-exif-1",
            "message_id": "msg-sim-exif-1"
        })),
    )
    .await
    .unwrap();
    assert_eq!(st, StatusCode::OK);
    let att_id = uuid::Uuid::parse_str(body["attachment_id"].as_str().unwrap()).unwrap();
    let att = ctx.attachments.find_by_id(att_id).await.unwrap().unwrap();
    let stored = ctx
        .attachment_storage
        .get(&att.storage_key)
        .await
        .unwrap()
        .unwrap();
    assert!(!stored.windows(3).any(|w| w == b"GPS"));
    assert!(stored.len() < dirty_jpeg.len());

    let logs = ctx
        .audit_logs
        .list_by_entity("case_attachment", &att.id.to_string())
        .await
        .unwrap();
    assert_eq!(logs.len(), 1);
    assert_eq!(logs[0].payload_json["metadata_stripped"], true);
}

#[tokio::test]
async fn line_simulator_deduplicates_retry_without_consuming_rate_limit_quota() {
    let mut ctx = AppState::in_memory_for_test(TEST_JWT_SECRET, TEST_LINE_SECRET, true).unwrap();
    ctx.state.webhook_rate_limiter =
        api::rate_limiters::CustomerWebhookRateLimiter::new(1, std::time::Duration::from_secs(60));
    let router = build_router(ctx.state);

    let (first_st, first_body, _) = send_json(
        &router,
        Method::POST,
        "/dev/line-simulator/send",
        None,
        &[],
        Some(json!({
            "customer_line_id": "U-SIM-DEDUP",
            "text": "我要退款",
            "event_id": "evt-sim-dedup-1"
        })),
    )
    .await
    .unwrap();
    assert_eq!(first_st, StatusCode::OK);
    assert_eq!(first_body["deduplicated"], false);

    // Retrying the same event_id succeeds as deduplicated instead of burning the 1-event budget.
    let (retry_st, retry_body, _) = send_json(
        &router,
        Method::POST,
        "/dev/line-simulator/send",
        None,
        &[],
        Some(json!({
            "customer_line_id": "U-SIM-DEDUP",
            "text": "我要退款",
            "event_id": "evt-sim-dedup-1"
        })),
    )
    .await
    .unwrap();
    assert_eq!(retry_st, StatusCode::OK);
    assert_eq!(retry_body["deduplicated"], true);
    assert_eq!(ctx.workflow_dispatcher.line_messages().len(), 1);

    // A genuinely new event still hits the rate limit.
    let (second_st, _, _) = send_json(
        &router,
        Method::POST,
        "/dev/line-simulator/send",
        None,
        &[],
        Some(json!({
            "customer_line_id": "U-SIM-DEDUP",
            "text": "第二則訊息",
            "event_id": "evt-sim-dedup-2"
        })),
    )
    .await
    .unwrap();
    assert_eq!(second_st, StatusCode::TOO_MANY_REQUESTS);
}
