//! `Criterion` microbenchmarks for deterministic refund hot paths.

use chrono::{Duration, Utc};
use criterion::{Criterion, black_box, criterion_group, criterion_main};
use domain::{
    ActorType, AuditLogEntry, Currency, Money, Order, OrderStatus, RefundPolicyConfig, UserRole,
    evaluate_refund_eligibility,
};
use infrastructure::{
    AuditHashInput, GENESIS_HASH, JwtService, compute_entry_hash, compute_line_signature,
    verify_audit_chain, verify_line_signature,
};
use secrecy::SecretString;
use serde_json::json;
use uuid::Uuid;

fn bench_line_hmac_verify(c: &mut Criterion) {
    let secret = SecretString::from("bench-line-channel-secret-32-bytes".to_owned());
    let body = br#"{"destination":"U12345","events":[{"type":"message","webhookEventId":"evt-bench-1","replyToken":"tok-1","source":{"userId":"U-DEMO-CUSTOMER"},"message":{"type":"text","text":"ORD-2026-001 refund"}}]}"#;
    let Ok(sig) = compute_line_signature(&secret, body) else {
        return;
    };

    c.bench_function("line_hmac_sha256_verify", |b| {
        b.iter(|| {
            let valid =
                verify_line_signature(black_box(&secret), black_box(body), black_box(sig.as_str()));
            black_box(valid)
        });
    });
}

fn bench_jwt_issue_and_verify(c: &mut Criterion) {
    let secret = SecretString::from("bench-jwt-secret-must-be-at-least-32-bytes".to_owned());
    let Ok(jwt) = JwtService::new(secret) else {
        return;
    };
    let user_id = Uuid::now_v7();

    c.bench_function("jwt_issue_and_verify", |b| {
        b.iter(|| {
            let Ok(tok) = jwt.issue_token(
                black_box(user_id),
                black_box("reviewer@example.com"),
                black_box(UserRole::RefundReviewer),
                3_600,
            ) else {
                return;
            };
            let claims = jwt.verify_token(black_box(&tok));
            let _ = black_box(claims);
        });
    });
}

fn build_audit_entries(count: usize) -> Option<Vec<AuditLogEntry>> {
    let base_time = Utc::now();
    let payload = json!({"order_no": "ORD-2026-001", "amount_minor": 3_500});
    let mut entries = Vec::with_capacity(count);
    let mut prev_hash = GENESIS_HASH.to_owned();

    for idx in 1..=count {
        let id = i64::try_from(idx).ok()?;
        let created_at =
            chrono::DateTime::from_timestamp_millis(base_time.timestamp_millis() + id)?;
        let entry_hash = compute_entry_hash(&AuditHashInput {
            prev_hash: &prev_hash,
            trace_id: "trace-bench",
            workflow_id: Some("wf-bench"),
            entity_type: "refund_case",
            entity_id: "case-bench",
            actor_type: ActorType::System,
            actor_id: "bench-worker",
            action: "REFUND_BENCH_STEP",
            payload_json: &payload,
            created_at,
        })
        .ok()?;
        entries.push(AuditLogEntry {
            id,
            shard_id: 0,
            trace_id: "trace-bench".to_owned(),
            workflow_id: Some("wf-bench".to_owned()),
            entity_type: "refund_case".to_owned(),
            entity_id: "case-bench".to_owned(),
            actor_type: ActorType::System,
            actor_id: "bench-worker".to_owned(),
            action: "REFUND_BENCH_STEP".to_owned(),
            payload_json: payload.clone(),
            prev_hash: prev_hash.clone(),
            entry_hash: entry_hash.clone(),
            created_at,
        });
        prev_hash = entry_hash;
    }

    Some(entries)
}

fn bench_audit_chain_100(c: &mut Criterion) {
    let Some(entries) = build_audit_entries(100) else {
        return;
    };

    c.bench_function("audit_hash_chain_verify_100_entries", |b| {
        b.iter(|| {
            let res = verify_audit_chain(black_box(&entries));
            let _ = black_box(res);
        });
    });
}

fn bench_refund_eligibility_policy(c: &mut Criterion) {
    let policy = RefundPolicyConfig::default();
    let now = Utc::now();
    let Ok(amount) = Money::new(3_500, Currency::Twd) else {
        return;
    };
    let order = Order {
        id: Uuid::now_v7(),
        order_no: "ORD-BENCH-001".to_owned(),
        customer_line_id: "U-BENCH".to_owned(),
        amount,
        refunded: Money::zero(Currency::Twd),
        status: OrderStatus::Shipping,
        shipped_at: Some(now - Duration::hours(2)),
        created_at: now - Duration::days(1),
        updated_at: now,
    };

    c.bench_function("refund_eligibility_policy_eval", |b| {
        b.iter(|| {
            let res = evaluate_refund_eligibility(
                black_box(&policy),
                black_box(&order),
                black_box(amount),
                black_box(now),
                black_box(1),
            );
            let _ = black_box(res);
        });
    });
}

criterion_group!(
    benches,
    bench_line_hmac_verify,
    bench_jwt_issue_and_verify,
    bench_audit_chain_100,
    bench_refund_eligibility_policy
);
criterion_main!(benches);
