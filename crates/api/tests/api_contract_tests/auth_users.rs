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

        async fn set_pending_mfa_secret(
            &self,
            id: uuid::Uuid,
            _encrypted_secret: String,
        ) -> Result<User, DomainError> {
            Err(DomainError::NotFound(format!("user {id} not found")))
        }

        async fn enable_mfa(
            &self,
            id: uuid::Uuid,
            _verified_step: i64,
        ) -> Result<User, DomainError> {
            Err(DomainError::NotFound(format!("user {id} not found")))
        }

        async fn disable_mfa(&self, id: uuid::Uuid) -> Result<User, DomainError> {
            Err(DomainError::NotFound(format!("user {id} not found")))
        }

        async fn consume_mfa_step(&self, _id: uuid::Uuid, _step: i64) -> Result<bool, DomainError> {
            Ok(false)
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
            token_version: 1,
            mfa_enabled: false,
            mfa_totp_secret_enc: None,
            mfa_last_used_step: None,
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
async fn login_rate_limiter_isolates_by_ip_and_blocks_stuffing() {
    let mut ctx = AppState::in_memory_for_test(TEST_JWT_SECRET, TEST_LINE_SECRET, false).unwrap();
    ctx.state.login_rate_limiter =
        api::rate_limiters::LoginRateLimiter::new(2, std::time::Duration::from_secs(60));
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

#[tokio::test]
async fn login_returns_503_fail_closed_when_rate_limit_store_fails() {
    use api::rate_limiters::LoginRateLimiter;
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

#[tokio::test]
async fn password_reset_immediately_invalidates_existing_jwt() {
    let (ctx, router) = setup_app(false).unwrap();
    seed_demo_data(&ctx.users, &ctx.orders).await.unwrap();

    let admin_tok = login_as(&router, "admin@example.com", "Admin123!")
        .await
        .unwrap();
    let old_reviewer_tok = login_as(&router, "reviewer@example.com", "Reviewer123!")
        .await
        .unwrap();
    let reviewer = ctx
        .users
        .find_by_email("reviewer@example.com")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(reviewer.token_version, 1);

    let (before_st, _, _) = send_json(
        &router,
        Method::GET,
        "/api/v1/approvals",
        Some(&old_reviewer_tok),
        &[],
        None,
    )
    .await
    .unwrap();
    assert_eq!(before_st, StatusCode::OK);

    // Active-flag no-op patch does NOT increment token_version or revoke tokens.
    let (noop_st, _, _) = send_json(
        &router,
        Method::PATCH,
        &format!("/api/v1/users/{}", reviewer.id),
        Some(&admin_tok),
        &[],
        Some(json!({ "is_active": true })),
    )
    .await
    .unwrap();
    assert_eq!(noop_st, StatusCode::OK);
    let unchanged = ctx.users.find_by_id(reviewer.id).await.unwrap().unwrap();
    assert_eq!(unchanged.token_version, 1);

    // Password reset bumps token_version and immediately invalidates old_reviewer_tok.
    let (reset_st, _, _) = send_json(
        &router,
        Method::PATCH,
        &format!("/api/v1/users/{}", reviewer.id),
        Some(&admin_tok),
        &[],
        Some(json!({ "password": "NewReviewerPassword!2026" })),
    )
    .await
    .unwrap();
    assert_eq!(reset_st, StatusCode::OK);
    let bumped = ctx.users.find_by_id(reviewer.id).await.unwrap().unwrap();
    assert_eq!(bumped.token_version, 2);

    let (revoked_st, revoked_body, _) = send_json(
        &router,
        Method::GET,
        "/api/v1/approvals",
        Some(&old_reviewer_tok),
        &[],
        None,
    )
    .await
    .unwrap();
    assert_eq!(revoked_st, StatusCode::UNAUTHORIZED);
    assert_eq!(revoked_body["error"]["code"], "UNAUTHORIZED");

    let new_reviewer_tok = login_as(&router, "reviewer@example.com", "NewReviewerPassword!2026")
        .await
        .unwrap();
    let (after_st, _, _) = send_json(
        &router,
        Method::GET,
        "/api/v1/approvals",
        Some(&new_reviewer_tok),
        &[],
        None,
    )
    .await
    .unwrap();
    assert_eq!(after_st, StatusCode::OK);
}

#[tokio::test]
async fn login_rejects_oversized_email_and_password_with_400() {
    let (ctx, router) = setup_app(false).unwrap();
    seed_demo_data(&ctx.users, &ctx.orders).await.unwrap();

    let long_email = format!("{}@example.com", "a".repeat(300));
    let (email_st, _, _) = send_json(
        &router,
        Method::POST,
        "/api/v1/auth/login",
        None,
        &[],
        Some(json!({ "email": long_email, "password": "ValidPassword123!" })),
    )
    .await
    .unwrap();
    assert_eq!(email_st, StatusCode::BAD_REQUEST);

    let long_password = "p".repeat(200);
    let (pw_st, _, _) = send_json(
        &router,
        Method::POST,
        "/api/v1/auth/login",
        None,
        &[],
        Some(json!({ "email": "admin@example.com", "password": long_password })),
    )
    .await
    .unwrap();
    assert_eq!(pw_st, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn deactivation_and_role_change_bump_token_version_preventing_jwt_resurrection() {
    let (ctx, router) = setup_app(false).unwrap();
    seed_demo_data(&ctx.users, &ctx.orders).await.unwrap();

    let admin_tok = login_as(&router, "admin@example.com", "Admin123!")
        .await
        .unwrap();
    let reviewer_tok = login_as(&router, "reviewer@example.com", "Reviewer123!")
        .await
        .unwrap();
    let reviewer = ctx
        .users
        .find_by_email("reviewer@example.com")
        .await
        .unwrap()
        .unwrap();

    // Disable and re-enable without resetting password -> old JWT stays revoked.
    let (off_st, _, _) = send_json(
        &router,
        Method::PATCH,
        &format!("/api/v1/users/{}", reviewer.id),
        Some(&admin_tok),
        &[],
        Some(json!({ "is_active": false })),
    )
    .await
    .unwrap();
    assert_eq!(off_st, StatusCode::OK);
    let (on_st, _, _) = send_json(
        &router,
        Method::PATCH,
        &format!("/api/v1/users/{}", reviewer.id),
        Some(&admin_tok),
        &[],
        Some(json!({ "is_active": true })),
    )
    .await
    .unwrap();
    assert_eq!(on_st, StatusCode::OK);

    let (resurrect_st, _, _) = send_json(
        &router,
        Method::GET,
        "/api/v1/approvals",
        Some(&reviewer_tok),
        &[],
        None,
    )
    .await
    .unwrap();
    assert_eq!(resurrect_st, StatusCode::UNAUTHORIZED);
    let updated = ctx.users.find_by_id(reviewer.id).await.unwrap().unwrap();
    assert!(updated.token_version >= 2);
}
