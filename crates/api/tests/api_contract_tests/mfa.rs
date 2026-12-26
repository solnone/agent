//! Router-level contract tests for RFC 6238 TOTP MFA enrollment, anti-replay, admin reset,
//! mandatory role policy enforcement, and `/ops` module asset delivery.

use api::build_router;
use axum::{
    Router,
    http::{Method, StatusCode},
};
use chrono::Utc;
use domain::{AuditLogRepository, UserRepository};
use infrastructure::{
    compute_totp_at_step, decode_base32_nopad, seed_demo_data, totp_step_for_unix_secs,
};
use serde_json::json;

use crate::support::*;

fn current_totp(secret_base32: &str, step_offset: i64) -> TestResult<String> {
    let secret = decode_base32_nopad(secret_base32)?;
    let step = totp_step_for_unix_secs(Utc::now().timestamp()) + step_offset;
    Ok(compute_totp_at_step(&secret, step)?)
}

async fn enroll_and_enable_mfa(router: &Router, bearer_tok: &str) -> TestResult<String> {
    let (enroll_st, enroll_body, _) = send_json(
        router,
        Method::POST,
        "/api/v1/auth/mfa/enroll",
        Some(bearer_tok),
        &[],
        None,
    )
    .await?;
    assert_eq!(enroll_st, StatusCode::OK);
    let secret_b32 = enroll_body["secret_base32"]
        .as_str()
        .ok_or("missing secret_base32")?
        .to_owned();
    assert!(
        enroll_body["otpauth_uri"]
            .as_str()
            .is_some_and(|uri| uri.starts_with("otpauth://totp/"))
    );

    // Reject a non-matching code when possible (000000 could theoretically match once in 10^6).
    let (bad_st, bad_body, _) = send_json(
        router,
        Method::POST,
        "/api/v1/auth/mfa/verify",
        Some(bearer_tok),
        &[],
        Some(json!({ "totp_code": "000000" })),
    )
    .await?;
    if bad_st != StatusCode::OK {
        assert_eq!(bad_st, StatusCode::UNAUTHORIZED);
        assert_eq!(bad_body["error"]["code"], "INVALID_MFA_CODE");
    }

    // Use previous step (-1) so step 0 stays free for login and step +1 stays free for disable.
    let enroll_code = current_totp(&secret_b32, -1)?;
    let (verify_st, verify_body, _) = send_json(
        router,
        Method::POST,
        "/api/v1/auth/mfa/verify",
        Some(bearer_tok),
        &[],
        Some(json!({ "totp_code": enroll_code })),
    )
    .await?;
    assert_eq!(verify_st, StatusCode::OK);
    assert_eq!(verify_body["mfa_enabled"], true);
    Ok(secret_b32)
}

async fn assert_mfa_audit_clean(
    ctx: &api::InMemoryTestContext,
    forbidden_secrets: &[&str],
) -> TestResult {
    let entries = ctx.audit_logs.list_all_ordered(100).await?;
    infrastructure::verify_audit_chain(&entries)?;
    for entry in &entries {
        let serialized = serde_json::to_string(&entry.payload_json)?;
        for secret in forbidden_secrets {
            assert!(!serialized.contains(secret));
        }
    }
    Ok(())
}

async fn assert_mfa_login_anti_replay_and_disable(
    router: &Router,
    email: &str,
    password: &str,
    secret_b32: &str,
) -> TestResult<(String, String)> {
    let (req_st, req_body, _) = send_json(
        router,
        Method::POST,
        "/api/v1/auth/login",
        None,
        &[],
        Some(json!({ "email": email, "password": password })),
    )
    .await?;
    assert_eq!(req_st, StatusCode::UNAUTHORIZED);
    assert_eq!(req_body["error"]["code"], "MFA_REQUIRED");

    let login_code = current_totp(secret_b32, 0)?;
    let (login_st, login_body, _) = send_json(
        router,
        Method::POST,
        "/api/v1/auth/login",
        None,
        &[],
        Some(json!({ "email": email, "password": password, "totp_code": login_code })),
    )
    .await?;
    assert_eq!(login_st, StatusCode::OK);
    assert_eq!(login_body["mfa_enabled"], true);
    let mfa_tok = login_body["access_token"]
        .as_str()
        .ok_or("missing access_token")?
        .to_owned();

    let (replay_st, replay_body, _) = send_json(
        router,
        Method::POST,
        "/api/v1/auth/login",
        None,
        &[],
        Some(json!({ "email": email, "password": password, "totp_code": login_code })),
    )
    .await?;
    assert_eq!(replay_st, StatusCode::UNAUTHORIZED);
    assert_eq!(replay_body["error"]["code"], "INVALID_MFA_CODE");

    let disable_code = current_totp(secret_b32, 1)?;
    let (bad_pw_st, bad_pw_body, _) = send_json(
        router,
        Method::POST,
        "/api/v1/auth/mfa/disable",
        Some(&mfa_tok),
        &[],
        Some(json!({ "password": "WrongPassword!", "totp_code": disable_code })),
    )
    .await?;
    assert_eq!(bad_pw_st, StatusCode::UNAUTHORIZED);
    assert_eq!(bad_pw_body["error"]["code"], "INVALID_MFA_CREDENTIALS");

    let (bad_totp_st, bad_totp_body, _) = send_json(
        router,
        Method::POST,
        "/api/v1/auth/mfa/disable",
        Some(&mfa_tok),
        &[],
        Some(json!({ "password": password, "totp_code": "000000" })),
    )
    .await?;
    assert_eq!(bad_totp_st, StatusCode::UNAUTHORIZED);
    assert_eq!(bad_totp_body["error"]["code"], "INVALID_MFA_CREDENTIALS");
    assert_eq!(
        bad_pw_body["error"]["message"],
        bad_totp_body["error"]["message"]
    );

    let (disable_st, disable_body, _) = send_json(
        router,
        Method::POST,
        "/api/v1/auth/mfa/disable",
        Some(&mfa_tok),
        &[],
        Some(json!({ "password": password, "totp_code": disable_code })),
    )
    .await?;
    assert_eq!(disable_st, StatusCode::OK);
    assert_eq!(disable_body["mfa_enabled"], false);
    Ok((login_code, disable_code))
}

#[tokio::test]
async fn mfa_full_lifecycle_enforces_totp_anti_replay_and_dual_factor_disable() {
    let (ctx, router) = setup_app(false).unwrap();
    seed_demo_data(&ctx.users, &ctx.orders).await.unwrap();

    let reviewer_tok = login_as(&router, "reviewer@example.com", "Reviewer123!")
        .await
        .unwrap();

    let (status_code, status_body, _) = send_json(
        &router,
        Method::GET,
        "/api/v1/auth/mfa/status",
        Some(&reviewer_tok),
        &[],
        None,
    )
    .await
    .unwrap();
    assert_eq!(status_code, StatusCode::OK);
    assert_eq!(status_body["mfa_enabled"], false);
    assert_eq!(status_body["has_pending_enrollment"], false);

    let secret_b32 = enroll_and_enable_mfa(&router, &reviewer_tok).await.unwrap();
    let stored = ctx
        .users
        .find_by_email("reviewer@example.com")
        .await
        .unwrap()
        .unwrap();
    let enc = stored.mfa_totp_secret_enc.unwrap();
    assert!(enc.starts_with("v1:"));
    assert!(!enc.contains(&secret_b32));

    // Enabling MFA bumps token_version, invalidating the pre-MFA JWT.
    let (stale_st, _, _) = send_json(
        &router,
        Method::GET,
        "/api/v1/approvals",
        Some(&reviewer_tok),
        &[],
        None,
    )
    .await
    .unwrap();
    assert_eq!(stale_st, StatusCode::UNAUTHORIZED);

    let (login_code, disable_code) = assert_mfa_login_anti_replay_and_disable(
        &router,
        "reviewer@example.com",
        "Reviewer123!",
        &secret_b32,
    )
    .await
    .unwrap();

    assert_mfa_audit_clean(&ctx, &[&secret_b32, &login_code, &disable_code])
        .await
        .unwrap();
}

#[tokio::test]
async fn mfa_admin_reset_clears_enrollment_and_forbids_self_reset() {
    let (ctx, router) = setup_app(false).unwrap();
    seed_demo_data(&ctx.users, &ctx.orders).await.unwrap();

    let admin_tok = login_as(&router, "admin@example.com", "Admin123!")
        .await
        .unwrap();
    let admin = ctx
        .users
        .find_by_email("admin@example.com")
        .await
        .unwrap()
        .unwrap();
    let reviewer = ctx
        .users
        .find_by_email("reviewer@example.com")
        .await
        .unwrap()
        .unwrap();

    // Admin self reset_mfa -> 409 Conflict.
    let (self_st, _, _) = send_json(
        &router,
        Method::PATCH,
        &format!("/api/v1/users/{}", admin.id),
        Some(&admin_tok),
        &[],
        Some(json!({ "reset_mfa": true })),
    )
    .await
    .unwrap();
    assert_eq!(self_st, StatusCode::CONFLICT);

    let rev_tok = login_as(&router, "reviewer@example.com", "Reviewer123!")
        .await
        .unwrap();
    let _ = enroll_and_enable_mfa(&router, &rev_tok).await.unwrap();

    // Admin resets reviewer MFA -> clears mfa_enabled and allows password-only login again.
    let (reset_st, reset_body, _) = send_json(
        &router,
        Method::PATCH,
        &format!("/api/v1/users/{}", reviewer.id),
        Some(&admin_tok),
        &[],
        Some(json!({ "reset_mfa": true })),
    )
    .await
    .unwrap();
    assert_eq!(reset_st, StatusCode::OK);
    assert_eq!(reset_body["mfa_enabled"], false);

    let (relogin_st, relogin_body, _) = send_json(
        &router,
        Method::POST,
        "/api/v1/auth/login",
        None,
        &[],
        Some(json!({ "email": "reviewer@example.com", "password": "Reviewer123!" })),
    )
    .await
    .unwrap();
    assert_eq!(relogin_st, StatusCode::OK);
    assert_eq!(relogin_body["mfa_enabled"], false);
}

#[tokio::test]
async fn require_mfa_policy_blocks_privileged_endpoints_until_enrolled_and_serves_ops_asset() {
    let (mut ctx, _) = setup_app(false).unwrap();
    ctx.state.require_mfa_for_privileged_roles = true;
    seed_demo_data(&ctx.users, &ctx.orders).await.unwrap();
    let router = build_router(ctx.state);

    // Unenrolled ADMIN can log in, receiving mfa_setup_required=true.
    let (initial_st, initial_body, _) = send_json(
        &router,
        Method::POST,
        "/api/v1/auth/login",
        None,
        &[],
        Some(json!({ "email": "admin@example.com", "password": "Admin123!" })),
    )
    .await
    .unwrap();
    assert_eq!(initial_st, StatusCode::OK);
    assert_eq!(initial_body["mfa_setup_required"], true);
    let setup_tok = initial_body["access_token"].as_str().unwrap().to_owned();

    // Privileged endpoints are blocked with 403 MFA_ENROLLMENT_REQUIRED.
    let (blocked_st, blocked_body, _) = send_json(
        &router,
        Method::GET,
        "/api/v1/users",
        Some(&setup_tok),
        &[],
        None,
    )
    .await
    .unwrap();
    assert_eq!(blocked_st, StatusCode::FORBIDDEN);
    assert_eq!(blocked_body["error"]["code"], "MFA_ENROLLMENT_REQUIRED");

    // Self-service enrollment still works under the restricted setup JWT.
    let secret = enroll_and_enable_mfa(&router, &setup_tok).await.unwrap();

    // Re-login with TOTP yields unrestricted ADMIN access.
    let (enrolled_st, enrolled_body, _) = send_json(
        &router,
        Method::POST,
        "/api/v1/auth/login",
        None,
        &[],
        Some(json!({
            "email": "admin@example.com",
            "password": "Admin123!",
            "totp_code": current_totp(&secret, 0).unwrap()
        })),
    )
    .await
    .unwrap();
    assert_eq!(enrolled_st, StatusCode::OK);
    assert_eq!(enrolled_body["mfa_setup_required"], false);
    let full_tok = enrolled_body["access_token"].as_str().unwrap().to_owned();

    let (ok_st, _, _) = send_json(
        &router,
        Method::GET,
        "/api/v1/users",
        Some(&full_tok),
        &[],
        None,
    )
    .await
    .unwrap();
    assert_eq!(ok_st, StatusCode::OK);

    // Ops MFA ES module asset is served cleanly.
    let (asset_st, asset_body, _) = send_json(
        &router,
        Method::GET,
        "/ops/assets/modules/mfa.js",
        None,
        &[],
        None,
    )
    .await
    .unwrap();
    assert_eq!(asset_st, StatusCode::OK);
    assert!(asset_body.as_str().unwrap().contains("openMfaDialog"));
}

#[tokio::test]
async fn mfa_live_middleware_blocks_pre_policy_jwt_and_unverified_mfa_session() {
    let (mut ctx, router_before) = setup_app(false).unwrap();
    seed_demo_data(&ctx.users, &ctx.orders).await.unwrap();

    // Admin logs in while require_mfa_for_privileged_roles = false.
    let pre_policy_tok = login_as(&router_before, "admin@example.com", "Admin123!")
        .await
        .unwrap();

    // Enable mandatory MFA policy without re-issuing the JWT; live DB check must block it.
    ctx.state.require_mfa_for_privileged_roles = true;
    let router_after = build_router(ctx.state.clone());

    let (blocked_st, blocked_body, _) = send_json(
        &router_after,
        Method::GET,
        "/api/v1/users",
        Some(&pre_policy_tok),
        &[],
        None,
    )
    .await
    .unwrap();
    assert_eq!(blocked_st, StatusCode::FORBIDDEN);
    assert_eq!(blocked_body["error"]["code"], "MFA_ENROLLMENT_REQUIRED");

    // Self-service MFA status stays reachable so the operator can enroll.
    let (status_st, status_body, _) = send_json(
        &router_after,
        Method::GET,
        "/api/v1/auth/mfa/status",
        Some(&pre_policy_tok),
        &[],
        None,
    )
    .await
    .unwrap();
    assert_eq!(status_st, StatusCode::OK);
    assert_eq!(status_body["mfa_setup_required"], true);

    // Enroll MFA, then mint a token with mfa_verified=false matching current token_version:
    // middleware must reject it with 401.
    let _ = enroll_and_enable_mfa(&router_after, &pre_policy_tok)
        .await
        .unwrap();
    let admin = ctx
        .users
        .find_by_email("admin@example.com")
        .await
        .unwrap()
        .unwrap();
    assert!(admin.mfa_enabled);
    let unverified_tok = ctx
        .state
        .jwt_service
        .issue_token_for_user_with_mfa(&admin, 3600, false, false)
        .unwrap();
    let (unverified_st, _, _) = send_json(
        &router_after,
        Method::GET,
        "/api/v1/users",
        Some(&unverified_tok),
        &[],
        None,
    )
    .await
    .unwrap();
    assert_eq!(unverified_st, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn mfa_endpoints_enforce_rate_limits_password_length_and_failure_audits() {
    use api::rate_limiters::MfaRateLimiter;
    use std::time::Duration;

    let (mut ctx, _) = setup_app(false).unwrap();
    ctx.state.mfa_rate_limiter = MfaRateLimiter::new(3, Duration::from_secs(60));
    seed_demo_data(&ctx.users, &ctx.orders).await.unwrap();
    let router = build_router(ctx.state.clone());

    let reviewer_tok = login_as(&router, "reviewer@example.com", "Reviewer123!")
        .await
        .unwrap();

    // Start enrollment and send one bad TOTP -> 401 + USER_MFA_VERIFY_FAILED audit log.
    let (enroll_st, _, _) = send_json(
        &router,
        Method::POST,
        "/api/v1/auth/mfa/enroll",
        Some(&reviewer_tok),
        &[],
        None,
    )
    .await
    .unwrap();
    assert_eq!(enroll_st, StatusCode::OK);

    let (bad_verify_st, _, _) = send_json(
        &router,
        Method::POST,
        "/api/v1/auth/mfa/verify",
        Some(&reviewer_tok),
        &[],
        Some(json!({ "totp_code": "000000" })),
    )
    .await
    .unwrap();
    if bad_verify_st != StatusCode::OK {
        let entries = ctx.audit_logs.list_all_ordered(100).await.unwrap();
        assert!(entries.iter().any(|e| e.action == "USER_MFA_VERIFY_FAILED"));
    }

    // Oversized password on disable -> 400 before Argon2 verification.
    let oversized_pw = "a".repeat(infrastructure::MAX_USER_PASSWORD_LEN + 1);
    let (bad_pw_len_st, _, _) = send_json(
        &router,
        Method::POST,
        "/api/v1/auth/mfa/disable",
        Some(&reviewer_tok),
        &[],
        Some(json!({ "password": oversized_pw, "totp_code": "123456" })),
    )
    .await
    .unwrap();
    assert_eq!(bad_pw_len_st, StatusCode::BAD_REQUEST);

    // Third attempt consumes budget; fourth returns 429 RATE_LIMITED with Retry-After.
    let _ = send_json(
        &router,
        Method::POST,
        "/api/v1/auth/mfa/verify",
        Some(&reviewer_tok),
        &[],
        Some(json!({ "totp_code": "111111" })),
    )
    .await
    .unwrap();
    let (limited_st, limited_body, limited_headers) = send_json(
        &router,
        Method::POST,
        "/api/v1/auth/mfa/verify",
        Some(&reviewer_tok),
        &[],
        Some(json!({ "totp_code": "222222" })),
    )
    .await
    .unwrap();
    assert_eq!(limited_st, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(limited_body["error"]["code"], "RATE_LIMITED");
    assert!(limited_headers.contains_key(axum::http::header::RETRY_AFTER));
}
