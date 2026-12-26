//! Role 3 & 4 Ingress: Axum Business API, LINE Webhook, AuthN/RBAC, and HITL Approval API.

pub mod bootstrap;
pub mod error;
pub mod handlers;
pub mod idempotency_guard;
pub mod middleware;
pub mod openapi;
pub mod rate_limiters;
pub mod session_router;
pub mod state;
pub mod workflow_port;

use axum::{
    Router,
    extract::DefaultBodyLimit,
    http::{HeaderName, HeaderValue, Method, StatusCode, header},
    middleware::from_fn,
    response::{IntoResponse, Response},
    routing::{get, patch, post},
};
use tower_http::{
    catch_panic::CatchPanicLayer,
    compression::CompressionLayer,
    cors::{AllowOrigin, CorsLayer},
    trace::TraceLayer,
};
use utoipa::OpenApi;
use utoipa_swagger_ui::SwaggerUi;

use crate::{
    error::ApiError,
    handlers::{
        approvals, auth, cases_audit, health, manual_review, mfa, notifications, ops, orders,
        refunds, users, webhooks,
    },
    middleware::{record_http_metrics, request_timeout, trace_and_security_headers},
    openapi::ApiDoc,
    state::AppState,
};

#[cfg(any(test, feature = "test-support"))]
pub use state::InMemoryTestContext;
pub use workflow_port::{
    RecordingWorkflowDispatcher, TemporalWorkflowDispatcher, WorkflowDispatcher,
};

const MAX_BODY_BYTES: usize = 256 * 1024;
const MAX_SIMULATOR_IMAGE_BODY_BYTES: usize = 8 * 1024 * 1024;

/// Builds the full Axum application router with security headers, limits, `OpenAPI`, and routes.
pub fn build_router(state: AppState) -> Router {
    let mut router = build_core_routes();

    if state.operational_endpoints.metrics {
        router = router.route("/metrics", get(health::metrics));
    }

    if state.operational_endpoints.ops_dashboard {
        router = router
            .route("/ops", get(ops::ops_dashboard))
            .route("/ops/assets/ops.css", get(ops::ops_css))
            .route("/ops/assets/ops.js", get(ops::ops_js))
            .route("/ops/assets/modules/{file}", get(ops::ops_module_js));
        if state.enable_line_simulator {
            router = router.route("/ops/assets/simulator.js", get(ops::ops_simulator_js));
        }
    }

    if state.enable_line_simulator {
        router = router
            .route(
                "/dev/line-simulator/send",
                post(webhooks::line_simulator_send),
            )
            .route(
                "/dev/line-simulator/send-image",
                post(webhooks::line_simulator_send_image)
                    .layer(DefaultBodyLimit::max(MAX_SIMULATOR_IMAGE_BODY_BYTES)),
            );
    }

    if state.operational_endpoints.swagger_ui {
        let mut openapi = ApiDoc::openapi();
        if !state.enable_line_simulator {
            openapi.paths.paths.remove("/dev/line-simulator/send");
            openapi.paths.paths.remove("/dev/line-simulator/send-image");
            if let Some(components) = openapi.components.as_mut() {
                for schema in [
                    "LineSimulatorRequest",
                    "LineSimulatorResponse",
                    "LineSimulatorImageRequest",
                    "LineSimulatorImageResponse",
                ] {
                    components.schemas.remove(schema);
                }
            }
        }
        router = router.merge(SwaggerUi::new("/swagger-ui").url("/api-docs/openapi.json", openapi));
    }

    let cors = build_cors_layer(&state.cors_allowed_origins);

    router
        .fallback(fallback_not_found)
        .layer(CatchPanicLayer::custom(handle_panic_response))
        .route_layer(from_fn(request_timeout))
        .route_layer(from_fn(record_http_metrics))
        .layer(from_fn(trace_and_security_headers))
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .layer(CompressionLayer::new())
        .layer(cors)
        .layer(
            TraceLayer::new_for_http().make_span_with(|req: &axum::http::Request<_>| {
                let span = tracing::info_span!(
                    "http_request",
                    method = %req.method(),
                    path = %req.uri().path(),
                    trace_id = tracing::field::Empty
                );
                let traceparent = req
                    .headers()
                    .get("traceparent")
                    .and_then(|v| v.to_str().ok());
                let tracestate = req
                    .headers()
                    .get("tracestate")
                    .and_then(|v| v.to_str().ok());
                infrastructure::attach_parent_trace_context(&span, traceparent, tracestate);
                span
            }),
        )
        .with_state(state)
}

async fn fallback_not_found(trace: crate::middleware::TraceId) -> Response {
    ApiError::not_found("route not found")
        .with_trace_id(trace.0)
        .into_response()
}

fn handle_panic_response(_err: Box<dyn std::any::Any + Send + 'static>) -> Response {
    ApiError::new(
        StatusCode::INTERNAL_SERVER_ERROR,
        "INTERNAL_ERROR",
        "internal server error",
    )
    .into_response()
}

fn build_core_routes() -> Router<AppState> {
    Router::new()
        .route("/healthz", get(health::healthz))
        .route("/readyz", get(health::readyz))
        .route("/webhooks/line", post(webhooks::line_webhook))
        .route("/api/v1/auth/login", post(auth::login))
        .route("/api/v1/auth/logout", post(auth::logout))
        .route("/api/v1/auth/mfa/status", get(mfa::mfa_status))
        .route("/api/v1/auth/mfa/enroll", post(mfa::mfa_enroll))
        .route("/api/v1/auth/mfa/verify", post(mfa::mfa_verify))
        .route("/api/v1/auth/mfa/disable", post(mfa::mfa_disable))
        .route(
            "/api/v1/users",
            get(users::list_users).post(users::create_user),
        )
        .route("/api/v1/users/{user_id}", patch(users::update_user))
        .route(
            "/api/v1/orders",
            get(orders::list_orders).post(orders::create_order),
        )
        .route("/api/v1/orders/{order_no}", get(orders::get_order))
        .route(
            "/api/v1/orders/{order_no}/eligibility",
            post(orders::check_eligibility),
        )
        .route(
            "/api/v1/internal/refunds/execute",
            post(refunds::execute_refund),
        )
        .route(
            "/api/v1/internal/refunds/{tx_id}/reconcile",
            post(refunds::reconcile_refund),
        )
        .route("/api/v1/approvals", get(approvals::list_pending_approvals))
        .route(
            "/api/v1/approvals/{task_id}/decision",
            post(approvals::submit_approval_decision),
        )
        .route("/api/v1/cases", get(cases_audit::list_cases))
        .route("/api/v1/cases/{case_id}", get(cases_audit::get_case))
        .route(
            "/api/v1/cases/{case_id}/transactions",
            get(cases_audit::list_case_transactions),
        )
        .route(
            "/api/v1/cases/{case_id}/manual-resolution",
            post(manual_review::resolve_manual_review_case),
        )
        .route(
            "/api/v1/cases/{case_id}/notifications",
            get(notifications::list_case_notifications),
        )
        .route(
            "/api/v1/notifications",
            get(notifications::list_notifications),
        )
        .route(
            "/api/v1/notifications/{notification_id}/retry",
            post(notifications::retry_notification),
        )
        .route(
            "/api/v1/cases/{case_id}/attachments",
            get(cases_audit::list_case_attachments),
        )
        .route(
            "/api/v1/attachments/{attachment_id}/content",
            get(cases_audit::get_attachment_content),
        )
        .route(
            "/api/v1/workflows/{workflow_id}/status",
            get(cases_audit::get_workflow_status),
        )
        .route("/api/v1/audit-logs", get(cases_audit::list_audit_logs))
        .route(
            "/api/v1/audit-logs/verify",
            get(cases_audit::verify_audit_logs),
        )
}

fn build_cors_layer(allowed_origins: &[String]) -> CorsLayer {
    let parsed_origins: Vec<HeaderValue> = allowed_origins
        .iter()
        .map(|origin| origin.trim())
        .filter(|origin| !origin.is_empty())
        .filter_map(|origin| HeaderValue::from_str(origin).ok())
        .collect();

    let layer = CorsLayer::new()
        .allow_methods([Method::GET, Method::POST, Method::PATCH, Method::OPTIONS])
        .allow_headers([
            header::AUTHORIZATION,
            header::CONTENT_TYPE,
            HeaderName::from_static("idempotency-key"),
            HeaderName::from_static("x-request-id"),
            HeaderName::from_static("traceparent"),
            HeaderName::from_static("tracestate"),
        ])
        .expose_headers([HeaderName::from_static("x-request-id"), header::RETRY_AFTER]);

    if parsed_origins.is_empty() {
        layer
    } else {
        layer.allow_origin(AllowOrigin::list(parsed_origins))
    }
}

#[cfg(test)]
mod tests {
    use axum::{body::Body, http::Request, http::StatusCode};
    use tower::ServiceExt;

    use super::*;

    #[tokio::test]
    async fn healthz_returns_ok_json() {
        let ctx = AppState::in_memory_for_test(
            "test-jwt-secret-must-be-at-least-32-bytes-long",
            "test-line-secret",
            true,
        )
        .unwrap();
        let app = build_router(ctx.state);
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/healthz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let body_bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let parsed: handlers::health::HealthResponse = serde_json::from_slice(&body_bytes).unwrap();
        assert_eq!(parsed.status, "ok");
        assert_eq!(parsed.service, "refund-api");
    }
}
