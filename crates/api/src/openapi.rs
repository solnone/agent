//! `OpenAPI` 3.1 specification and Bearer JWT security scheme definition.

use utoipa::{
    Modify, OpenApi,
    openapi::security::{HttpAuthScheme, HttpBuilder, SecurityScheme},
};

use crate::{
    error::{ErrorBody, ErrorEnvelope},
    handlers::{
        approvals::{ApprovalDecisionRequest, ApprovalTaskDto},
        auth::{LoginRequest, LoginResponse, LogoutResponse},
        cases_audit::{
            AuditLogDto, AuditVerifyResponse, CaseAttachmentDto, RefundCaseDto,
            RefundTransactionDto, WorkflowStatusResponse,
        },
        health::{HealthResponse, ReadyResponse},
        manual_review::{ManualResolveCaseRequest, ManualResolveCaseResponse},
        mfa::{
            MfaDisableRequest, MfaEnrollResponse, MfaStatusResponse, MfaToggleResponse,
            MfaVerifyRequest,
        },
        notifications::NotificationOutboxDto,
        orders::{CreateOrderRequest, EligibilityRequest, EligibilityResponseDto, OrderDto},
        refunds::{ExecuteRefundRequest, RefundExecutionResponse},
        users::{CreateUserRequest, UpdateUserRequest, UserDto},
        webhooks::{
            LineSimulatorImageRequest, LineSimulatorImageResponse, LineSimulatorRequest,
            LineSimulatorResponse, LineWebhookResponse,
        },
    },
};

struct BearerSecurityAddon;

impl Modify for BearerSecurityAddon {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        if let Some(components) = openapi.components.as_mut() {
            components.add_security_scheme(
                "bearer_auth",
                SecurityScheme::Http(
                    HttpBuilder::new()
                        .scheme(HttpAuthScheme::Bearer)
                        .bearer_format("JWT")
                        .build(),
                ),
            );
        }
    }
}

/// Compiled `OpenAPI` document served at `/api-docs/openapi.json` and `/swagger-ui`.
#[derive(OpenApi)]
#[openapi(
    info(
        title = "LINE AI Refund Agent Business API",
        version = "0.1.0",
        description = "Production-grade Rust API implementing Role 3 (Business Rules & Idempotency) and Role 4 (Human-in-the-Loop Approvals & Audit)."
    ),
    modifiers(&BearerSecurityAddon),
    paths(
        crate::handlers::health::healthz,
        crate::handlers::health::readyz,
        crate::handlers::auth::login,
        crate::handlers::auth::logout,
        crate::handlers::mfa::mfa_status,
        crate::handlers::mfa::mfa_enroll,
        crate::handlers::mfa::mfa_verify,
        crate::handlers::mfa::mfa_disable,
        crate::handlers::users::list_users,
        crate::handlers::users::create_user,
        crate::handlers::users::update_user,
        crate::handlers::orders::list_orders,
        crate::handlers::orders::create_order,
        crate::handlers::orders::get_order,
        crate::handlers::orders::check_eligibility,
        crate::handlers::refunds::execute_refund,
        crate::handlers::refunds::reconcile_refund,
        crate::handlers::approvals::list_pending_approvals,
        crate::handlers::approvals::submit_approval_decision,
        crate::handlers::cases_audit::list_cases,
        crate::handlers::cases_audit::get_case,
        crate::handlers::cases_audit::list_case_transactions,
        crate::handlers::manual_review::resolve_manual_review_case,
        crate::handlers::notifications::list_notifications,
        crate::handlers::notifications::list_case_notifications,
        crate::handlers::notifications::retry_notification,
        crate::handlers::cases_audit::list_case_attachments,
        crate::handlers::cases_audit::get_attachment_content,
        crate::handlers::cases_audit::get_workflow_status,
        crate::handlers::cases_audit::list_audit_logs,
        crate::handlers::cases_audit::verify_audit_logs,
        crate::handlers::webhooks::line_webhook,
        crate::handlers::webhooks::line_simulator_send,
        crate::handlers::webhooks::line_simulator_send_image,
    ),
    components(schemas(
        ErrorBody,
        ErrorEnvelope,
        HealthResponse,
        ReadyResponse,
        LoginRequest,
        LoginResponse,
        LogoutResponse,
        MfaStatusResponse,
        MfaEnrollResponse,
        MfaVerifyRequest,
        MfaDisableRequest,
        MfaToggleResponse,
        UserDto,
        CreateUserRequest,
        UpdateUserRequest,
        OrderDto,
        CreateOrderRequest,
        EligibilityRequest,
        EligibilityResponseDto,
        ExecuteRefundRequest,
        RefundExecutionResponse,
        ApprovalTaskDto,
        ApprovalDecisionRequest,
        RefundCaseDto,
        RefundTransactionDto,
        ManualResolveCaseRequest,
        ManualResolveCaseResponse,
        NotificationOutboxDto,
        CaseAttachmentDto,
        WorkflowStatusResponse,
        AuditLogDto,
        AuditVerifyResponse,
        LineWebhookResponse,
        LineSimulatorRequest,
        LineSimulatorResponse,
        LineSimulatorImageRequest,
        LineSimulatorImageResponse,
    ))
)]
pub struct ApiDoc;
