//! Role 3 internal endpoints: idempotent refund execution & timeout reconciliation.

use axum::{
    Json,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::Response,
};
use domain::{GatewayError, RefundTransaction, UserRole};
use infrastructure::{
    AuthClaims, ExecuteRefundCommand, ExecuteRefundOutcome, ReconcileRefundCommand,
    ReconcileRefundOutcome, RefundExecutionError,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::{
    error::{ApiError, ErrorEnvelope},
    handlers::common::{
        REFUND_INTERNAL_ROLES, REFUND_RECONCILE_ROLES, actor_type_for_role, load_case, parse_money,
    },
    idempotency_guard::{extract_required_idempotency_key, run_idempotent},
    middleware::{AuthenticatedUser, TraceId, require_role},
    state::AppState,
};

const REFUND_EXECUTE_SCOPE: &str = "api:refund:execute";

/// Request payload to execute an approved refund transaction.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ExecuteRefundRequest {
    pub case_id: Uuid,
    pub order_no: String,
    pub amount_minor: i64,
    pub currency: String,
    pub reason: String,
}

/// Response payload for refund execution or reconciliation.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct RefundExecutionResponse {
    pub tx_id: Uuid,
    pub case_id: Uuid,
    pub provider_idempotency_key: String,
    pub status: String,
    pub provider_tx_id: Option<String>,
    pub order_status: String,
    pub reconciliation_outcome: Option<String>,
}

impl RefundExecutionResponse {
    fn from_tx(
        tx: RefundTransaction,
        case_id: Uuid,
        order_status: impl Into<String>,
        reconciliation_outcome: Option<&str>,
    ) -> Self {
        Self {
            tx_id: tx.id,
            case_id,
            provider_idempotency_key: tx.provider_idempotency_key,
            status: tx.status.as_str().to_owned(),
            provider_tx_id: tx.provider_tx_id,
            order_status: order_status.into(),
            reconciliation_outcome: reconciliation_outcome.map(str::to_owned),
        }
    }
}

fn timeout_reconcile_required_error(
    tx: &RefundTransaction,
    message: impl Into<String>,
    trace_id: &str,
) -> ApiError {
    ApiError::new(
        StatusCode::GATEWAY_TIMEOUT,
        "GATEWAY_TIMEOUT_RECONCILE_REQUIRED",
        message,
    )
    .with_trace_id(trace_id)
    .with_details(json!({
        "tx_id": tx.id,
        "provider_idempotency_key": tx.provider_idempotency_key,
        "reconciliation_required": true,
    }))
}

fn map_execution_error(err: RefundExecutionError, trace_id: &str) -> ApiError {
    match err {
        RefundExecutionError::Domain(domain_err) => {
            ApiError::from(domain_err).with_trace_id(trace_id)
        }
        RefundExecutionError::Gateway(gw_err) => ApiError::from(gw_err).with_trace_id(trace_id),
    }
}

/// Executes a deterministic refund against the payment gateway using two-phase tracking and `Idempotency-Key`.
#[utoipa::path(
    post,
    path = "/api/v1/internal/refunds/execute",
    params(("Idempotency-Key" = String, Header, description = "Client idempotency key")),
    request_body = ExecuteRefundRequest,
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "Refund executed or replayed", body = RefundExecutionResponse),
        (status = 400, description = "Missing Idempotency-Key or invalid request", body = ErrorEnvelope),
        (status = 401, description = "Unauthorized", body = ErrorEnvelope),
        (status = 403, description = "Forbidden role or Maker-Checker violation", body = ErrorEnvelope),
        (status = 409, description = "Idempotency mismatch or conflict", body = ErrorEnvelope),
        (status = 504, description = "Gateway timeout; reconcile before retry", body = ErrorEnvelope)
    )
)]
pub async fn execute_refund(
    State(state): State<AppState>,
    AuthenticatedUser(user): AuthenticatedUser,
    TraceId(trace_id): TraceId,
    headers: HeaderMap,
    Json(req): Json<ExecuteRefundRequest>,
) -> Result<Response, ApiError> {
    require_role(&user, REFUND_INTERNAL_ROLES, &trace_id)?;
    let idem_key = extract_required_idempotency_key(&headers, &trace_id)?;
    let scoped_key = format!("{}:{}:{idem_key}", req.case_id, user.sub);

    run_idempotent(
        state.idempotency.as_ref(),
        REFUND_EXECUTE_SCOPE,
        Some(&scoped_key),
        &req,
        &trace_id,
        || execute_refund_inner(&state, &user, &trace_id, &req),
    )
    .await
}

async fn execute_refund_inner(
    state: &AppState,
    user: &AuthClaims,
    trace_id: &str,
    req: &ExecuteRefundRequest,
) -> Result<RefundExecutionResponse, ApiError> {
    if user.role == UserRole::Admin {
        let case = load_case(state, req.case_id, trace_id).await?;
        if case.initiator_user_id == Some(user.sub) {
            return Err(ApiError::forbidden(
                "maker-checker violation: initiator cannot execute their own refund",
            )
            .with_trace_id(trace_id));
        }
    }
    let amount = parse_money(req.amount_minor, &req.currency, trace_id)?;
    let outcome = state
        .refund_executor()
        .execute_refund(ExecuteRefundCommand {
            trace_id: trace_id.to_owned(),
            case_id: req.case_id,
            order_no: req.order_no.clone(),
            amount,
            reason: req.reason.clone(),
            provider_idempotency_key: None,
            actor_type: actor_type_for_role(user.role),
            actor_id: user.sub.to_string(),
        })
        .await
        .map_err(|err| map_execution_error(err, trace_id))?;

    match outcome {
        ExecuteRefundOutcome::Succeeded {
            tx,
            case_id,
            order_status,
            already_succeeded,
            ..
        } => Ok(RefundExecutionResponse::from_tx(
            tx,
            case_id,
            order_status,
            already_succeeded.then_some("ALREADY_SUCCEEDED"),
        )),
        ExecuteRefundOutcome::TimeoutUnknown { tx, message } => {
            Err(timeout_reconcile_required_error(&tx, message, trace_id))
        }
        ExecuteRefundOutcome::HardDeclined {
            tx,
            reason,
            already_failed,
        } => {
            if already_failed {
                Err(ApiError::new(
                    StatusCode::CONFLICT,
                    "CONFLICT",
                    format!("refund transaction {} already failed permanently", tx.id),
                )
                .with_trace_id(trace_id))
            } else {
                Err(ApiError::from(GatewayError::PermanentDecline(reason)).with_trace_id(trace_id))
            }
        }
    }
}

/// Reconciles an uncertain/timed-out refund transaction against the gateway using the original
/// `provider_idempotency_key` (`FINANCE_APPROVER` / `ADMIN` / `SERVICE_ACCOUNT`).
#[utoipa::path(
    post,
    path = "/api/v1/internal/refunds/{tx_id}/reconcile",
    params(("tx_id" = Uuid, Path, description = "Refund transaction ID")),
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "Reconciliation completed", body = RefundExecutionResponse),
        (status = 403, description = "Forbidden role"),
        (status = 404, description = "Transaction not found")
    )
)]
pub async fn reconcile_refund(
    State(state): State<AppState>,
    AuthenticatedUser(user): AuthenticatedUser,
    TraceId(trace_id): TraceId,
    Path(tx_id): Path<Uuid>,
) -> Result<Json<RefundExecutionResponse>, ApiError> {
    require_role(&user, REFUND_RECONCILE_ROLES, &trace_id)?;

    let outcome = state
        .refund_executor()
        .reconcile_refund(ReconcileRefundCommand {
            trace_id: trace_id.clone(),
            tx_id,
            expected_case_id: None,
            order_no: None,
            actor_type: actor_type_for_role(user.role),
            actor_id: user.sub.to_string(),
            fail_on_not_found: false,
        })
        .await
        .map_err(|err| map_execution_error(err, &trace_id))?;

    let response = match outcome {
        ReconcileRefundOutcome::AlreadySucceeded {
            tx,
            case_id,
            order_status,
        } => RefundExecutionResponse::from_tx(tx, case_id, order_status, Some("ALREADY_SUCCEEDED")),
        ReconcileRefundOutcome::ConfirmedSucceeded {
            tx,
            case_id,
            order_status,
            ..
        } => RefundExecutionResponse::from_tx(
            tx,
            case_id,
            order_status,
            Some("CONFIRMED_SUCCEEDED_NO_RETRY"),
        ),
        ReconcileRefundOutcome::NotFoundSafeToRetry { tx, case_id } => {
            RefundExecutionResponse::from_tx(
                tx,
                case_id,
                "UNCHANGED",
                Some("NOT_FOUND_SAFE_TO_RETRY"),
            )
        }
        ReconcileRefundOutcome::ConfirmedFailed { tx, case_id, .. } => {
            RefundExecutionResponse::from_tx(tx, case_id, "UNCHANGED", Some("CONFIRMED_FAILED"))
        }
    };
    Ok(Json(response))
}
