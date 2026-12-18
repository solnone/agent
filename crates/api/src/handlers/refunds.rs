//! Role 3 internal endpoints: idempotent refund execution & timeout reconciliation.

use axum::{
    Json,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::Response,
};
use chrono::Utc;
use domain::{
    ActorType, DomainError, GatewayError, GatewayQueryResult, GatewayRefundRequest,
    GatewayRefundResponse, Money, NewAuditLog, Order, RefundCase, RefundCaseStatus,
    RefundTransaction, RefundTxStatus,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::{
    error::ApiError,
    handlers::common::{
        REFUND_INTERNAL_ROLES, append_audit_logged, load_case, load_order, parse_money,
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

/// Executes a deterministic refund against the payment gateway using two-phase tracking and `Idempotency-Key`.
#[utoipa::path(
    post,
    path = "/api/v1/internal/refunds/execute",
    request_body = ExecuteRefundRequest,
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "Refund executed or replayed", body = RefundExecutionResponse),
        (status = 400, description = "Missing Idempotency-Key or invalid request"),
        (status = 403, description = "Forbidden role"),
        (status = 409, description = "Idempotency mismatch or conflict"),
        (status = 504, description = "Gateway timeout; reconcile before retry")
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

    run_idempotent(
        state.idempotency.as_ref(),
        REFUND_EXECUTE_SCOPE,
        Some(&idem_key),
        &req,
        &trace_id,
        || execute_refund_inner(&state, &trace_id, &req),
    )
    .await
}

async fn execute_refund_inner(
    state: &AppState,
    trace_id: &str,
    req: &ExecuteRefundRequest,
) -> Result<RefundExecutionResponse, ApiError> {
    let amount = parse_money(req.amount_minor, &req.currency, trace_id)?;
    let case = load_case(state, req.case_id, trace_id).await?;
    let order = load_order(state, &req.order_no, trace_id).await?;

    if let Some(expected_order_id) = case.order_id
        && expected_order_id != order.id
    {
        return Err(ApiError::bad_request(format!(
            "refund case {} is linked to a different order than '{}'",
            case.id, order.order_no
        ))
        .with_trace_id(trace_id));
    }

    let provider_key = format!("refund-case-{}", req.case_id);
    let pending_tx = if let Some(existing_tx) = state
        .refund_txs
        .find_by_idempotency_key(&provider_key)
        .await
        .map_err(|err| ApiError::from(err).with_trace_id(trace_id))?
    {
        match existing_tx.status {
            RefundTxStatus::Succeeded => {
                return Ok(RefundExecutionResponse::from_tx(
                    existing_tx,
                    case.id,
                    order.status.as_str(),
                    Some("ALREADY_SUCCEEDED"),
                ));
            }
            RefundTxStatus::UnknownTimeout => {
                return Err(timeout_reconcile_required_error(
                    &existing_tx,
                    "previous refund attempt timed out with unknown outcome; call reconcile endpoint first",
                    trace_id,
                ));
            }
            // Safe retry after reconciliation confirmed gateway had no record (NOT_FOUND_SAFE_TO_RETRY).
            RefundTxStatus::Pending => {
                if existing_tx.amount != amount {
                    return Err(ApiError::new(
                        StatusCode::CONFLICT,
                        "CONFLICT",
                        format!(
                            "pending refund transaction {} amount ({}) does not match requested ({})",
                            existing_tx.id, existing_tx.amount, amount
                        ),
                    )
                    .with_trace_id(trace_id));
                }
                order
                    .apply_refund(existing_tx.amount)
                    .map_err(|err| ApiError::from(err).with_trace_id(trace_id))?;
                existing_tx
            }
            RefundTxStatus::Failed => {
                return Err(ApiError::new(
                    StatusCode::CONFLICT,
                    "CONFLICT",
                    format!(
                        "refund transaction {} already failed permanently",
                        existing_tx.id
                    ),
                )
                .with_trace_id(trace_id));
            }
        }
    } else {
        order
            .apply_refund(amount)
            .map_err(|err| ApiError::from(err).with_trace_id(trace_id))?;

        state
            .refund_txs
            .create_pending(req.case_id, &provider_key, amount)
            .await
            .map_err(|err| ApiError::from(err).with_trace_id(trace_id))?
    };

    let tx_amount = pending_tx.amount;
    let gw_req = GatewayRefundRequest {
        provider_idempotency_key: pending_tx.provider_idempotency_key.clone(),
        order_no: req.order_no.clone(),
        amount: tx_amount,
        reason: req.reason.clone(),
    };

    match state.payment_gateway.execute_refund(gw_req).await {
        Ok(gw_resp) => {
            on_gateway_success(
                state, &case, &order, pending_tx, gw_resp, tx_amount, trace_id,
            )
            .await
        }
        Err(GatewayError::TimeoutUnknownOutcome(msg)) => {
            on_gateway_timeout(state, &case, &pending_tx, msg, trace_id).await
        }
        Err(other_gw_err) => {
            on_gateway_error(state, &case, &pending_tx, other_gw_err, trace_id).await
        }
    }
}

async fn on_gateway_success(
    state: &AppState,
    case: &RefundCase,
    order: &Order,
    pending_tx: RefundTransaction,
    gw_resp: GatewayRefundResponse,
    amount: Money,
    trace_id: &str,
) -> Result<RefundExecutionResponse, ApiError> {
    let updated_tx = state
        .refund_txs
        .update_status(
            pending_tx.id,
            RefundTxStatus::Succeeded,
            Some(gw_resp.provider_tx_id),
            None,
            false,
            None,
        )
        .await
        .map_err(|err| ApiError::from(err).with_trace_id(trace_id))?;

    let updated_order = state
        .orders
        .apply_refund_locked(order.id, amount)
        .await
        .map_err(|err| ApiError::from(err).with_trace_id(trace_id))?;

    transition_case_if_allowed(state, case, RefundCaseStatus::Refunded).await;
    record_refund_audit(
        state,
        trace_id,
        case,
        "REFUND_EXECUTED",
        json!({
            "tx_id": updated_tx.id,
            "provider_tx_id": updated_tx.provider_tx_id,
            "amount_minor": amount.minor(),
            "currency": amount.currency().as_str(),
        }),
    )
    .await;

    Ok(RefundExecutionResponse::from_tx(
        updated_tx,
        case.id,
        updated_order.status.as_str(),
        None,
    ))
}

async fn on_gateway_timeout(
    state: &AppState,
    case: &RefundCase,
    pending_tx: &RefundTransaction,
    msg: String,
    trace_id: &str,
) -> Result<RefundExecutionResponse, ApiError> {
    if let Err(err) = state
        .refund_txs
        .update_status(
            pending_tx.id,
            RefundTxStatus::UnknownTimeout,
            None,
            Some(msg.clone()),
            false,
            None,
        )
        .await
    {
        tracing::error!(tx_id = %pending_tx.id, %trace_id, error = %err, "failed to mark refund tx as UnknownTimeout");
    }
    transition_case_if_allowed(state, case, RefundCaseStatus::Reconciling).await;
    record_refund_audit(
        state,
        trace_id,
        case,
        "REFUND_TIMEOUT_UNKNOWN",
        json!({
            "tx_id": pending_tx.id,
            "provider_idempotency_key": pending_tx.provider_idempotency_key,
            "reason": msg,
        }),
    )
    .await;

    Err(timeout_reconcile_required_error(pending_tx, msg, trace_id))
}

async fn on_gateway_error(
    state: &AppState,
    case: &RefundCase,
    pending_tx: &RefundTransaction,
    gw_err: GatewayError,
    trace_id: &str,
) -> Result<RefundExecutionResponse, ApiError> {
    if matches!(gw_err, GatewayError::TransientUnavailable(_)) {
        record_refund_audit(
            state,
            trace_id,
            case,
            "REFUND_EXECUTION_TRANSIENT_FAILED",
            json!({
                "tx_id": pending_tx.id,
                "provider_idempotency_key": pending_tx.provider_idempotency_key,
                "error": gw_err.to_string(),
            }),
        )
        .await;
        return Err(ApiError::from(gw_err).with_trace_id(trace_id));
    }

    if let Err(err) = state
        .refund_txs
        .update_status(
            pending_tx.id,
            RefundTxStatus::Failed,
            None,
            Some(gw_err.to_string()),
            false,
            None,
        )
        .await
    {
        tracing::error!(tx_id = %pending_tx.id, %trace_id, error = %err, "failed to mark refund tx as Failed");
    }
    transition_case_if_allowed(state, case, RefundCaseStatus::FailedManualReview).await;
    record_refund_audit(
        state,
        trace_id,
        case,
        "REFUND_EXECUTION_FAILED",
        json!({
            "tx_id": pending_tx.id,
            "error": gw_err.to_string(),
        }),
    )
    .await;
    Err(ApiError::from(gw_err).with_trace_id(trace_id))
}

/// Reconciles an uncertain/timed-out refund transaction against the gateway using the original `provider_idempotency_key`.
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
    require_role(&user, REFUND_INTERNAL_ROLES, &trace_id)?;

    let tx = state
        .refund_txs
        .find_by_id(tx_id)
        .await
        .map_err(|err| ApiError::from(err).with_trace_id(&trace_id))?
        .ok_or_else(|| {
            ApiError::not_found(format!("refund transaction {tx_id} not found"))
                .with_trace_id(&trace_id)
        })?;

    let case = load_case(&state, tx.case_id, &trace_id).await?;
    if tx.status == RefundTxStatus::Succeeded {
        return Ok(Json(RefundExecutionResponse::from_tx(
            tx,
            case.id,
            "UNCHANGED",
            Some("ALREADY_SUCCEEDED"),
        )));
    }

    if tx.status != RefundTxStatus::UnknownTimeout {
        return Err(ApiError::from(DomainError::InvalidStateTransition {
            from: tx.status.as_str().to_owned(),
            to: RefundTxStatus::UnknownTimeout.as_str().to_owned(),
        })
        .with_trace_id(&trace_id));
    }

    let query_res = state
        .payment_gateway
        .query_refund_by_idempotency_key(&tx.provider_idempotency_key)
        .await
        .map_err(|err| ApiError::from(err).with_trace_id(&trace_id))?;

    let response = match query_res {
        GatewayQueryResult::FoundSucceeded {
            provider_tx_id,
            amount_minor,
        } => {
            if amount_minor != tx.amount.minor() {
                return Err(ApiError::new(
                    StatusCode::CONFLICT,
                    "CONFLICT",
                    format!(
                        "gateway settled amount {amount_minor} does not match expected {}",
                        tx.amount.minor()
                    ),
                )
                .with_trace_id(&trace_id));
            }
            reconcile_succeeded(&state, &case, &tx, provider_tx_id, &trace_id).await?
        }
        GatewayQueryResult::NotFound => reconcile_not_found(&state, &case, &tx, &trace_id).await?,
        GatewayQueryResult::FoundFailed { reason } => {
            reconcile_failed(&state, &case, &tx, reason, &trace_id).await?
        }
    };
    Ok(Json(response))
}

async fn reconcile_succeeded(
    state: &AppState,
    case: &RefundCase,
    tx: &RefundTransaction,
    provider_tx_id: String,
    trace_id: &str,
) -> Result<RefundExecutionResponse, ApiError> {
    let updated_tx = state
        .refund_txs
        .update_status(
            tx.id,
            RefundTxStatus::Succeeded,
            Some(provider_tx_id),
            None,
            false,
            Some(Utc::now()),
        )
        .await
        .map_err(|err| ApiError::from(err).with_trace_id(trace_id))?;

    let order_status = if let Some(order_id) = case.order_id {
        let updated_order = state
            .orders
            .apply_refund_locked(order_id, tx.amount)
            .await
            .map_err(|err| ApiError::from(err).with_trace_id(trace_id))?;
        updated_order.status.as_str().to_owned()
    } else {
        "UNKNOWN".to_owned()
    };

    transition_case_if_allowed(state, case, RefundCaseStatus::Refunded).await;
    record_refund_audit(
        state,
        trace_id,
        case,
        "REFUND_RECONCILED_SUCCEEDED",
        json!({
            "tx_id": updated_tx.id,
            "provider_tx_id": updated_tx.provider_tx_id,
        }),
    )
    .await;

    Ok(RefundExecutionResponse::from_tx(
        updated_tx,
        case.id,
        order_status,
        Some("CONFIRMED_SUCCEEDED_NO_RETRY"),
    ))
}

async fn reconcile_not_found(
    state: &AppState,
    case: &RefundCase,
    tx: &RefundTransaction,
    trace_id: &str,
) -> Result<RefundExecutionResponse, ApiError> {
    let updated_tx = state
        .refund_txs
        .update_status(
            tx.id,
            RefundTxStatus::Pending,
            None,
            None,
            true,
            Some(Utc::now()),
        )
        .await
        .map_err(|err| ApiError::from(err).with_trace_id(trace_id))?;
    transition_case_if_allowed(state, case, RefundCaseStatus::RefundExecuting).await;
    record_refund_audit(
        state,
        trace_id,
        case,
        "REFUND_RECONCILED_NOT_FOUND",
        json!({ "tx_id": updated_tx.id }),
    )
    .await;

    Ok(RefundExecutionResponse::from_tx(
        updated_tx,
        case.id,
        "UNCHANGED",
        Some("NOT_FOUND_SAFE_TO_RETRY"),
    ))
}

async fn reconcile_failed(
    state: &AppState,
    case: &RefundCase,
    tx: &RefundTransaction,
    reason: String,
    trace_id: &str,
) -> Result<RefundExecutionResponse, ApiError> {
    let updated_tx = state
        .refund_txs
        .update_status(
            tx.id,
            RefundTxStatus::Failed,
            None,
            Some(reason.clone()),
            false,
            Some(Utc::now()),
        )
        .await
        .map_err(|err| ApiError::from(err).with_trace_id(trace_id))?;
    transition_case_if_allowed(state, case, RefundCaseStatus::FailedManualReview).await;
    record_refund_audit(
        state,
        trace_id,
        case,
        "REFUND_RECONCILED_FAILED",
        json!({ "tx_id": updated_tx.id, "reason": reason }),
    )
    .await;

    Ok(RefundExecutionResponse::from_tx(
        updated_tx,
        case.id,
        "UNCHANGED",
        Some("CONFIRMED_FAILED"),
    ))
}

async fn transition_case_if_allowed(state: &AppState, case: &RefundCase, next: RefundCaseStatus) {
    if case.status.can_transition_to(next)
        && let Err(err) = state
            .cases
            .update_status_optimistic(case.id, case.version, next, None)
            .await
    {
        tracing::warn!(case_id = %case.id, to = %next, error = %err, "failed to transition refund case status");
    }
}

async fn record_refund_audit(
    state: &AppState,
    trace_id: &str,
    case: &RefundCase,
    action: &str,
    payload: serde_json::Value,
) {
    append_audit_logged(
        state,
        NewAuditLog {
            trace_id: trace_id.to_owned(),
            workflow_id: Some(case.workflow_id.clone()),
            entity_type: "refund_case".to_owned(),
            entity_id: case.id.to_string(),
            actor_type: ActorType::System,
            actor_id: "business-api".to_owned(),
            action: action.to_owned(),
            payload_json: payload,
        },
    )
    .await;
}
