//! Role 3 internal endpoints: idempotent refund execution & timeout reconciliation.

use std::str::FromStr;

use axum::{
    Json,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use chrono::Utc;
use domain::{
    ActorType, Currency, GatewayError, GatewayQueryResult, GatewayRefundRequest,
    GatewayRefundResponse, IdempotencyBeginResult, Money, NewAuditLog, Order, RefundCase,
    RefundCaseStatus, RefundTransaction, RefundTxStatus, UserRole,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::{
    error::ApiError,
    idempotency_guard::{
        canonical_request_hash, extract_required_idempotency_key, replay_response,
    },
    middleware::{AuthenticatedUser, TraceId, require_role},
    state::AppState,
};

const REFUND_EXECUTE_SCOPE: &str = "api:refund:execute";
const IDEMPOTENCY_TTL_SECS: i64 = 86_400;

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
    require_role(
        &user,
        &[UserRole::ServiceAccount, UserRole::Admin],
        &trace_id,
    )?;
    let idem_key = extract_required_idempotency_key(&headers, &trace_id)?;
    let req_hash = canonical_request_hash(&req, &trace_id)?;

    if let IdempotencyBeginResult::Replay {
        response_status,
        response_body,
    } = state
        .idempotency
        .begin(
            REFUND_EXECUTE_SCOPE,
            &idem_key,
            &req_hash,
            IDEMPOTENCY_TTL_SECS,
        )
        .await
        .map_err(|err| ApiError::from(err).with_trace_id(&trace_id))?
    {
        return Ok(replay_response(response_status, response_body));
    }

    match execute_refund_inner(&state, &trace_id, &req).await {
        Ok(payload) => {
            let json_val = serde_json::to_value(&payload).unwrap_or(serde_json::Value::Null);
            let _ = state
                .idempotency
                .complete(REFUND_EXECUTE_SCOPE, &idem_key, 200, json_val)
                .await;
            Ok((StatusCode::OK, Json(payload)).into_response())
        }
        Err(err) => {
            let _ = state
                .idempotency
                .release(REFUND_EXECUTE_SCOPE, &idem_key)
                .await;
            Err(err)
        }
    }
}

async fn execute_refund_inner(
    state: &AppState,
    trace_id: &str,
    req: &ExecuteRefundRequest,
) -> Result<RefundExecutionResponse, ApiError> {
    let currency = Currency::from_str(&req.currency)
        .map_err(|err| ApiError::from(err).with_trace_id(trace_id))?;
    let amount = Money::new(req.amount_minor, currency)
        .map_err(|err| ApiError::from(err).with_trace_id(trace_id))?;

    let case = load_case(state, req.case_id, trace_id).await?;
    let order = load_order(state, &req.order_no, trace_id).await?;

    let provider_key = format!("refund-case-{}", req.case_id);
    let pending_tx = if let Some(existing_tx) = state
        .refund_txs
        .find_by_idempotency_key(&provider_key)
        .await
        .map_err(|err| ApiError::from(err).with_trace_id(trace_id))?
    {
        match existing_tx.status {
            RefundTxStatus::Succeeded => {
                return Ok(RefundExecutionResponse {
                    tx_id: existing_tx.id,
                    case_id: case.id,
                    provider_idempotency_key: existing_tx.provider_idempotency_key,
                    status: existing_tx.status.as_str().to_owned(),
                    provider_tx_id: existing_tx.provider_tx_id,
                    order_status: order.status.as_str().to_owned(),
                    reconciliation_outcome: Some("ALREADY_SUCCEEDED".to_owned()),
                });
            }
            RefundTxStatus::UnknownTimeout => {
                return Err(ApiError::new(
                    StatusCode::GATEWAY_TIMEOUT,
                    "GATEWAY_TIMEOUT_RECONCILE_REQUIRED",
                    "previous refund attempt timed out with unknown outcome; call reconcile endpoint first",
                )
                .with_trace_id(trace_id)
                .with_details(json!({
                    "tx_id": existing_tx.id,
                    "provider_idempotency_key": existing_tx.provider_idempotency_key,
                    "reconciliation_required": true,
                })));
            }
            // Safe retry after reconciliation confirmed gateway had no record (NOT_FOUND_SAFE_TO_RETRY).
            RefundTxStatus::Pending => existing_tx,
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

    let gw_req = GatewayRefundRequest {
        provider_idempotency_key: pending_tx.provider_idempotency_key.clone(),
        order_no: req.order_no.clone(),
        amount,
        reason: req.reason.clone(),
    };

    match state.payment_gateway.execute_refund(gw_req).await {
        Ok(gw_resp) => {
            on_gateway_success(state, &case, &order, pending_tx, gw_resp, amount, trace_id).await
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

    Ok(RefundExecutionResponse {
        tx_id: updated_tx.id,
        case_id: case.id,
        provider_idempotency_key: updated_tx.provider_idempotency_key,
        status: updated_tx.status.as_str().to_owned(),
        provider_tx_id: updated_tx.provider_tx_id,
        order_status: updated_order.status.as_str().to_owned(),
        reconciliation_outcome: None,
    })
}

async fn on_gateway_timeout(
    state: &AppState,
    case: &RefundCase,
    pending_tx: &RefundTransaction,
    msg: String,
    trace_id: &str,
) -> Result<RefundExecutionResponse, ApiError> {
    let _ = state
        .refund_txs
        .update_status(
            pending_tx.id,
            RefundTxStatus::UnknownTimeout,
            None,
            Some(msg.clone()),
            false,
            None,
        )
        .await;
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

    Err(ApiError::new(
        StatusCode::GATEWAY_TIMEOUT,
        "GATEWAY_TIMEOUT_RECONCILE_REQUIRED",
        msg,
    )
    .with_trace_id(trace_id)
    .with_details(json!({
        "tx_id": pending_tx.id,
        "provider_idempotency_key": pending_tx.provider_idempotency_key,
        "reconciliation_required": true,
    })))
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

    let _ = state
        .refund_txs
        .update_status(
            pending_tx.id,
            RefundTxStatus::Failed,
            None,
            Some(gw_err.to_string()),
            false,
            None,
        )
        .await;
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
    require_role(
        &user,
        &[UserRole::ServiceAccount, UserRole::Admin],
        &trace_id,
    )?;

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
        return Ok(Json(RefundExecutionResponse {
            tx_id: tx.id,
            case_id: case.id,
            provider_idempotency_key: tx.provider_idempotency_key,
            status: tx.status.as_str().to_owned(),
            provider_tx_id: tx.provider_tx_id,
            order_status: "UNCHANGED".to_owned(),
            reconciliation_outcome: Some("ALREADY_SUCCEEDED".to_owned()),
        }));
    }

    let query_res = state
        .payment_gateway
        .query_refund_by_idempotency_key(&tx.provider_idempotency_key)
        .await
        .map_err(|err| ApiError::from(err).with_trace_id(&trace_id))?;

    let response = match query_res {
        GatewayQueryResult::FoundSucceeded { provider_tx_id, .. } => {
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

    Ok(RefundExecutionResponse {
        tx_id: updated_tx.id,
        case_id: case.id,
        provider_idempotency_key: updated_tx.provider_idempotency_key,
        status: updated_tx.status.as_str().to_owned(),
        provider_tx_id: updated_tx.provider_tx_id,
        order_status,
        reconciliation_outcome: Some("CONFIRMED_SUCCEEDED_NO_RETRY".to_owned()),
    })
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

    Ok(RefundExecutionResponse {
        tx_id: updated_tx.id,
        case_id: case.id,
        provider_idempotency_key: updated_tx.provider_idempotency_key,
        status: updated_tx.status.as_str().to_owned(),
        provider_tx_id: None,
        order_status: "UNCHANGED".to_owned(),
        reconciliation_outcome: Some("NOT_FOUND_SAFE_TO_RETRY".to_owned()),
    })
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

    Ok(RefundExecutionResponse {
        tx_id: updated_tx.id,
        case_id: case.id,
        provider_idempotency_key: updated_tx.provider_idempotency_key,
        status: updated_tx.status.as_str().to_owned(),
        provider_tx_id: None,
        order_status: "UNCHANGED".to_owned(),
        reconciliation_outcome: Some("CONFIRMED_FAILED".to_owned()),
    })
}

async fn load_case(
    state: &AppState,
    case_id: Uuid,
    trace_id: &str,
) -> Result<RefundCase, ApiError> {
    state
        .cases
        .find_by_id(case_id)
        .await
        .map_err(|err| ApiError::from(err).with_trace_id(trace_id))?
        .ok_or_else(|| {
            ApiError::not_found(format!("refund case {case_id} not found")).with_trace_id(trace_id)
        })
}

async fn load_order(state: &AppState, order_no: &str, trace_id: &str) -> Result<Order, ApiError> {
    state
        .orders
        .find_by_order_no(order_no)
        .await
        .map_err(|err| ApiError::from(err).with_trace_id(trace_id))?
        .ok_or_else(|| {
            ApiError::not_found(format!("order '{order_no}' not found")).with_trace_id(trace_id)
        })
}

async fn transition_case_if_allowed(state: &AppState, case: &RefundCase, next: RefundCaseStatus) {
    if case.status.can_transition_to(next) {
        let _ = state
            .cases
            .update_status_optimistic(case.id, case.version, next, None)
            .await;
    }
}

async fn record_refund_audit(
    state: &AppState,
    trace_id: &str,
    case: &RefundCase,
    action: &str,
    payload: serde_json::Value,
) {
    let _ = state
        .audit_logs
        .append(NewAuditLog {
            trace_id: trace_id.to_owned(),
            workflow_id: Some(case.workflow_id.clone()),
            entity_type: "refund_case".to_owned(),
            entity_id: case.id.to_string(),
            actor_type: ActorType::System,
            actor_id: "business-api".to_owned(),
            action: action.to_owned(),
            payload_json: payload,
        })
        .await;
}
