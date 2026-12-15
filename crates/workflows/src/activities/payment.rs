//! Two-phase refund payment execution and reconcile-before-retry activities.

use chrono::Utc;
use domain::{
    DomainError, GatewayError, GatewayQueryResult, GatewayRefundRequest, GatewayRefundResponse,
    Money, Order, RefundCase, RefundCaseStatus, RefundTransaction, RefundTxStatus,
};
use serde_json::json;
use temporalio_sdk::activities::ActivityError;

use crate::types::{
    ExecuteRefundActivityInput, ExecuteRefundActivityOutput, ReconcileRefundActivityInput,
    ReconcileRefundActivityOutput,
};

use super::{
    RefundActivities, append_case_audit,
    errors::{map_domain_error, map_gateway_query_error, non_retryable},
    load_case, load_order_by_no, transition_case_if_allowed,
};

enum TxAcquire {
    Ready(RefundTransaction),
    AlreadyDone(ExecuteRefundActivityOutput),
}

pub(super) async fn run_execute_refund_payment(
    act: &RefundActivities,
    input: &ExecuteRefundActivityInput,
) -> Result<ExecuteRefundActivityOutput, ActivityError> {
    let case = load_case(&act.cases, input.case_id).await?;
    let order = load_order_by_no(&act.orders, &input.order_no).await?;
    let pending_tx = match acquire_or_replay_tx(act, input, &case, &order).await? {
        TxAcquire::Ready(tx) => tx,
        TxAcquire::AlreadyDone(done) => return Ok(done),
    };

    let gw_req = GatewayRefundRequest {
        provider_idempotency_key: pending_tx.provider_idempotency_key.clone(),
        order_no: input.order_no.clone(),
        amount: input.amount,
        reason: input.reason.clone(),
    };

    match act.payment_gateway.execute_refund(gw_req).await {
        Ok(resp) => handle_gateway_success(act, &case, &order, &pending_tx, resp, input).await,
        Err(GatewayError::TimeoutUnknownOutcome(msg)) => {
            handle_gateway_timeout(act, &case, &pending_tx, &msg, input).await
        }
        Err(GatewayError::TransientUnavailable(msg)) => Err(ActivityError::from(anyhow::anyhow!(
            "transient payment gateway error: {msg}"
        ))),
        Err(GatewayError::PermanentDecline(reason)) => {
            handle_gateway_decline(act, &case, &pending_tx, &reason, input).await
        }
    }
}

pub(super) async fn run_reconcile_refund_payment(
    act: &RefundActivities,
    input: &ReconcileRefundActivityInput,
) -> Result<ReconcileRefundActivityOutput, ActivityError> {
    let tx = act
        .refund_txs
        .find_by_id(input.tx_id)
        .await
        .map_err(map_domain_error)?
        .ok_or_else(|| non_retryable(format!("refund tx {} not found", input.tx_id)))?;
    let case = load_case(&act.cases, input.case_id).await?;

    if tx.status == RefundTxStatus::Succeeded {
        finalize_succeeded_refund_ledger(act, &case, tx.amount).await?;
        return Ok(ReconcileRefundActivityOutput::ConfirmedSucceeded {
            provider_tx_id: tx.provider_tx_id.unwrap_or_default(),
        });
    }

    let query_res = act
        .payment_gateway
        .query_refund_by_idempotency_key(&tx.provider_idempotency_key)
        .await
        .map_err(map_gateway_query_error)?;

    match query_res {
        GatewayQueryResult::FoundSucceeded { provider_tx_id, .. } => {
            finalize_reconcile_succeeded(act, &case, &tx, provider_tx_id, input).await
        }
        GatewayQueryResult::NotFound => finalize_reconcile_not_found(act, &case, &tx, input).await,
        GatewayQueryResult::FoundFailed { reason } => {
            finalize_reconcile_failed(act, &case, &tx, reason, input).await
        }
    }
}

async fn acquire_or_replay_tx(
    act: &RefundActivities,
    input: &ExecuteRefundActivityInput,
    case: &RefundCase,
    order: &Order,
) -> Result<TxAcquire, ActivityError> {
    if let Some(existing) = act
        .refund_txs
        .find_by_idempotency_key(&input.provider_idempotency_key)
        .await
        .map_err(map_domain_error)?
    {
        return match existing.status {
            RefundTxStatus::Succeeded => {
                finalize_succeeded_refund_ledger(act, case, existing.amount).await?;
                Ok(TxAcquire::AlreadyDone(
                    ExecuteRefundActivityOutput::Succeeded {
                        tx_id: existing.id,
                        provider_tx_id: existing.provider_tx_id.unwrap_or_default(),
                        settled_at: existing.updated_at,
                    },
                ))
            }
            RefundTxStatus::UnknownTimeout => Ok(TxAcquire::AlreadyDone(
                ExecuteRefundActivityOutput::TimeoutUnknown {
                    tx_id: existing.id,
                    provider_idempotency_key: existing.provider_idempotency_key,
                },
            )),
            RefundTxStatus::Failed => Ok(TxAcquire::AlreadyDone(
                ExecuteRefundActivityOutput::HardDeclined {
                    tx_id: existing.id,
                    reason: existing
                        .failure_reason
                        .unwrap_or_else(|| "refund previously declined".to_owned()),
                },
            )),
            RefundTxStatus::Pending => {
                order.apply_refund(input.amount).map_err(map_domain_error)?;
                transition_case_if_allowed(&act.cases, case, RefundCaseStatus::RefundExecuting)
                    .await?;
                Ok(TxAcquire::Ready(existing))
            }
        };
    }

    order.apply_refund(input.amount).map_err(map_domain_error)?;
    transition_case_if_allowed(&act.cases, case, RefundCaseStatus::RefundExecuting).await?;
    let tx = act
        .refund_txs
        .create_pending(case.id, &input.provider_idempotency_key, input.amount)
        .await
        .map_err(map_domain_error)?;
    Ok(TxAcquire::Ready(tx))
}

async fn finalize_succeeded_refund_ledger(
    act: &RefundActivities,
    case: &RefundCase,
    amount: Money,
) -> Result<(), ActivityError> {
    if case.status == RefundCaseStatus::Refunded {
        return Ok(());
    }
    if let Some(order_id) = case.order_id {
        match act.orders.apply_refund_locked(order_id, amount).await {
            Ok(_) | Err(DomainError::Conflict(_)) => {}
            Err(err) => return Err(map_domain_error(err)),
        }
    }
    let fresh_case = load_case(&act.cases, case.id).await?;
    transition_case_if_allowed(&act.cases, &fresh_case, RefundCaseStatus::Refunded).await
}

async fn handle_gateway_success(
    act: &RefundActivities,
    case: &RefundCase,
    order: &Order,
    pending_tx: &RefundTransaction,
    resp: GatewayRefundResponse,
    input: &ExecuteRefundActivityInput,
) -> Result<ExecuteRefundActivityOutput, ActivityError> {
    let updated_tx = act
        .refund_txs
        .update_status(
            pending_tx.id,
            RefundTxStatus::Succeeded,
            Some(resp.provider_tx_id.clone()),
            None,
            false,
            None,
        )
        .await
        .map_err(map_domain_error)?;
    let _ = order;
    finalize_succeeded_refund_ledger(act, case, input.amount).await?;
    let fresh_case = load_case(&act.cases, case.id).await?;
    append_case_audit(
        &act.audit_logs,
        &input.trace_id,
        &fresh_case,
        "REFUND_EXECUTED_SUCCEEDED",
        json!({
            "tx_id": updated_tx.id,
            "provider_tx_id": resp.provider_tx_id,
            "amount_minor": input.amount.minor(),
        }),
    )
    .await;

    Ok(ExecuteRefundActivityOutput::Succeeded {
        tx_id: updated_tx.id,
        provider_tx_id: resp.provider_tx_id,
        settled_at: resp.settled_at,
    })
}

async fn handle_gateway_timeout(
    act: &RefundActivities,
    case: &RefundCase,
    pending_tx: &RefundTransaction,
    msg: &str,
    input: &ExecuteRefundActivityInput,
) -> Result<ExecuteRefundActivityOutput, ActivityError> {
    let _ = act
        .refund_txs
        .update_status(
            pending_tx.id,
            RefundTxStatus::UnknownTimeout,
            None,
            Some(msg.to_owned()),
            false,
            None,
        )
        .await
        .map_err(map_domain_error)?;
    let fresh_case = load_case(&act.cases, case.id).await?;
    transition_case_if_allowed(&act.cases, &fresh_case, RefundCaseStatus::Reconciling).await?;
    append_case_audit(
        &act.audit_logs,
        &input.trace_id,
        &fresh_case,
        "REFUND_EXECUTION_TIMEOUT_RECONCILE_REQUIRED",
        json!({
            "tx_id": pending_tx.id,
            "provider_idempotency_key": pending_tx.provider_idempotency_key,
            "reason": msg,
        }),
    )
    .await;

    Ok(ExecuteRefundActivityOutput::TimeoutUnknown {
        tx_id: pending_tx.id,
        provider_idempotency_key: pending_tx.provider_idempotency_key.clone(),
    })
}

async fn handle_gateway_decline(
    act: &RefundActivities,
    case: &RefundCase,
    pending_tx: &RefundTransaction,
    reason: &str,
    input: &ExecuteRefundActivityInput,
) -> Result<ExecuteRefundActivityOutput, ActivityError> {
    let _ = act
        .refund_txs
        .update_status(
            pending_tx.id,
            RefundTxStatus::Failed,
            None,
            Some(reason.to_owned()),
            false,
            None,
        )
        .await
        .map_err(map_domain_error)?;
    let fresh_case = load_case(&act.cases, case.id).await?;
    transition_case_if_allowed(
        &act.cases,
        &fresh_case,
        RefundCaseStatus::FailedManualReview,
    )
    .await?;
    append_case_audit(
        &act.audit_logs,
        &input.trace_id,
        &fresh_case,
        "REFUND_EXECUTION_HARD_DECLINED",
        json!({ "tx_id": pending_tx.id, "reason": reason }),
    )
    .await;

    Ok(ExecuteRefundActivityOutput::HardDeclined {
        tx_id: pending_tx.id,
        reason: reason.to_owned(),
    })
}

async fn finalize_reconcile_succeeded(
    act: &RefundActivities,
    case: &RefundCase,
    tx: &RefundTransaction,
    provider_tx_id: String,
    input: &ReconcileRefundActivityInput,
) -> Result<ReconcileRefundActivityOutput, ActivityError> {
    act.refund_txs
        .update_status(
            tx.id,
            RefundTxStatus::Succeeded,
            Some(provider_tx_id.clone()),
            None,
            false,
            Some(Utc::now()),
        )
        .await
        .map_err(map_domain_error)?;
    finalize_succeeded_refund_ledger(act, case, tx.amount).await?;
    let fresh_case = load_case(&act.cases, case.id).await?;
    append_case_audit(
        &act.audit_logs,
        &input.trace_id,
        &fresh_case,
        "REFUND_RECONCILED_CONFIRMED_SUCCEEDED",
        json!({ "tx_id": tx.id, "provider_tx_id": provider_tx_id }),
    )
    .await;

    Ok(ReconcileRefundActivityOutput::ConfirmedSucceeded { provider_tx_id })
}

async fn finalize_reconcile_not_found(
    act: &RefundActivities,
    case: &RefundCase,
    tx: &RefundTransaction,
    input: &ReconcileRefundActivityInput,
) -> Result<ReconcileRefundActivityOutput, ActivityError> {
    act.refund_txs
        .update_status(
            tx.id,
            RefundTxStatus::Pending,
            None,
            None,
            true,
            Some(Utc::now()),
        )
        .await
        .map_err(map_domain_error)?;
    transition_case_if_allowed(&act.cases, case, RefundCaseStatus::RefundExecuting).await?;
    append_case_audit(
        &act.audit_logs,
        &input.trace_id,
        case,
        "REFUND_RECONCILED_NOT_FOUND_SAFE_TO_RETRY",
        json!({ "tx_id": tx.id, "provider_idempotency_key": tx.provider_idempotency_key }),
    )
    .await;

    Ok(ReconcileRefundActivityOutput::NotFoundSafeToRetry)
}

async fn finalize_reconcile_failed(
    act: &RefundActivities,
    case: &RefundCase,
    tx: &RefundTransaction,
    reason: String,
    input: &ReconcileRefundActivityInput,
) -> Result<ReconcileRefundActivityOutput, ActivityError> {
    act.refund_txs
        .update_status(
            tx.id,
            RefundTxStatus::Failed,
            None,
            Some(reason.clone()),
            false,
            Some(Utc::now()),
        )
        .await
        .map_err(map_domain_error)?;
    transition_case_if_allowed(&act.cases, case, RefundCaseStatus::FailedManualReview).await?;
    append_case_audit(
        &act.audit_logs,
        &input.trace_id,
        case,
        "REFUND_RECONCILED_CONFIRMED_FAILED",
        json!({ "tx_id": tx.id, "reason": reason }),
    )
    .await;

    Ok(ReconcileRefundActivityOutput::ConfirmedFailed { reason })
}
