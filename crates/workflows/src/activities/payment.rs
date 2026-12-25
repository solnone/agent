//! Two-phase refund payment execution and reconcile-before-retry activities
//! delegating to the shared `infrastructure::RefundExecutionService`.

use std::sync::Arc;

use domain::ActorType;
use infrastructure::{
    ExecuteRefundCommand, ExecuteRefundOutcome, ReconcileCaseLatestCommand, ReconcileRefundCommand,
    ReconcileRefundOutcome, RefundExecutionService,
};
use temporalio_sdk::activities::ActivityError;

use crate::types::{
    ExecuteRefundActivityInput, ExecuteRefundActivityOutput, ReconcileCasePaymentInput,
    ReconcileRefundActivityInput, ReconcileRefundActivityOutput,
};

use super::{RefundActivities, errors::map_refund_execution_error};

fn build_executor(act: &RefundActivities) -> RefundExecutionService {
    RefundExecutionService::new(
        Arc::clone(&act.orders),
        Arc::clone(&act.cases),
        Arc::clone(&act.refund_txs),
        Arc::clone(&act.settlement),
        Arc::clone(&act.audit_logs),
        Arc::clone(&act.payment_gateway),
    )
    .with_notification_max_attempts(act.notification_config.max_attempts)
}

pub(super) async fn run_execute_refund_payment(
    act: &RefundActivities,
    input: &ExecuteRefundActivityInput,
) -> Result<ExecuteRefundActivityOutput, ActivityError> {
    let outcome = build_executor(act)
        .execute_refund(ExecuteRefundCommand {
            trace_id: input.trace_id.clone(),
            case_id: input.case_id,
            order_no: input.order_no.clone(),
            amount: input.amount,
            reason: input.reason.clone(),
            provider_idempotency_key: Some(input.provider_idempotency_key.clone()),
            actor_type: ActorType::Workflow,
            actor_id: "temporal-refund-worker".to_owned(),
        })
        .await
        .map_err(map_refund_execution_error)?;

    match outcome {
        ExecuteRefundOutcome::Succeeded { tx, settled_at, .. } => {
            Ok(ExecuteRefundActivityOutput::Succeeded {
                tx_id: tx.id,
                provider_tx_id: tx.provider_tx_id.unwrap_or_default(),
                settled_at,
            })
        }
        ExecuteRefundOutcome::TimeoutUnknown { tx, .. } => {
            Ok(ExecuteRefundActivityOutput::TimeoutUnknown {
                tx_id: tx.id,
                provider_idempotency_key: tx.provider_idempotency_key,
            })
        }
        ExecuteRefundOutcome::HardDeclined { tx, reason, .. } => {
            Ok(ExecuteRefundActivityOutput::HardDeclined {
                tx_id: tx.id,
                reason,
            })
        }
    }
}

pub(super) async fn run_reconcile_refund_payment(
    act: &RefundActivities,
    input: &ReconcileRefundActivityInput,
) -> Result<ReconcileRefundActivityOutput, ActivityError> {
    let outcome = build_executor(act)
        .reconcile_refund(ReconcileRefundCommand {
            trace_id: input.trace_id.clone(),
            tx_id: input.tx_id,
            expected_case_id: Some(input.case_id),
            order_no: Some(input.order_no.clone()),
            actor_type: ActorType::Workflow,
            actor_id: "temporal-refund-worker".to_owned(),
            fail_on_not_found: input.fail_on_not_found,
        })
        .await
        .map_err(map_refund_execution_error)?;

    Ok(map_reconcile_outcome(outcome))
}

pub(super) async fn run_reconcile_case_payment_on_exhaustion(
    act: &RefundActivities,
    input: &ReconcileCasePaymentInput,
) -> Result<Option<ReconcileRefundActivityOutput>, ActivityError> {
    let outcome = build_executor(act)
        .reconcile_latest_open_for_case(ReconcileCaseLatestCommand {
            trace_id: input.trace_id.clone(),
            case_id: input.case_id,
            order_no: Some(input.order_no.clone()),
            actor_type: ActorType::Workflow,
            actor_id: "temporal-refund-worker".to_owned(),
            fail_on_not_found: true,
        })
        .await
        .map_err(map_refund_execution_error)?;

    Ok(outcome.map(map_reconcile_outcome))
}

fn map_reconcile_outcome(outcome: ReconcileRefundOutcome) -> ReconcileRefundActivityOutput {
    match outcome {
        ReconcileRefundOutcome::AlreadySucceeded { tx, .. } => {
            ReconcileRefundActivityOutput::ConfirmedSucceeded {
                provider_tx_id: tx.provider_tx_id.unwrap_or_default(),
            }
        }
        ReconcileRefundOutcome::ConfirmedSucceeded { provider_tx_id, .. } => {
            ReconcileRefundActivityOutput::ConfirmedSucceeded { provider_tx_id }
        }
        ReconcileRefundOutcome::NotFoundSafeToRetry { .. } => {
            ReconcileRefundActivityOutput::NotFoundSafeToRetry
        }
        ReconcileRefundOutcome::ConfirmedFailed { reason, .. } => {
            ReconcileRefundActivityOutput::ConfirmedFailed { reason }
        }
    }
}
