//! Refund payment execution and timeout reconciliation loop.

use std::time::Duration;

use domain::{RefundCaseStatus, canonical_provider_idempotency_key, notification_templates};
use temporalio_sdk::{ActivityExecutionError, WorkflowContext, WorkflowResult};
use uuid::Uuid;

use crate::{
    activities::RefundActivities,
    types::{
        EvaluateCaseOutput, ExecuteRefundActivityInput, ExecuteRefundActivityOutput,
        ReconcileCasePaymentInput, ReconcileRefundActivityInput, ReconcileRefundActivityOutput,
        RefundWorkflowOutput, RefundWorkflowTimings,
    },
};

use super::{
    RefundWorkflow, STANDARD_ACTIVITY_TIMEOUT_SECS,
    notify::{WorkflowCompletion, complete_case_terminal, finish_with_notification},
    standard_activity_options,
};

pub(super) async fn execute_and_reconcile_refund(
    ctx: &mut WorkflowContext<RefundWorkflow>,
    eval: &EvaluateCaseOutput,
    reason: &str,
) -> WorkflowResult<RefundWorkflowOutput> {
    let provider_idempotency_key = canonical_provider_idempotency_key(eval.case_id);
    let timings = ctx.state(|s| s.timings.clone());

    let max_attempts = timings.max_payment_attempts.max(1);
    for attempt in 0..max_attempts {
        let is_final_attempt = attempt + 1 >= max_attempts;
        let exec_res =
            match run_single_payment_attempt(ctx, eval, reason, &provider_idempotency_key).await {
                Ok(res) => res,
                Err(err) if matches!(*err, ActivityExecutionError::Cancelled(_)) => {
                    return Err((*err).into());
                }
                Err(err) => {
                    let failure_reason =
                        format!("refund payment activity failed after retries: {err}");
                    return reconcile_before_manual_review(ctx, eval, &failure_reason).await;
                }
            };

        match exec_res {
            ExecuteRefundActivityOutput::Succeeded { provider_tx_id, .. } => {
                let msg = notification_templates::refund_succeeded_message(
                    &eval.order_no,
                    &provider_tx_id,
                );
                return finish_with_notification(
                    ctx,
                    WorkflowCompletion {
                        phase: RefundCaseStatus::Refunded,
                        case_id: Some(eval.case_id),
                        order_no: Some(eval.order_no.clone()),
                        provider_tx_id: Some(provider_tx_id),
                        customer_message: &msg,
                        summary: "refund executed".to_owned(),
                    },
                )
                .await;
            }
            ExecuteRefundActivityOutput::HardDeclined { reason, .. } => {
                let msg =
                    notification_templates::refund_hard_declined_message(&eval.order_no, &reason);
                return finish_with_notification(
                    ctx,
                    WorkflowCompletion {
                        phase: RefundCaseStatus::FailedManualReview,
                        case_id: Some(eval.case_id),
                        order_no: Some(eval.order_no.clone()),
                        provider_tx_id: None,
                        customer_message: &msg,
                        summary: reason,
                    },
                )
                .await;
            }
            ExecuteRefundActivityOutput::TimeoutUnknown { tx_id, .. } => {
                if let Some(done) =
                    reconcile_after_timeout(ctx, eval, tx_id, &timings, is_final_attempt).await?
                {
                    return Ok(done);
                }
            }
        }
    }

    let msg = notification_templates::refund_reconcile_attempts_exhausted_message(&eval.order_no);
    escalate_refund_to_manual_review(ctx, eval, "reconciliation attempts exhausted", &msg).await
}

async fn run_single_payment_attempt(
    ctx: &mut WorkflowContext<RefundWorkflow>,
    eval: &EvaluateCaseOutput,
    reason: &str,
    provider_idempotency_key: &str,
) -> Result<ExecuteRefundActivityOutput, Box<ActivityExecutionError>> {
    let exec_input = ctx.state_mut(|s| {
        s.phase = RefundCaseStatus::RefundExecuting;
        ExecuteRefundActivityInput {
            workflow_id: s.workflow_id.clone(),
            trace_id: s.trace_id.clone(),
            case_id: eval.case_id,
            order_no: eval.order_no.clone(),
            amount: eval.requested_amount,
            reason: reason.to_owned(),
            provider_idempotency_key: provider_idempotency_key.to_owned(),
            traceparent: s.traceparent.clone(),
        }
    });

    ctx.execute_activity(
        RefundActivities::execute_refund_payment,
        exec_input,
        standard_activity_options(STANDARD_ACTIVITY_TIMEOUT_SECS),
    )
    .await
    .map_err(Box::new)
}

async fn escalate_refund_to_manual_review(
    ctx: &mut WorkflowContext<RefundWorkflow>,
    eval: &EvaluateCaseOutput,
    reason: &str,
    customer_message: &str,
) -> WorkflowResult<RefundWorkflowOutput> {
    complete_case_terminal(
        ctx,
        eval.case_id,
        eval.order_no.clone(),
        RefundCaseStatus::FailedManualReview,
        reason,
        customer_message,
    )
    .await
}

async fn reconcile_before_manual_review(
    ctx: &mut WorkflowContext<RefundWorkflow>,
    eval: &EvaluateCaseOutput,
    failure_reason: &str,
) -> WorkflowResult<RefundWorkflowOutput> {
    let rec_input = ctx.state(|s| ReconcileCasePaymentInput {
        workflow_id: s.workflow_id.clone(),
        trace_id: s.trace_id.clone(),
        case_id: eval.case_id,
        order_no: eval.order_no.clone(),
        traceparent: s.traceparent.clone(),
    });
    let rec_opt = match ctx
        .execute_activity(
            RefundActivities::reconcile_case_payment_on_exhaustion,
            rec_input,
            standard_activity_options(STANDARD_ACTIVITY_TIMEOUT_SECS),
        )
        .await
    {
        Ok(res) => res,
        Err(err @ ActivityExecutionError::Cancelled(_)) => return Err(err.into()),
        Err(err) => {
            if !ctx.is_replaying() {
                let workflow_id = ctx.state(|s| s.workflow_id.clone());
                tracing::warn!(
                    workflow_id = %workflow_id,
                    case_id = %eval.case_id,
                    error = %err,
                    "post-exhaustion payment reconciliation failed; escalating to manual review"
                );
            }
            None
        }
    };
    if let Some(rec) = rec_opt {
        match rec {
            ReconcileRefundActivityOutput::ConfirmedSucceeded { provider_tx_id } => {
                let msg = notification_templates::refund_reconcile_succeeded_message(
                    &eval.order_no,
                    &provider_tx_id,
                );
                return finish_with_notification(
                    ctx,
                    WorkflowCompletion {
                        phase: RefundCaseStatus::Refunded,
                        case_id: Some(eval.case_id),
                        order_no: Some(eval.order_no.clone()),
                        provider_tx_id: Some(provider_tx_id),
                        customer_message: &msg,
                        summary: "confirmed succeeded via post-exhaustion reconciliation"
                            .to_owned(),
                    },
                )
                .await;
            }
            ReconcileRefundActivityOutput::ConfirmedFailed { reason } => {
                let msg = notification_templates::refund_reconcile_failed_message(
                    &eval.order_no,
                    &reason,
                );
                return finish_with_notification(
                    ctx,
                    WorkflowCompletion {
                        phase: RefundCaseStatus::FailedManualReview,
                        case_id: Some(eval.case_id),
                        order_no: Some(eval.order_no.clone()),
                        provider_tx_id: None,
                        customer_message: &msg,
                        summary: reason,
                    },
                )
                .await;
            }
            ReconcileRefundActivityOutput::NotFoundSafeToRetry => {}
        }
    }
    let msg = notification_templates::refund_payment_retry_exhausted_message(&eval.order_no);
    escalate_refund_to_manual_review(ctx, eval, failure_reason, &msg).await
}

async fn reconcile_after_timeout(
    ctx: &mut WorkflowContext<RefundWorkflow>,
    eval: &EvaluateCaseOutput,
    tx_id: Uuid,
    timings: &RefundWorkflowTimings,
    fail_on_not_found: bool,
) -> WorkflowResult<Option<RefundWorkflowOutput>> {
    let rec_input = ctx.state_mut(|s| {
        s.phase = RefundCaseStatus::Reconciling;
        s.reconcile_attempts += 1;
        ReconcileRefundActivityInput {
            workflow_id: s.workflow_id.clone(),
            trace_id: s.trace_id.clone(),
            case_id: eval.case_id,
            order_no: eval.order_no.clone(),
            tx_id,
            fail_on_not_found,
            traceparent: s.traceparent.clone(),
        }
    });

    ctx.timer(Duration::from_secs(timings.reconcile_backoff_secs.max(1)))
        .await;

    let rec = match ctx
        .execute_activity(
            RefundActivities::reconcile_refund_payment,
            rec_input,
            standard_activity_options(STANDARD_ACTIVITY_TIMEOUT_SECS),
        )
        .await
    {
        Ok(res) => res,
        Err(err @ ActivityExecutionError::Cancelled(_)) => return Err(err.into()),
        Err(err) => {
            let reason = format!("refund reconciliation activity failed after retries: {err}");
            let msg =
                notification_templates::refund_reconcile_activity_failed_message(&eval.order_no);
            let output = escalate_refund_to_manual_review(ctx, eval, &reason, &msg).await?;
            return Ok(Some(output));
        }
    };

    match rec {
        ReconcileRefundActivityOutput::ConfirmedSucceeded { provider_tx_id } => {
            let msg = notification_templates::refund_reconcile_succeeded_message(
                &eval.order_no,
                &provider_tx_id,
            );
            Ok(Some(
                finish_with_notification(
                    ctx,
                    WorkflowCompletion {
                        phase: RefundCaseStatus::Refunded,
                        case_id: Some(eval.case_id),
                        order_no: Some(eval.order_no.clone()),
                        provider_tx_id: Some(provider_tx_id),
                        customer_message: &msg,
                        summary: "confirmed succeeded via reconciliation".to_owned(),
                    },
                )
                .await?,
            ))
        }
        ReconcileRefundActivityOutput::ConfirmedFailed { reason } => {
            let msg =
                notification_templates::refund_reconcile_failed_message(&eval.order_no, &reason);
            Ok(Some(
                finish_with_notification(
                    ctx,
                    WorkflowCompletion {
                        phase: RefundCaseStatus::FailedManualReview,
                        case_id: Some(eval.case_id),
                        order_no: Some(eval.order_no.clone()),
                        provider_tx_id: None,
                        customer_message: &msg,
                        summary: reason,
                    },
                )
                .await?,
            ))
        }
        ReconcileRefundActivityOutput::NotFoundSafeToRetry => Ok(None),
    }
}
