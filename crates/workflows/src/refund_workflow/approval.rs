//! Eligibility evaluation and Human-in-the-Loop approval wait/decision orchestration.

use agent::{ConversationTurn, TurnRole};
use domain::{
    ApprovalDecisionKind, EligibilityOutcome, NotificationEventKind, RefundCaseStatus,
    notification_templates,
};
use temporalio_sdk::{ApplicationFailure, WorkflowContext, WorkflowResult};
use uuid::Uuid;

use crate::{
    activities::RefundActivities,
    types::{
        ApplyHumanDecisionInput, EscalateApprovalInput, EvaluateCaseInput, EvaluateCaseOutput,
        HumanDecisionUpdate, RefundWorkflowOutput,
    },
};

use super::{
    RefundWorkflow, STANDARD_ACTIVITY_TIMEOUT_SECS, db_activity_options,
    intent::{ReadyIntent, wait_condition_with_timeout},
    notify::{
        WorkflowCompletion, complete_case_terminal, finish_with_notification, notify_case_milestone,
    },
    payment::execute_and_reconcile_refund,
    push_history_turn,
};

pub(super) enum HumanStepOutcome {
    Approved,
    Rejected(Option<String>),
    RequestInfo(Option<String>),
    EscalationTimedOut,
}

pub(super) async fn evaluate_case(
    ctx: &mut WorkflowContext<RefundWorkflow>,
    ready: &ReadyIntent,
) -> WorkflowResult<EvaluateCaseOutput> {
    let evaluated_at = ctx
        .workflow_time()
        .map(chrono::DateTime::<chrono::Utc>::from);
    let input = ctx.state(|s| EvaluateCaseInput {
        workflow_id: s.workflow_id.clone(),
        run_id: s.run_id.clone(),
        trace_id: s.trace_id.clone(),
        customer_line_id: s.customer_line_id.clone(),
        existing_case_id: s.case_id,
        order_no: ready.order_no.clone(),
        requested_minor: ready.requested_minor,
        reason: ready.reason.clone(),
        customer_summary: ready.customer_summary.clone(),
        approval_sla_secs: s.timings.approval_sla_secs,
        evaluated_at,
        traceparent: s.traceparent.clone(),
    });

    let eval = ctx
        .execute_activity(
            RefundActivities::evaluate_eligibility_and_prepare_case,
            input,
            db_activity_options(STANDARD_ACTIVITY_TIMEOUT_SECS),
        )
        .await?;

    ctx.state_mut(|s| {
        s.case_id = Some(eval.case_id);
        s.approval_task_id = eval.approval_task_id;
        s.order_no = Some(eval.order_no.clone());
        s.requested_amount = Some(eval.requested_amount);
        s.phase = match eval.eligibility {
            EligibilityOutcome::EligibleAutoApprove { .. } => RefundCaseStatus::RefundExecuting,
            EligibilityOutcome::EligibleNeedsHumanReview { .. } => {
                RefundCaseStatus::PendingHumanApproval
            }
            EligibilityOutcome::Ineligible { .. } => RefundCaseStatus::AutoRejected,
        };
    });

    Ok(eval)
}

pub(super) async fn handle_human_review_step(
    ctx: &mut WorkflowContext<RefundWorkflow>,
    eval: &EvaluateCaseOutput,
    reason: &str,
) -> WorkflowResult<Option<RefundWorkflowOutput>> {
    let round = ctx.state(|s| s.request_info_rounds);
    let _ = notify_case_milestone(
        ctx,
        eval.case_id,
        NotificationEventKind::PendingHumanReview,
        round,
        &eval.customer_message,
    )
    .await?;
    match wait_and_apply_human_decision(ctx, eval).await? {
        HumanStepOutcome::Approved => {
            Ok(Some(execute_and_reconcile_refund(ctx, eval, reason).await?))
        }
        HumanStepOutcome::Rejected(note) => {
            let summary = note.unwrap_or_else(|| "人工審核未通過".to_owned());
            let msg =
                notification_templates::refund_human_rejected_message(&eval.order_no, &summary);
            Ok(Some(
                finish_with_notification(
                    ctx,
                    WorkflowCompletion {
                        phase: RefundCaseStatus::HumanRejected,
                        case_id: Some(eval.case_id),
                        order_no: Some(eval.order_no.clone()),
                        provider_tx_id: None,
                        customer_message: &msg,
                        summary,
                    },
                )
                .await?,
            ))
        }
        HumanStepOutcome::RequestInfo(note) => {
            let raw_prompt = note.unwrap_or_else(|| {
                "審核專員請您補充說明退款原因或商品狀況，請直接回覆訊息。".to_owned()
            });
            let prompt = domain::redact_pii_string(&raw_prompt);
            let next_round = ctx.state_mut(|s| {
                s.approval_task_id = None;
                s.pending_decision = None;
                s.sla_escalated = false;
                s.clarification_turns = 0;
                s.consecutive_llm_failures = 0;
                s.request_info_rounds += 1;
                // Drop stale messages queued during human review so they cannot be treated
                // as answers to the reviewer's prompt or prematurely exhaust clarification_turns.
                s.pending_messages.clear();
                push_history_turn(
                    &mut s.history,
                    ConversationTurn {
                        role: TurnRole::Assistant,
                        text: prompt.clone(),
                    },
                );
                s.request_info_rounds
            });
            let _ = notify_case_milestone(
                ctx,
                eval.case_id,
                NotificationEventKind::ApprovalInfoRequested,
                next_round,
                &prompt,
            )
            .await?;
            Ok(None)
        }
        HumanStepOutcome::EscalationTimedOut => {
            let timeout_reason = "escalated human approval timed out";
            let msg = notification_templates::refund_approval_timeout_message(&eval.order_no);
            Ok(Some(
                complete_case_terminal(
                    ctx,
                    eval.case_id,
                    eval.order_no.clone(),
                    RefundCaseStatus::FailedManualReview,
                    timeout_reason,
                    &msg,
                )
                .await?,
            ))
        }
    }
}

async fn wait_and_apply_human_decision(
    ctx: &mut WorkflowContext<RefundWorkflow>,
    eval: &EvaluateCaseOutput,
) -> WorkflowResult<HumanStepOutcome> {
    let (sla_secs, escalated_timeout_secs) = ctx.state(|s| {
        (
            s.timings.approval_sla_secs,
            s.timings.escalated_approval_timeout_secs,
        )
    });
    let task_id = eval.approval_task_id.ok_or_else(|| {
        ApplicationFailure::non_retryable(anyhow::anyhow!(
            "missing approval_task_id for human review case {}",
            eval.case_id
        ))
    })?;

    let decided_before_sla =
        wait_condition_with_timeout(ctx, sla_secs, |s| s.pending_decision.is_some()).await?;

    if !decided_before_sla {
        let escalate_input = ctx.state(|s| EscalateApprovalInput {
            workflow_id: s.workflow_id.clone(),
            trace_id: s.trace_id.clone(),
            case_id: eval.case_id,
            approval_task_id: task_id,
            traceparent: s.traceparent.clone(),
        });
        ctx.execute_activity(
            RefundActivities::escalate_approval_task,
            escalate_input,
            db_activity_options(STANDARD_ACTIVITY_TIMEOUT_SECS),
        )
        .await?;
        ctx.state_mut(|s| {
            s.sla_escalated = true;
            s.phase = RefundCaseStatus::EscalatedApproval;
        });
        let decided_after_escalation =
            wait_condition_with_timeout(ctx, escalated_timeout_secs, |s| {
                s.pending_decision.is_some()
            })
            .await?;
        if !decided_after_escalation {
            let timed_out = ctx.state_mut(|s| {
                if s.pending_decision.is_some() {
                    return false;
                }
                s.phase = RefundCaseStatus::FailedManualReview;
                s.approval_task_id = None;
                true
            });
            if timed_out {
                return Ok(HumanStepOutcome::EscalationTimedOut);
            }
        }
    }

    let (decision, apply_input) = ctx
        .state_mut(|s| take_pending_human_decision_input(s, eval.case_id, task_id))
        .map_err(|msg| ApplicationFailure::non_retryable(anyhow::anyhow!(msg)))?;

    ctx.execute_activity(
        RefundActivities::apply_human_decision,
        apply_input,
        db_activity_options(STANDARD_ACTIVITY_TIMEOUT_SECS),
    )
    .await?;

    match decision.decision {
        ApprovalDecisionKind::Approve => {
            ctx.state_mut(|s| s.phase = RefundCaseStatus::RefundExecuting);
            Ok(HumanStepOutcome::Approved)
        }
        ApprovalDecisionKind::Reject => {
            ctx.state_mut(|s| s.phase = RefundCaseStatus::HumanRejected);
            Ok(HumanStepOutcome::Rejected(decision.note))
        }
        ApprovalDecisionKind::RequestInfo => {
            ctx.state_mut(|s| s.phase = RefundCaseStatus::WaitingCustomerInfo);
            Ok(HumanStepOutcome::RequestInfo(decision.note))
        }
    }
}

pub(super) fn take_pending_human_decision_input(
    s: &mut RefundWorkflow,
    case_id: Uuid,
    expected_task_id: Uuid,
) -> Result<(HumanDecisionUpdate, ApplyHumanDecisionInput), String> {
    let Some(d) = s.pending_decision.take() else {
        return Err("human decision missing after wait_condition completed".to_owned());
    };
    if d.task_id != expected_task_id {
        return Err(format!(
            "pending human decision task mismatch: expected {expected_task_id}, got {}",
            d.task_id
        ));
    }
    // Clear approval_task_id before awaiting apply_human_decision so concurrent
    // submit_human_decision updates cannot slip into pending_decision while in flight.
    s.approval_task_id = None;
    let trace_id = d
        .trace_id
        .as_deref()
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .map_or_else(|| s.trace_id.clone(), str::to_owned);
    let traceparent = d
        .traceparent
        .as_deref()
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .map_or_else(|| s.traceparent.clone(), |t| Some(t.to_owned()));
    s.traceparent.clone_from(&traceparent);
    let inp = ApplyHumanDecisionInput {
        workflow_id: s.workflow_id.clone(),
        trace_id,
        case_id,
        approval_task_id: d.task_id,
        actor_id: d.actor_id,
        decision: d.decision,
        note: d.note.clone(),
        traceparent,
    };
    Ok((d, inp))
}
