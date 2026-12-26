//! SLA escalation and human-in-the-loop decision persistence activities.

use domain::{DomainError, RefundCaseStatus, RiskLevel};
use serde_json::json;
use temporalio_sdk::activities::ActivityError;

use crate::types::{ApplyHumanDecisionInput, EscalateApprovalInput};

use super::{RefundActivities, append_case_audit, errors::map_domain_error, load_case};

pub(super) async fn run_escalate_approval(
    act: &RefundActivities,
    input: &EscalateApprovalInput,
) -> Result<(), ActivityError> {
    match act.approvals.mark_escalated(input.approval_task_id).await {
        Ok(_) | Err(DomainError::Conflict(_)) => {}
        Err(err) => return Err(map_domain_error(err)),
    }

    let case = load_case(&act.cases, input.case_id).await?;
    if case.status == RefundCaseStatus::PendingHumanApproval {
        let updated = act
            .cases
            .update_status_optimistic(
                case.id,
                case.version,
                RefundCaseStatus::EscalatedApproval,
                Some(RiskLevel::Critical),
            )
            .await
            .map_err(map_domain_error)?;

        metrics::counter!("approval_sla_escalations_total").increment(1);

        append_case_audit(
            &act.audit_logs,
            &input.trace_id,
            &updated,
            "APPROVAL_SLA_ESCALATED",
            json!({
                "approval_task_id": input.approval_task_id,
                "workflow_id": input.workflow_id,
            }),
        )
        .await;
    }
    Ok(())
}

async fn ensure_decision_recorded_idempotently(
    act: &RefundActivities,
    input: &ApplyHumanDecisionInput,
) -> Result<(), ActivityError> {
    match act
        .approvals
        .record_decision(
            input.approval_task_id,
            input.actor_id,
            input.decision,
            input.note.clone(),
        )
        .await
    {
        Ok(_) => Ok(()),
        Err(DomainError::Conflict(msg)) => {
            let existing = act
                .approvals
                .find_by_id(input.approval_task_id)
                .await
                .map_err(map_domain_error)?;
            if matches!(
                existing,
                Some(task)
                    if task.decided_by == Some(input.actor_id)
                        && task.decision == Some(input.decision)
            ) {
                Ok(())
            } else {
                Err(map_domain_error(DomainError::Conflict(msg)))
            }
        }
        Err(err) => Err(map_domain_error(err)),
    }
}

pub(super) async fn run_apply_human_decision(
    act: &RefundActivities,
    input: &ApplyHumanDecisionInput,
) -> Result<(), ActivityError> {
    ensure_decision_recorded_idempotently(act, input).await?;

    let target_status = match input.decision {
        domain::ApprovalDecisionKind::Approve => RefundCaseStatus::RefundExecuting,
        domain::ApprovalDecisionKind::Reject => RefundCaseStatus::HumanRejected,
        domain::ApprovalDecisionKind::RequestInfo => RefundCaseStatus::WaitingCustomerInfo,
    };

    let case = load_case(&act.cases, input.case_id).await?;
    if case.status.can_transition_to(target_status) {
        let updated = act
            .cases
            .update_status_optimistic(case.id, case.version, target_status, None)
            .await
            .map_err(map_domain_error)?;

        append_case_audit(
            &act.audit_logs,
            &input.trace_id,
            &updated,
            "WORKFLOW_HUMAN_DECISION_APPLIED",
            json!({
                "approval_task_id": input.approval_task_id,
                "actor_id": input.actor_id,
                "decision": input.decision.as_str(),
                "note": input.note,
            }),
        )
        .await;
    }
    Ok(())
}
