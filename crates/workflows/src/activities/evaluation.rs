//! Idempotent case preparation, eligibility evaluation, SLA escalation, and HITL decision activities.

use std::sync::Arc;

use chrono::{DateTime, Duration, Utc};
use domain::{
    CreateRefundCase, DomainError, EligibilityOutcome, Money, Order, OrderRepository, RefundCase,
    RefundCaseRepository, RefundCaseStatus, RiskLevel, evaluate_refund_eligibility,
    notification_templates,
};
use serde_json::json;
use temporalio_sdk::activities::ActivityError;
use uuid::Uuid;

use crate::types::{
    ApplyHumanDecisionInput, EscalateApprovalInput, EvaluateCaseInput, EvaluateCaseOutput,
};

use super::{
    RefundActivities, append_case_audit,
    errors::{map_domain_error, non_retryable},
    load_case,
};

pub(super) async fn run_evaluate_and_prepare(
    act: &RefundActivities,
    input: &EvaluateCaseInput,
) -> Result<EvaluateCaseOutput, ActivityError> {
    let order = load_owned_order(&act.orders, &input.order_no, &input.customer_line_id).await?;
    let amount = resolve_requested_amount(&order, input.requested_minor)?;
    let now = input.evaluated_at.unwrap_or_else(Utc::now);

    let case = prepare_evaluating_case(&act.cases, input, &order, amount).await?;
    let recent_count = act
        .cases
        .count_recent_by_customer(
            &input.customer_line_id,
            now - Duration::days(30),
            Some(case.id),
        )
        .await
        .map_err(map_domain_error)?;

    let eligibility = evaluate_refund_eligibility(&act.policy, &order, amount, now, recent_count)
        .map_err(map_domain_error)?;
    if let Err(err) = act
        .attachments
        .link_workflow_attachments_to_case(&input.workflow_id, case.id)
        .await
    {
        tracing::warn!(
            workflow_id = %input.workflow_id,
            case_id = %case.id,
            error = %err,
            "failed to link pre-case workflow attachments to refund case"
        );
    }
    let (final_case, approval_task_id, customer_message) =
        finalize_evaluation_state(act, input, &case, &eligibility, now).await?;

    append_case_audit(
        &act.audit_logs,
        &input.trace_id,
        &final_case,
        "ELIGIBILITY_EVALUATED",
        json!({
            "order_no": order.order_no,
            "amount_minor": amount.minor(),
            "currency": amount.currency().as_str(),
            "eligibility": &eligibility,
            "approval_task_id": approval_task_id,
        }),
    )
    .await;

    Ok(EvaluateCaseOutput {
        case_id: final_case.id,
        order_no: order.order_no,
        requested_amount: amount,
        eligibility,
        approval_task_id,
        customer_message,
    })
}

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

async fn prepare_evaluating_case(
    cases: &Arc<dyn RefundCaseRepository>,
    input: &EvaluateCaseInput,
    order: &Order,
    amount: Money,
) -> Result<RefundCase, ActivityError> {
    if let Some(existing_id) = input.existing_case_id {
        let mut current = load_case(cases, existing_id).await?;
        if current.status == RefundCaseStatus::WaitingCustomerInfo {
            current = cases
                .update_status_optimistic(
                    current.id,
                    current.version,
                    RefundCaseStatus::Analyzing,
                    None,
                )
                .await
                .map_err(map_domain_error)?;
        }
        if current.status == RefundCaseStatus::Analyzing {
            current = cases
                .update_status_optimistic(
                    current.id,
                    current.version,
                    RefundCaseStatus::EvaluatingEligibility,
                    None,
                )
                .await
                .map_err(map_domain_error)?;
        }
        if !matches!(current.status, RefundCaseStatus::EvaluatingEligibility) {
            return Ok(current);
        }
        return cases
            .update_request_details(
                current.id,
                Some(order.id),
                Some(amount),
                Some(input.reason.clone()),
            )
            .await
            .map_err(map_domain_error);
    }

    let case_no = deterministic_case_no(&input.run_id);
    if let Some(existing) = cases
        .find_by_case_no(&case_no)
        .await
        .map_err(map_domain_error)?
    {
        if existing.workflow_id != input.workflow_id
            || existing.customer_line_id != input.customer_line_id
        {
            return Err(non_retryable(format!(
                "case_no collision detected for '{case_no}': existing case belongs to a different workflow or customer"
            )));
        }
        return Ok(existing);
    }

    cases
        .create(CreateRefundCase {
            case_no,
            order_id: Some(order.id),
            workflow_id: input.workflow_id.clone(),
            customer_line_id: input.customer_line_id.clone(),
            requested_amount: Some(amount),
            reason: Some(input.reason.clone()),
            status: RefundCaseStatus::EvaluatingEligibility,
            risk_level: RiskLevel::Low,
            initiator_user_id: None,
        })
        .await
        .map_err(map_domain_error)
}

const DEFAULT_APPROVAL_SLA_SECS: i64 = 14_400;

async fn ensure_case_status(
    cases: &Arc<dyn RefundCaseRepository>,
    case: &RefundCase,
    already_at: &[RefundCaseStatus],
    target: RefundCaseStatus,
    risk_level: Option<RiskLevel>,
) -> Result<RefundCase, ActivityError> {
    if already_at.contains(&case.status) {
        return Ok(case.clone());
    }
    cases
        .update_status_optimistic(case.id, case.version, target, risk_level)
        .await
        .map_err(map_domain_error)
}

async fn finalize_evaluation_state(
    act: &RefundActivities,
    input: &EvaluateCaseInput,
    case: &RefundCase,
    eligibility: &EligibilityOutcome,
    now: DateTime<Utc>,
) -> Result<(RefundCase, Option<Uuid>, String), ActivityError> {
    match eligibility {
        EligibilityOutcome::EligibleAutoApprove { risk_level, .. } => {
            let updated = ensure_case_status(
                &act.cases,
                case,
                &[RefundCaseStatus::RefundExecuting],
                RefundCaseStatus::RefundExecuting,
                Some(*risk_level),
            )
            .await?;
            Ok((
                updated,
                None,
                notification_templates::refund_auto_approved_message(&input.order_no),
            ))
        }
        EligibilityOutcome::EligibleNeedsHumanReview {
            risk_level,
            required_role,
            reasons,
        } => {
            let updated = ensure_case_status(
                &act.cases,
                case,
                &[
                    RefundCaseStatus::PendingHumanApproval,
                    RefundCaseStatus::EscalatedApproval,
                ],
                RefundCaseStatus::PendingHumanApproval,
                Some(*risk_level),
            )
            .await?;
            let task_id =
                ensure_open_approval_task(act, input, &updated, *required_role, reasons, now)
                    .await?;
            let case_no = updated.case_no.clone();
            Ok((
                updated,
                Some(task_id),
                notification_templates::refund_pending_human_review_message(
                    &input.order_no,
                    &case_no,
                ),
            ))
        }
        EligibilityOutcome::Ineligible { reason, .. } => {
            let updated = ensure_case_status(
                &act.cases,
                case,
                &[RefundCaseStatus::AutoRejected],
                RefundCaseStatus::AutoRejected,
                None,
            )
            .await?;
            Ok((
                updated,
                None,
                notification_templates::refund_auto_rejected_message(&input.order_no, reason),
            ))
        }
    }
}

async fn ensure_open_approval_task(
    act: &RefundActivities,
    input: &EvaluateCaseInput,
    case: &RefundCase,
    required_role: domain::UserRole,
    reasons: &[String],
    now: DateTime<Utc>,
) -> Result<Uuid, ActivityError> {
    if let Some(existing_task) = act
        .approvals
        .find_open_by_case_id(case.id)
        .await
        .map_err(map_domain_error)?
    {
        return Ok(existing_task.id);
    }

    let sla_secs = i64::try_from(input.approval_sla_secs).unwrap_or(DEFAULT_APPROVAL_SLA_SECS);
    let task = act
        .approvals
        .create(
            case.id,
            required_role,
            now + Duration::seconds(sla_secs.max(1)),
        )
        .await
        .map_err(map_domain_error)?;

    append_case_audit(
        &act.audit_logs,
        &input.trace_id,
        case,
        "APPROVAL_TASK_CREATED",
        json!({
            "approval_task_id": task.id,
            "required_role": required_role.as_str(),
            "reasons": reasons,
        }),
    )
    .await;

    Ok(task.id)
}

fn deterministic_case_no(run_id: &str) -> String {
    let trimmed = run_id.trim();
    if trimmed.is_empty() {
        return "RC-UNKNOWN".to_owned();
    }
    let digest = infrastructure::sha256_hex(trimmed.as_bytes());
    format!("RC-{}", digest[..16].to_ascii_uppercase())
}

async fn load_owned_order(
    orders: &Arc<dyn OrderRepository>,
    order_no: &str,
    customer_line_id: &str,
) -> Result<Order, ActivityError> {
    orders
        .find_by_order_no_for_customer(order_no, customer_line_id)
        .await
        .map_err(map_domain_error)?
        .ok_or_else(|| {
            non_retryable(format!(
                "order '{order_no}' not found for customer '{customer_line_id}'"
            ))
        })
}

fn resolve_requested_amount(
    order: &Order,
    requested_minor: Option<i64>,
) -> Result<Money, ActivityError> {
    match requested_minor {
        Some(minor) => Money::new(minor, order.currency()).map_err(map_domain_error),
        None => order.remaining_refundable().map_err(map_domain_error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic_case_no_hashes_run_id_and_handles_empty() {
        let a = deterministic_case_no("01949cf8-0000-7000-8000-000000000001");
        let b = deterministic_case_no("01949cf8-0000-7000-8000-000000000002");
        assert!(a.starts_with("RC-") && a.len() == 19);
        assert!(b.starts_with("RC-") && b.len() == 19);
        assert_ne!(a, b);
        assert_eq!(
            a,
            deterministic_case_no("01949cf8-0000-7000-8000-000000000001")
        );
        assert_eq!(deterministic_case_no(""), "RC-UNKNOWN");
        assert_eq!(deterministic_case_no("   "), "RC-UNKNOWN");
    }
}
