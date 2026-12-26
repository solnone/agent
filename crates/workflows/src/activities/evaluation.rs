//! Idempotent case preparation and eligibility evaluation activity.

use std::sync::Arc;

use chrono::{DateTime, Duration, Utc};
use domain::{
    CreateRefundCase, EligibilityOutcome, FREQUENT_REFUND_LOOKBACK_DAYS, Money, Order,
    OrderRepository, RefundCase, RefundCaseRepository, RefundCaseStatus, RefundWorkflowTimings,
    RiskLevel, evaluate_refund_eligibility, notification_templates,
};
use serde_json::json;
use temporalio_sdk::activities::ActivityError;
use uuid::Uuid;

use crate::types::{EvaluateCaseInput, EvaluateCaseOutput};

use super::{
    RefundActivities, append_case_audit,
    errors::{map_domain_error, non_retryable},
    load_case, transition_case_status,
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
            now - Duration::days(FREQUENT_REFUND_LOOKBACK_DAYS),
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

async fn prepare_evaluating_case(
    cases: &Arc<dyn RefundCaseRepository>,
    input: &EvaluateCaseInput,
    order: &Order,
    amount: Money,
) -> Result<RefundCase, ActivityError> {
    if let Some(existing_id) = input.existing_case_id {
        return reopen_existing_case_for_evaluation(cases, existing_id, input, order, amount).await;
    }
    find_or_create_case_by_run_id(cases, input, order, amount).await
}

async fn reopen_existing_case_for_evaluation(
    cases: &Arc<dyn RefundCaseRepository>,
    existing_id: Uuid,
    input: &EvaluateCaseInput,
    order: &Order,
    amount: Money,
) -> Result<RefundCase, ActivityError> {
    let mut current = load_case(cases, existing_id).await?;
    if current.status == RefundCaseStatus::WaitingCustomerInfo {
        current =
            transition_case_status(cases, &current, RefundCaseStatus::Analyzing, None).await?;
    }
    if current.status == RefundCaseStatus::Analyzing {
        current = transition_case_status(
            cases,
            &current,
            RefundCaseStatus::EvaluatingEligibility,
            None,
        )
        .await?;
    }
    if !matches!(current.status, RefundCaseStatus::EvaluatingEligibility) {
        return Ok(current);
    }
    cases
        .update_request_details(
            current.id,
            Some(order.id),
            Some(amount),
            Some(input.reason.clone()),
        )
        .await
        .map_err(map_domain_error)
}

async fn find_or_create_case_by_run_id(
    cases: &Arc<dyn RefundCaseRepository>,
    input: &EvaluateCaseInput,
    order: &Order,
    amount: Money,
) -> Result<RefundCase, ActivityError> {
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

async fn ensure_case_status(
    cases: &Arc<dyn RefundCaseRepository>,
    case: RefundCase,
    already_at: &[RefundCaseStatus],
    target: RefundCaseStatus,
    risk_level: Option<RiskLevel>,
) -> Result<RefundCase, ActivityError> {
    if already_at.contains(&case.status) {
        return Ok(case);
    }
    transition_case_status(cases, &case, target, risk_level).await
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
                case.clone(),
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
                case.clone(),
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
            let message = notification_templates::refund_pending_human_review_message(
                &input.order_no,
                &updated.case_no,
            );
            Ok((updated, Some(task_id), message))
        }
        EligibilityOutcome::Ineligible { reason, .. } => {
            let updated = ensure_case_status(
                &act.cases,
                case.clone(),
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

    let default_sla_secs =
        i64::try_from(RefundWorkflowTimings::default().approval_sla_secs).unwrap_or(14_400);
    let sla_secs = i64::try_from(input.approval_sla_secs).unwrap_or(default_sla_secs);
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
