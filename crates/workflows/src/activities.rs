//! Role 2 Temporal Activities bridging `RefundWorkflow` to Role 1 (`agent`) and Role 3 (`domain`/`infrastructure`).

use std::sync::Arc;

use agent::{AgentError, RefundAgent};
use chrono::{Duration, Utc};
use domain::{
    ActorType, ApprovalTaskRepository, AuditLogRepository, CreateRefundCase, DomainError,
    EligibilityOutcome, GatewayError, GatewayQueryResult, GatewayRefundRequest, LineNotifier,
    Money, NewAuditLog, Order, OrderRepository, PaymentGateway, RefundCase, RefundCaseRepository,
    RefundCaseStatus, RefundPolicyConfig, RefundTransaction, RefundTransactionRepository,
    RefundTxStatus, RiskLevel, evaluate_refund_eligibility,
};
use serde_json::json;
use temporalio_macros::activities;
use temporalio_sdk::{
    ApplicationFailure,
    activities::{ActivityContext, ActivityError},
};
use tracing::warn;
use uuid::Uuid;

use crate::types::{
    AnalyzeMessageInput, AnalyzeMessageOutput, ApplyHumanDecisionInput, EscalateApprovalInput,
    EvaluateCaseInput, EvaluateCaseOutput, ExecuteRefundActivityInput, ExecuteRefundActivityOutput,
    NotifyCustomerInput, ReconcileRefundActivityInput, ReconcileRefundActivityOutput,
};

/// Dependency container implementing Temporal activities for refund orchestration.
#[derive(Clone)]
pub struct RefundActivities {
    pub agent: Arc<dyn RefundAgent>,
    pub orders: Arc<dyn OrderRepository>,
    pub cases: Arc<dyn RefundCaseRepository>,
    pub approvals: Arc<dyn ApprovalTaskRepository>,
    pub refund_txs: Arc<dyn RefundTransactionRepository>,
    pub audit_logs: Arc<dyn AuditLogRepository>,
    pub payment_gateway: Arc<dyn PaymentGateway>,
    pub line_notifier: Arc<dyn LineNotifier>,
    pub policy: RefundPolicyConfig,
}

#[activities]
impl RefundActivities {
    /// Invokes Role 1 (`RefundAgent`) to interpret customer intent with read-only tools.
    #[activity]
    pub async fn analyze_customer_message(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: AnalyzeMessageInput,
    ) -> Result<AnalyzeMessageOutput, ActivityError> {
        let output = self
            .agent
            .analyze(input.analysis_input)
            .await
            .map_err(map_agent_error)?;
        Ok(AnalyzeMessageOutput { output })
    }

    /// Runs deterministic eligibility & risk policy evaluation and persists case/approval records.
    #[activity]
    pub async fn evaluate_eligibility_and_prepare_case(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: EvaluateCaseInput,
    ) -> Result<EvaluateCaseOutput, ActivityError> {
        let order =
            load_owned_order(&self.orders, &input.order_no, &input.customer_line_id).await?;
        let amount = resolve_requested_amount(&order, input.requested_minor)?;
        let now = Utc::now();

        let recent_count = self
            .cases
            .count_recent_by_customer(&input.customer_line_id, now - Duration::days(30))
            .await
            .map_err(map_domain_error)?;

        let eligibility =
            evaluate_refund_eligibility(&self.policy, &order, amount, now, recent_count)
                .map_err(map_domain_error)?;

        let case = prepare_evaluating_case(&self.cases, &input, &order, amount).await?;
        let (final_case, approval_task_id, customer_message) =
            finalize_evaluation_state(&self, &input, &case, &eligibility, now).await?;

        append_case_audit(
            &self.audit_logs,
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

    /// Escalates a pending human approval when the SLA deadline elapses.
    #[activity]
    pub async fn escalate_approval_task(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: EscalateApprovalInput,
    ) -> Result<(), ActivityError> {
        let case = load_case(&self.cases, input.case_id).await?;
        if case.status == RefundCaseStatus::PendingHumanApproval {
            let updated = self
                .cases
                .update_status_optimistic(
                    case.id,
                    case.version,
                    RefundCaseStatus::EscalatedApproval,
                    Some(RiskLevel::Critical),
                )
                .await
                .map_err(map_domain_error)?;

            append_case_audit(
                &self.audit_logs,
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

    /// Persists a validated human decision on the task/case idempotently.
    #[activity]
    pub async fn apply_human_decision(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: ApplyHumanDecisionInput,
    ) -> Result<(), ActivityError> {
        match self
            .approvals
            .record_decision(
                input.approval_task_id,
                input.actor_id,
                input.decision,
                input.note.clone(),
            )
            .await
        {
            Ok(_) | Err(DomainError::Conflict(_)) => {}
            Err(err) => return Err(map_domain_error(err)),
        }

        let target_status = match input.decision {
            domain::ApprovalDecisionKind::Approve => RefundCaseStatus::RefundExecuting,
            domain::ApprovalDecisionKind::Reject => RefundCaseStatus::HumanRejected,
            domain::ApprovalDecisionKind::RequestInfo => RefundCaseStatus::WaitingCustomerInfo,
        };

        let case = load_case(&self.cases, input.case_id).await?;
        if case.status.can_transition_to(target_status) {
            let updated = self
                .cases
                .update_status_optimistic(case.id, case.version, target_status, None)
                .await
                .map_err(map_domain_error)?;

            append_case_audit(
                &self.audit_logs,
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

    /// Executes a two-phase payment refund; returns `TimeoutUnknown` instead of throwing so workflow reconciles first.
    #[activity]
    pub async fn execute_refund_payment(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: ExecuteRefundActivityInput,
    ) -> Result<ExecuteRefundActivityOutput, ActivityError> {
        let case = load_case(&self.cases, input.case_id).await?;
        let order = load_order_by_no(&self.orders, &input.order_no).await?;
        let pending_tx = match acquire_or_replay_tx(&self, &input, &case).await? {
            TxAcquire::Ready(tx) => tx,
            TxAcquire::AlreadyDone(done) => return Ok(done),
        };

        let gw_req = GatewayRefundRequest {
            provider_idempotency_key: pending_tx.provider_idempotency_key.clone(),
            order_no: input.order_no.clone(),
            amount: input.amount,
            reason: input.reason.clone(),
        };

        match self.payment_gateway.execute_refund(gw_req).await {
            Ok(resp) => {
                handle_gateway_success(&self, &case, &order, &pending_tx, resp, &input).await
            }
            Err(GatewayError::TimeoutUnknownOutcome(msg)) => {
                handle_gateway_timeout(&self, &case, &pending_tx, &msg, &input).await
            }
            Err(GatewayError::TransientUnavailable(msg)) => Err(ActivityError::from(
                anyhow::anyhow!("transient payment gateway error: {msg}"),
            )),
            Err(GatewayError::PermanentDecline(reason)) => {
                handle_gateway_decline(&self, &case, &pending_tx, &reason, &input).await
            }
        }
    }

    /// Queries the payment gateway by `provider_idempotency_key` after an uncertain timeout.
    #[activity]
    pub async fn reconcile_refund_payment(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: ReconcileRefundActivityInput,
    ) -> Result<ReconcileRefundActivityOutput, ActivityError> {
        let tx = self
            .refund_txs
            .find_by_id(input.tx_id)
            .await
            .map_err(map_domain_error)?
            .ok_or_else(|| non_retryable(format!("refund tx {} not found", input.tx_id)))?;
        let case = load_case(&self.cases, input.case_id).await?;

        if tx.status == RefundTxStatus::Succeeded {
            return Ok(ReconcileRefundActivityOutput::ConfirmedSucceeded {
                provider_tx_id: tx.provider_tx_id.unwrap_or_default(),
            });
        }

        let query_res = self
            .payment_gateway
            .query_refund_by_idempotency_key(&tx.provider_idempotency_key)
            .await
            .map_err(map_gateway_query_error)?;

        match query_res {
            GatewayQueryResult::FoundSucceeded { provider_tx_id, .. } => {
                finalize_reconcile_succeeded(&self, &case, &tx, provider_tx_id, &input).await
            }
            GatewayQueryResult::NotFound => {
                finalize_reconcile_not_found(&self, &case, &tx, &input).await
            }
            GatewayQueryResult::FoundFailed { reason } => {
                finalize_reconcile_failed(&self, &case, &tx, reason, &input).await
            }
        }
    }

    /// Sends a LINE reply (or falls back to push notification) to the customer.
    #[activity]
    pub async fn notify_line_customer(
        self: Arc<Self>,
        _ctx: ActivityContext,
        input: NotifyCustomerInput,
    ) -> Result<(), ActivityError> {
        if let Some(token) = input.reply_token.as_deref() {
            match self.line_notifier.reply_text(token, &input.message).await {
                Ok(()) => return Ok(()),
                Err(err) => {
                    warn!(error = %err, "LINE reply_token expired or failed; falling back to push_text");
                }
            }
        }
        self.line_notifier
            .push_text(&input.customer_line_id, &input.message)
            .await
            .map_err(map_domain_error)
    }
}

enum TxAcquire {
    Ready(RefundTransaction),
    AlreadyDone(ExecuteRefundActivityOutput),
}

async fn acquire_or_replay_tx(
    act: &RefundActivities,
    input: &ExecuteRefundActivityInput,
    case: &RefundCase,
) -> Result<TxAcquire, ActivityError> {
    if let Some(existing) = act
        .refund_txs
        .find_by_idempotency_key(&input.provider_idempotency_key)
        .await
        .map_err(map_domain_error)?
    {
        return match existing.status {
            RefundTxStatus::Succeeded => Ok(TxAcquire::AlreadyDone(
                ExecuteRefundActivityOutput::Succeeded {
                    tx_id: existing.id,
                    provider_tx_id: existing.provider_tx_id.unwrap_or_default(),
                    settled_at: existing.updated_at,
                },
            )),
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
                transition_case_if_allowed(&act.cases, case, RefundCaseStatus::RefundExecuting)
                    .await?;
                Ok(TxAcquire::Ready(existing))
            }
        };
    }

    transition_case_if_allowed(&act.cases, case, RefundCaseStatus::RefundExecuting).await?;
    let tx = act
        .refund_txs
        .create_pending(case.id, &input.provider_idempotency_key, input.amount)
        .await
        .map_err(map_domain_error)?;
    Ok(TxAcquire::Ready(tx))
}

async fn handle_gateway_success(
    act: &RefundActivities,
    case: &RefundCase,
    order: &Order,
    pending_tx: &RefundTransaction,
    resp: domain::GatewayRefundResponse,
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
    act.orders
        .apply_refund_locked(order.id, input.amount)
        .await
        .map_err(map_domain_error)?;
    let fresh_case = load_case(&act.cases, case.id).await?;
    transition_case_if_allowed(&act.cases, &fresh_case, RefundCaseStatus::Refunded).await?;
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
    if let Some(order_id) = case.order_id {
        act.orders
            .apply_refund_locked(order_id, tx.amount)
            .await
            .map_err(map_domain_error)?;
    }
    transition_case_if_allowed(&act.cases, case, RefundCaseStatus::Refunded).await?;
    append_case_audit(
        &act.audit_logs,
        &input.trace_id,
        case,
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
        return Ok(current);
    }

    if let Some(existing_by_wf) = cases
        .find_by_workflow_id(&input.workflow_id)
        .await
        .map_err(map_domain_error)?
    {
        return Ok(existing_by_wf);
    }

    let case_no = format!("RC-{}", &Uuid::now_v7().simple().to_string()[..12]);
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

async fn finalize_evaluation_state(
    act: &RefundActivities,
    input: &EvaluateCaseInput,
    case: &RefundCase,
    eligibility: &EligibilityOutcome,
    now: chrono::DateTime<Utc>,
) -> Result<(RefundCase, Option<Uuid>, String), ActivityError> {
    match eligibility {
        EligibilityOutcome::EligibleAutoApprove { risk_level, .. } => {
            let updated = act
                .cases
                .update_status_optimistic(
                    case.id,
                    case.version,
                    RefundCaseStatus::RefundExecuting,
                    Some(*risk_level),
                )
                .await
                .map_err(map_domain_error)?;
            Ok((
                updated,
                None,
                format!(
                    "您的訂單 {} 退款申請符合自動核准條件，正在為您辦理退款中。",
                    input.order_no
                ),
            ))
        }
        EligibilityOutcome::EligibleNeedsHumanReview {
            risk_level,
            required_role,
            reasons,
        } => {
            let updated = act
                .cases
                .update_status_optimistic(
                    case.id,
                    case.version,
                    RefundCaseStatus::PendingHumanApproval,
                    Some(*risk_level),
                )
                .await
                .map_err(map_domain_error)?;
            let sla_secs = i64::try_from(input.approval_sla_secs).unwrap_or(14_400);
            let task = act
                .approvals
                .create(
                    updated.id,
                    *required_role,
                    now + Duration::seconds(sla_secs.max(1)),
                )
                .await
                .map_err(map_domain_error)?;
            append_case_audit(
                &act.audit_logs,
                &input.trace_id,
                &updated,
                "APPROVAL_TASK_CREATED",
                json!({
                    "approval_task_id": task.id,
                    "required_role": required_role.as_str(),
                    "reasons": reasons,
                }),
            )
            .await;
            let case_no = updated.case_no.clone();
            Ok((
                updated,
                Some(task.id),
                format!(
                    "已收到您的訂單 {} 退款申請（案件編號 {}），目前由專員人工審核中，完成後將立即通知您。",
                    input.order_no, case_no
                ),
            ))
        }
        EligibilityOutcome::Ineligible { reason, .. } => {
            let updated = act
                .cases
                .update_status_optimistic(
                    case.id,
                    case.version,
                    RefundCaseStatus::AutoRejected,
                    None,
                )
                .await
                .map_err(map_domain_error)?;
            Ok((
                updated,
                None,
                format!("很抱歉，訂單 {} 無法辦理退款：{reason}", input.order_no),
            ))
        }
    }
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

async fn load_order_by_no(
    orders: &Arc<dyn OrderRepository>,
    order_no: &str,
) -> Result<Order, ActivityError> {
    orders
        .find_by_order_no(order_no)
        .await
        .map_err(map_domain_error)?
        .ok_or_else(|| non_retryable(format!("order '{order_no}' not found")))
}

async fn load_case(
    cases: &Arc<dyn RefundCaseRepository>,
    case_id: Uuid,
) -> Result<RefundCase, ActivityError> {
    cases
        .find_by_id(case_id)
        .await
        .map_err(map_domain_error)?
        .ok_or_else(|| non_retryable(format!("refund case {case_id} not found")))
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

async fn transition_case_if_allowed(
    cases: &Arc<dyn RefundCaseRepository>,
    case: &RefundCase,
    next: RefundCaseStatus,
) -> Result<(), ActivityError> {
    if case.status == next {
        return Ok(());
    }
    if case.status.can_transition_to(next) {
        cases
            .update_status_optimistic(case.id, case.version, next, None)
            .await
            .map_err(map_domain_error)?;
    }
    Ok(())
}

async fn append_case_audit(
    audit_logs: &Arc<dyn AuditLogRepository>,
    trace_id: &str,
    case: &RefundCase,
    action: &str,
    payload_json: serde_json::Value,
) {
    let _ = audit_logs
        .append(NewAuditLog {
            trace_id: trace_id.to_owned(),
            workflow_id: Some(case.workflow_id.clone()),
            entity_type: "refund_case".to_owned(),
            entity_id: case.id.to_string(),
            actor_type: ActorType::Workflow,
            actor_id: "temporal-refund-worker".to_owned(),
            action: action.to_owned(),
            payload_json,
        })
        .await;
}

fn non_retryable(msg: impl Into<String>) -> ActivityError {
    ActivityError::application(ApplicationFailure::non_retryable(anyhow::anyhow!(
        msg.into()
    )))
}

fn map_agent_error(err: AgentError) -> ActivityError {
    match err {
        AgentError::Provider(msg) => {
            ActivityError::from(anyhow::anyhow!("transient LLM provider error: {msg}"))
        }
        AgentError::Configuration(msg)
        | AgentError::ToolExecution(msg)
        | AgentError::InvalidOutput(msg) => non_retryable(msg),
        AgentError::Domain(domain_err) => map_domain_error(domain_err),
    }
}

fn map_gateway_query_error(err: GatewayError) -> ActivityError {
    match err {
        GatewayError::TimeoutUnknownOutcome(msg) | GatewayError::TransientUnavailable(msg) => {
            ActivityError::from(anyhow::anyhow!("transient gateway query failure: {msg}"))
        }
        GatewayError::PermanentDecline(msg) => non_retryable(msg),
    }
}

fn map_domain_error(err: DomainError) -> ActivityError {
    match err {
        DomainError::Infrastructure(msg) | DomainError::IdempotencyInProgress { key: msg, .. } => {
            ActivityError::from(anyhow::anyhow!("transient infrastructure error: {msg}"))
        }
        other => non_retryable(other.to_string()),
    }
}
