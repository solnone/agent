//! Role 2: Durable `RefundWorkflow` managing conversation signals, HITL updates, SLA timers, and timeout reconciliation.

mod approval;
mod intent;
mod notify;
mod payment;

use std::{
    collections::{BTreeSet, VecDeque},
    time::Duration,
};

use agent::ConversationTurn;
use domain::{ApprovalDecisionKind, EligibilityOutcome, Money, RefundCaseStatus};
use temporalio_common::RetryPolicy;
use temporalio_macros::{workflow, workflow_methods};
use temporalio_sdk::{
    ActivityOptions, SyncWorkflowContext, WorkflowContext, WorkflowContextView, WorkflowResult,
};
use uuid::Uuid;

use crate::types::{
    CustomerMessageSignal, HumanDecisionAck, HumanDecisionUpdate, RefundWorkflowInput,
    RefundWorkflowOutput, RefundWorkflowTimings, WorkflowStatusSnapshot,
};

use approval::{evaluate_case, handle_human_review_step};
use intent::{IntentLoopOutcome, collect_and_analyze_intent};
use notify::{WorkflowCompletion, finish_with_notification};
use payment::execute_and_reconcile_refund;

pub(super) const STANDARD_ACTIVITY_TIMEOUT_SECS: u64 = 30;
pub(super) const NOTIFY_ACTIVITY_TIMEOUT_SECS: u64 = 30;
const DB_ACTIVITY_RETRY_INITIAL_SECS: u64 = 1;
const DB_ACTIVITY_RETRY_MAX_INTERVAL_SECS: u64 = 30;
const DB_ACTIVITY_RETRY_MAX_ATTEMPTS: u32 = 10;
pub(super) const IMAGE_INGEST_UNAVAILABLE_REPLY: &str = "目前圖片附件服務暫時忙碌，無法下載您的圖片，請稍後再重新傳送圖片，或先以文字提供您的訂單編號與退款原因。";
const LLM_ACTIVITY_TIMEOUT_SECS: u64 = 180;
const LLM_ACTIVITY_HEARTBEAT_TIMEOUT_SECS: u64 = 60;
const LLM_ACTIVITY_RETRY_INITIAL_SECS: u64 = 2;
const LLM_ACTIVITY_RETRY_MAX_INTERVAL_SECS: u64 = 30;
const LLM_ACTIVITY_RETRY_MAX_ATTEMPTS: u32 = 4;
pub(super) const MAX_CONSECUTIVE_LLM_FAILURES: u32 = 3;
pub(super) const LLM_TEMPORARY_UNAVAILABLE_REPLY: &str = "目前 AI 客服系統較為忙碌，暫時無法處理您的訊息，請稍候片刻再重新傳送一次，我們將盡快為您協助。";
pub(super) const LLM_CONSECUTIVE_FAILURE_EXPIRE_REPLY: &str = "目前 AI 客服系統持續忙碌中，本次退款諮詢暫時關閉；請稍後重新傳送訊息發起新案件，或聯繫人工客服協助。";
const MAX_PENDING_MESSAGES: usize = 32;
const MAX_WORKFLOW_HISTORY_TURNS: usize = 40;

pub(super) fn push_history_turn(history: &mut Vec<ConversationTurn>, turn: ConversationTurn) {
    history.push(turn);
    if history.len() > MAX_WORKFLOW_HISTORY_TURNS {
        let excess = history.len() - MAX_WORKFLOW_HISTORY_TURNS;
        history.drain(0..excess);
    }
}

/// Durable refund lifecycle workflow for one customer refund request.
#[workflow]
pub struct RefundWorkflow {
    pub(super) workflow_id: String,
    /// `run_id` kept for diagnostics / future replay-safe usage.
    run_id: String,
    pub(super) customer_line_id: String,
    pub(super) trace_id: String,
    pub(super) traceparent: Option<String>,
    pub(super) timings: RefundWorkflowTimings,
    pub(super) phase: RefundCaseStatus,
    pub(super) history: Vec<ConversationTurn>,
    seen_event_ids: BTreeSet<String>,
    pub(super) pending_messages: VecDeque<CustomerMessageSignal>,
    pub(super) last_reply_token: Option<String>,
    pub(super) case_id: Option<Uuid>,
    pub(super) approval_task_id: Option<Uuid>,
    pub(super) order_no: Option<String>,
    pub(super) requested_amount: Option<Money>,
    pub(super) pending_decision: Option<HumanDecisionUpdate>,
    pub(super) sla_escalated: bool,
    pub(super) clarification_turns: u32,
    pub(super) consecutive_llm_failures: u32,
    pub(super) request_info_rounds: u32,
    pub(super) reconcile_attempts: u32,
    pub(super) last_message: Option<String>,
}

#[workflow_methods]
impl RefundWorkflow {
    pub(super) fn update_traceparent(&mut self, raw: Option<&str>) {
        if let Some(tp) = non_empty_trimmed(raw) {
            self.traceparent = Some(tp.to_owned());
        }
    }

    /// Initializes deterministic workflow state from `RefundWorkflowInput`.
    #[init]
    pub fn new(ctx: &WorkflowContextView, input: RefundWorkflowInput) -> Self {
        Self {
            workflow_id: ctx.workflow_id().to_owned(),
            run_id: ctx.run_id().to_owned(),
            customer_line_id: input.customer_line_id,
            trace_id: input.trace_id,
            traceparent: input.traceparent,
            timings: input.timings,
            phase: RefundCaseStatus::Analyzing,
            history: Vec::new(),
            seen_event_ids: BTreeSet::new(),
            pending_messages: VecDeque::new(),
            last_reply_token: None,
            case_id: None,
            approval_task_id: None,
            order_no: None,
            requested_amount: None,
            pending_decision: None,
            sla_escalated: false,
            clarification_turns: 0,
            consecutive_llm_failures: 0,
            request_info_rounds: 0,
            reconcile_attempts: 0,
            last_message: None,
        }
    }

    /// Receives an incoming customer `LINE` message asynchronously via `Temporal` signal, deduplicated by `event_id`.
    #[signal]
    pub fn customer_message(
        &mut self,
        ctx: &mut SyncWorkflowContext<Self>,
        msg: CustomerMessageSignal,
    ) {
        if self.pending_messages.len() >= MAX_PENDING_MESSAGES {
            if !ctx.is_replaying() {
                tracing::warn!(
                    workflow_id = %self.workflow_id,
                    event_id = %msg.event_id,
                    max_pending = MAX_PENDING_MESSAGES,
                    "dropping customer message signal because pending queue is full"
                );
            }
            return;
        }
        if self.seen_event_ids.insert(msg.event_id.clone()) {
            self.pending_messages.push_back(msg);
        }
    }

    /// Validates that human approval update targets an awaiting approval task.
    #[update_validator(submit_human_decision)]
    fn validate_human_decision(
        &self,
        _ctx: &WorkflowContextView,
        input: &HumanDecisionUpdate,
    ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        self.validate_human_decision_state(input)
            .map_err(Into::into)
    }

    fn validate_human_decision_state(&self, input: &HumanDecisionUpdate) -> Result<(), String> {
        if !matches!(
            self.phase,
            RefundCaseStatus::PendingHumanApproval | RefundCaseStatus::EscalatedApproval
        ) {
            return Err(format!(
                "workflow is in phase {}, not awaiting human approval",
                self.phase
            ));
        }
        if self.pending_decision.is_some() {
            return Err("human decision has already been submitted".to_owned());
        }
        if self.approval_task_id != Some(input.task_id) {
            return Err(format!(
                "approval task mismatch: expected {:?}, got {}",
                self.approval_task_id, input.task_id
            ));
        }
        if input.decision == ApprovalDecisionKind::RequestInfo
            && self.request_info_rounds >= self.timings.max_request_info_rounds
        {
            return Err(
                "maximum request-info rounds exceeded; approve or reject this case".to_owned(),
            );
        }
        Ok(())
    }

    /// Accepts a validated human reviewer decision update and wakes the workflow run loop.
    #[update]
    pub fn submit_human_decision(
        &mut self,
        _ctx: &mut SyncWorkflowContext<Self>,
        decision: HumanDecisionUpdate,
    ) -> HumanDecisionAck {
        let current_phase = self.phase;
        let msg = format!("recorded human decision {}", decision.decision);
        self.pending_decision = Some(decision);
        HumanDecisionAck {
            accepted: true,
            workflow_phase: current_phase,
            message: msg,
        }
    }

    /// Returns a read-only point-in-time snapshot of workflow progress.
    #[query]
    pub fn get_status(&self, _ctx: &WorkflowContextView) -> WorkflowStatusSnapshot {
        WorkflowStatusSnapshot {
            workflow_id: self.workflow_id.clone(),
            customer_line_id: self.customer_line_id.clone(),
            phase: self.phase,
            case_id: self.case_id,
            approval_task_id: self.approval_task_id,
            order_no: self.order_no.clone(),
            requested_amount_minor: self.requested_amount.map(Money::minor),
            currency: self.requested_amount.map(Money::currency),
            sla_escalated: self.sla_escalated,
            clarification_turns: self.clarification_turns,
            reconcile_attempts: self.reconcile_attempts,
            pending_message_count: self.pending_messages.len(),
            last_message: self.last_message.clone(),
        }
    }

    /// Orchestrates Role 1 (LLM clarification), Role 3 (rules/payment), and Role 4 (HITL approval).
    #[run]
    pub async fn run(ctx: &mut WorkflowContext<Self>) -> WorkflowResult<RefundWorkflowOutput> {
        loop {
            let ready = match collect_and_analyze_intent(ctx).await? {
                IntentLoopOutcome::Ready(ready) => ready,
                IntentLoopOutcome::Finished(output) => return Ok(output),
            };

            let eval = evaluate_case(ctx, &ready).await?;
            match &eval.eligibility {
                EligibilityOutcome::Ineligible { reason, .. } => {
                    return finish_with_notification(
                        ctx,
                        WorkflowCompletion {
                            phase: RefundCaseStatus::AutoRejected,
                            case_id: Some(eval.case_id),
                            order_no: Some(eval.order_no.clone()),
                            provider_tx_id: None,
                            customer_message: &eval.customer_message,
                            summary: reason.clone(),
                        },
                    )
                    .await;
                }
                EligibilityOutcome::EligibleAutoApprove { .. } => {
                    return execute_and_reconcile_refund(ctx, &eval, &ready.reason).await;
                }
                EligibilityOutcome::EligibleNeedsHumanReview { .. } => {
                    if let Some(output) =
                        handle_human_review_step(ctx, &eval, &ready.reason).await?
                    {
                        return Ok(output);
                    }
                }
            }
        }
    }
}

pub(super) fn non_empty_trimmed(raw: Option<&str>) -> Option<&str> {
    raw.map(str::trim).filter(|t| !t.is_empty())
}

pub(super) fn standard_activity_options(start_to_close_secs: u64) -> ActivityOptions {
    ActivityOptions::with_start_to_close_timeout(Duration::from_secs(start_to_close_secs))
        .retry_policy(RetryPolicy::builder().maximum_attempts(3).build())
        .build()
}

pub(super) fn db_activity_options(start_to_close_secs: u64) -> ActivityOptions {
    ActivityOptions::with_start_to_close_timeout(Duration::from_secs(start_to_close_secs))
        .retry_policy(
            RetryPolicy::builder()
                .initial_interval(Duration::from_secs(DB_ACTIVITY_RETRY_INITIAL_SECS))
                .backoff_coefficient(2.0)
                .maximum_interval(Duration::from_secs(DB_ACTIVITY_RETRY_MAX_INTERVAL_SECS))
                .maximum_attempts(DB_ACTIVITY_RETRY_MAX_ATTEMPTS)
                .build(),
        )
        .build()
}

pub(super) fn llm_activity_options() -> ActivityOptions {
    ActivityOptions::with_start_to_close_timeout(Duration::from_secs(LLM_ACTIVITY_TIMEOUT_SECS))
        .heartbeat_timeout(Duration::from_secs(LLM_ACTIVITY_HEARTBEAT_TIMEOUT_SECS))
        .retry_policy(
            RetryPolicy::builder()
                .initial_interval(Duration::from_secs(LLM_ACTIVITY_RETRY_INITIAL_SECS))
                .backoff_coefficient(2.0)
                .maximum_interval(Duration::from_secs(LLM_ACTIVITY_RETRY_MAX_INTERVAL_SECS))
                .maximum_attempts(LLM_ACTIVITY_RETRY_MAX_ATTEMPTS)
                .build(),
        )
        .build()
}

#[cfg(test)]
mod tests {
    use agent::TurnRole;

    use super::{
        approval::take_pending_human_decision_input,
        intent::{LlmFailureDisposition, record_llm_analysis_failure},
        *,
    };

    fn test_workflow_state() -> RefundWorkflow {
        RefundWorkflow {
            workflow_id: "wf-test".to_owned(),
            run_id: "run-test".to_owned(),
            customer_line_id: "U-1".to_owned(),
            trace_id: "trace-test".to_owned(),
            traceparent: None,
            timings: RefundWorkflowTimings::default(),
            phase: RefundCaseStatus::Analyzing,
            history: Vec::new(),
            seen_event_ids: BTreeSet::new(),
            pending_messages: VecDeque::new(),
            last_reply_token: None,
            case_id: None,
            approval_task_id: None,
            order_no: None,
            requested_amount: None,
            pending_decision: None,
            sla_escalated: false,
            clarification_turns: 1,
            consecutive_llm_failures: 0,
            request_info_rounds: 0,
            reconcile_attempts: 0,
            last_message: None,
        }
    }

    #[test]
    fn llm_activity_options_align_timeout_and_retry_policy() {
        let options = llm_activity_options();
        assert_eq!(
            options.close_timeouts.start_to_close(),
            Some(Duration::from_secs(180))
        );
        assert_eq!(options.heartbeat_timeout, Some(Duration::from_secs(60)));
        let retry = options.retry_policy.expect("expected retry policy");
        assert_eq!(retry.initial_interval(), Duration::from_secs(2));
        assert!((retry.backoff_coefficient() - 2.0).abs() < f64::EPSILON);
        assert_eq!(retry.maximum_interval(), Some(Duration::from_secs(30)));
        assert_eq!(retry.maximum_attempts(), 4);
    }

    #[test]
    fn record_llm_analysis_failure_preserves_clarification_quota_and_caps_consecutive_failures() {
        let mut state = test_workflow_state();

        assert_eq!(
            record_llm_analysis_failure(&mut state),
            LlmFailureDisposition::RetryLater
        );
        assert_eq!(state.clarification_turns, 0);
        assert_eq!(state.consecutive_llm_failures, 1);
        assert_eq!(state.phase, RefundCaseStatus::WaitingCustomerInfo);
        assert_eq!(
            state.history.last(),
            Some(&ConversationTurn {
                role: TurnRole::Assistant,
                text: LLM_TEMPORARY_UNAVAILABLE_REPLY.to_owned(),
            })
        );

        state.clarification_turns = 1;
        state.phase = RefundCaseStatus::Analyzing;
        assert_eq!(
            record_llm_analysis_failure(&mut state),
            LlmFailureDisposition::RetryLater
        );
        assert_eq!(state.clarification_turns, 0);
        assert_eq!(state.consecutive_llm_failures, 2);

        state.clarification_turns = 1;
        state.phase = RefundCaseStatus::Analyzing;
        assert_eq!(
            record_llm_analysis_failure(&mut state),
            LlmFailureDisposition::ExpireSession
        );
        assert_eq!(state.clarification_turns, 0);
        assert_eq!(state.consecutive_llm_failures, 3);
    }

    #[test]
    fn workflow_pii_redaction_preserves_image_evidence_summary_and_scrubs_pii() {
        let evidence = "[顧客已上傳佐證圖片] attachment_id=550e8400-e29b-41d4-a716-446655440000 sha256=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        assert_eq!(domain::redact_pii_string(evidence), evidence);

        let customer_msg = "聯絡 alice@example.com，電話 0912-345-678，卡號 4111-1111-1111-1111";
        let scrubbed = domain::redact_pii_string(customer_msg);
        assert_eq!(
            scrubbed,
            "聯絡 [REDACTED_EMAIL]，電話 [REDACTED_PHONE]，卡號 [REDACTED_CARD]"
        );
    }

    fn sample_human_decision(task_id: Uuid, decision: ApprovalDecisionKind) -> HumanDecisionUpdate {
        HumanDecisionUpdate {
            task_id,
            actor_id: Uuid::new_v4(),
            decision,
            note: Some("note".to_owned()),
            trace_id: None,
            traceparent: None,
        }
    }

    #[test]
    fn validate_human_decision_state_enforces_phase_task_duplicate_and_round_limits() {
        let task_id = Uuid::new_v4();
        let mut state = test_workflow_state();
        let approve = sample_human_decision(task_id, ApprovalDecisionKind::Approve);

        assert!(state.validate_human_decision_state(&approve).is_err());

        state.phase = RefundCaseStatus::PendingHumanApproval;
        state.approval_task_id = Some(task_id);
        assert!(state.validate_human_decision_state(&approve).is_ok());

        let wrong_task = sample_human_decision(Uuid::new_v4(), ApprovalDecisionKind::Approve);
        assert!(state.validate_human_decision_state(&wrong_task).is_err());

        state.pending_decision = Some(approve.clone());
        assert!(state.validate_human_decision_state(&approve).is_err());
        state.pending_decision = None;

        state.request_info_rounds = state.timings.max_request_info_rounds;
        let req_info = sample_human_decision(task_id, ApprovalDecisionKind::RequestInfo);
        assert!(state.validate_human_decision_state(&req_info).is_err());
    }

    #[test]
    fn take_pending_human_decision_clears_approval_task_and_checks_task_id() {
        let task_id = Uuid::new_v4();
        let case_id = Uuid::new_v4();
        let mut state = test_workflow_state();
        state.phase = RefundCaseStatus::PendingHumanApproval;
        state.approval_task_id = Some(task_id);
        state.pending_decision = Some(sample_human_decision(
            task_id,
            ApprovalDecisionKind::RequestInfo,
        ));

        let mismatch = take_pending_human_decision_input(&mut state, case_id, Uuid::new_v4());
        assert!(mismatch.is_err());

        state.pending_decision = Some(sample_human_decision(
            task_id,
            ApprovalDecisionKind::RequestInfo,
        ));
        let (taken, inp) = take_pending_human_decision_input(&mut state, case_id, task_id)
            .expect("expected valid decision");
        assert_eq!(taken.task_id, task_id);
        assert_eq!(inp.approval_task_id, task_id);
        assert_eq!(state.approval_task_id, None);
        assert!(state.pending_decision.is_none());

        let concurrent_approve = sample_human_decision(task_id, ApprovalDecisionKind::Approve);
        assert!(
            state
                .validate_human_decision_state(&concurrent_approve)
                .is_err()
        );
    }

    #[test]
    fn db_and_notify_activity_options_match_reliability_budgets() {
        const { assert!(NOTIFY_ACTIVITY_TIMEOUT_SECS >= 30) };
        let opts = db_activity_options(STANDARD_ACTIVITY_TIMEOUT_SECS);
        let retry = opts.retry_policy.expect("expected db retry policy");
        assert_eq!(retry.initial_interval(), Duration::from_secs(1));
        assert!((retry.backoff_coefficient() - 2.0).abs() < f64::EPSILON);
        assert_eq!(retry.maximum_interval(), Some(Duration::from_secs(30)));
        assert_eq!(retry.maximum_attempts(), 10);
    }
}
