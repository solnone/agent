//! Role 2: Durable `RefundWorkflow` managing conversation signals, HITL updates, SLA timers, and timeout reconciliation.

use std::{
    collections::{BTreeSet, VecDeque},
    pin::pin,
    time::Duration,
};

use agent::{AgentAnalysisInput, ConversationTurn, RefundIntentDecision, TurnRole};
use domain::{
    ApprovalDecisionKind, EligibilityOutcome, Money, NotificationEventKind, RefundCaseStatus,
    canonical_case_notification_dedupe_key, canonical_provider_idempotency_key,
    notification_templates,
};
use temporalio_common::RetryPolicy;
use temporalio_macros::{workflow, workflow_methods};
use temporalio_sdk::{
    ActivityExecutionError, ActivityOptions, ApplicationFailure, CancellableFuture,
    SyncWorkflowContext, WorkflowContext, WorkflowContextView, WorkflowResult, workflows::select,
};
use uuid::Uuid;

use crate::{
    activities::RefundActivities,
    types::{
        AnalyzeMessageInput, AnalyzeMessageOutput, ApplyHumanDecisionInput, CustomerMessageSignal,
        EscalateApprovalInput, EvaluateCaseInput, EvaluateCaseOutput, ExecuteRefundActivityInput,
        ExecuteRefundActivityOutput, HumanDecisionAck, HumanDecisionUpdate, IngestLineImageInput,
        IngestLineImageOutput, MarkCaseTerminalInput, NotifyCustomerInput, NotifyOutboxMeta,
        ReconcileCasePaymentInput, ReconcileRefundActivityInput, ReconcileRefundActivityOutput,
        RefundWorkflowInput, RefundWorkflowOutput, RefundWorkflowTimings, WorkflowStatusSnapshot,
    },
};

const STANDARD_ACTIVITY_TIMEOUT_SECS: u64 = 30;
const NOTIFY_ACTIVITY_TIMEOUT_SECS: u64 = 30;
const DB_ACTIVITY_RETRY_INITIAL_SECS: u64 = 1;
const DB_ACTIVITY_RETRY_MAX_INTERVAL_SECS: u64 = 30;
const DB_ACTIVITY_RETRY_MAX_ATTEMPTS: u32 = 10;
const IMAGE_INGEST_UNAVAILABLE_REPLY: &str = "目前圖片附件服務暫時忙碌，無法下載您的圖片，請稍後再重新傳送圖片，或先以文字提供您的訂單編號與退款原因。";
const LLM_ACTIVITY_TIMEOUT_SECS: u64 = 180;
const LLM_ACTIVITY_HEARTBEAT_TIMEOUT_SECS: u64 = 60;
const LLM_ACTIVITY_RETRY_INITIAL_SECS: u64 = 2;
const LLM_ACTIVITY_RETRY_MAX_INTERVAL_SECS: u64 = 30;
const LLM_ACTIVITY_RETRY_MAX_ATTEMPTS: u32 = 4;
const MAX_CONSECUTIVE_LLM_FAILURES: u32 = 3;
const LLM_TEMPORARY_UNAVAILABLE_REPLY: &str = "目前 AI 客服系統較為忙碌，暫時無法處理您的訊息，請稍候片刻再重新傳送一次，我們將盡快為您協助。";
const LLM_CONSECUTIVE_FAILURE_EXPIRE_REPLY: &str = "目前 AI 客服系統持續忙碌中，本次退款諮詢暫時關閉；請稍後重新傳送訊息發起新案件，或聯繫人工客服協助。";
const MAX_PENDING_MESSAGES: usize = 32;
const MAX_WORKFLOW_HISTORY_TURNS: usize = 40;

fn push_history_turn(history: &mut Vec<ConversationTurn>, turn: ConversationTurn) {
    history.push(turn);
    if history.len() > MAX_WORKFLOW_HISTORY_TURNS {
        let excess = history.len() - MAX_WORKFLOW_HISTORY_TURNS;
        history.drain(0..excess);
    }
}

/// Durable refund lifecycle workflow for one customer refund request.
#[workflow]
pub struct RefundWorkflow {
    workflow_id: String,
    run_id: String,
    customer_line_id: String,
    trace_id: String,
    traceparent: Option<String>,
    timings: RefundWorkflowTimings,
    phase: RefundCaseStatus,
    history: Vec<ConversationTurn>,
    seen_event_ids: BTreeSet<String>,
    pending_messages: VecDeque<CustomerMessageSignal>,
    last_reply_token: Option<String>,
    case_id: Option<Uuid>,
    approval_task_id: Option<Uuid>,
    order_no: Option<String>,
    requested_amount: Option<Money>,
    pending_decision: Option<HumanDecisionUpdate>,
    sla_escalated: bool,
    clarification_turns: u32,
    consecutive_llm_failures: u32,
    request_info_rounds: u32,
    reconcile_attempts: u32,
    last_message: Option<String>,
}

#[workflow_methods]
impl RefundWorkflow {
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

async fn handle_human_review_step(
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

struct ReadyIntent {
    order_no: String,
    requested_minor: Option<i64>,
    reason: String,
    customer_summary: String,
}

enum IntentLoopOutcome {
    Ready(ReadyIntent),
    Finished(RefundWorkflowOutput),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LlmFailureDisposition {
    RetryLater,
    ExpireSession,
}

fn record_llm_analysis_failure(state: &mut RefundWorkflow) -> LlmFailureDisposition {
    state.clarification_turns = state.clarification_turns.saturating_sub(1);
    state.consecutive_llm_failures += 1;
    if state.consecutive_llm_failures >= MAX_CONSECUTIVE_LLM_FAILURES {
        LlmFailureDisposition::ExpireSession
    } else {
        state.phase = RefundCaseStatus::WaitingCustomerInfo;
        push_history_turn(
            &mut state.history,
            ConversationTurn {
                role: TurnRole::Assistant,
                text: LLM_TEMPORARY_UNAVAILABLE_REPLY.to_owned(),
            },
        );
        LlmFailureDisposition::RetryLater
    }
}

enum LlmAnalysisStep {
    Output(AnalyzeMessageOutput),
    RetryLater,
    Expired(IntentLoopOutcome),
}

async fn analyze_message_or_fallback(
    ctx: &mut WorkflowContext<RefundWorkflow>,
    analysis_input: AgentAnalysisInput,
) -> WorkflowResult<LlmAnalysisStep> {
    let traceparent = ctx.state(|s| s.traceparent.clone());
    match ctx
        .execute_activity(
            RefundActivities::analyze_customer_message,
            AnalyzeMessageInput {
                analysis_input,
                traceparent,
            },
            llm_activity_options(),
        )
        .await
    {
        Ok(analysis) => {
            ctx.state_mut(|s| s.consecutive_llm_failures = 0);
            Ok(LlmAnalysisStep::Output(analysis))
        }
        Err(err @ ActivityExecutionError::Cancelled(_)) => Err(err.into()),
        Err(err) => {
            if !ctx.is_replaying() {
                let workflow_id = ctx.state(|s| s.workflow_id.clone());
                tracing::warn!(
                    workflow_id = %workflow_id,
                    error = %err,
                    "LLM analysis activity failed after retries; falling back gracefully"
                );
                metrics::counter!("llm_workflow_fallback_total").increment(1);
            }
            match ctx.state_mut(record_llm_analysis_failure) {
                LlmFailureDisposition::RetryLater => {
                    let _ =
                        notify_customer_best_effort(ctx, LLM_TEMPORARY_UNAVAILABLE_REPLY).await?;
                    Ok(LlmAnalysisStep::RetryLater)
                }
                LlmFailureDisposition::ExpireSession => {
                    let expired = expire_clarification_session(
                        ctx,
                        "consecutive LLM analysis failures exceeded",
                        LLM_CONSECUTIVE_FAILURE_EXPIRE_REPLY,
                    )
                    .await?;
                    Ok(LlmAnalysisStep::Expired(expired))
                }
            }
        }
    }
}

enum HumanStepOutcome {
    Approved,
    Rejected(Option<String>),
    RequestInfo(Option<String>),
    EscalationTimedOut,
}

struct WorkflowCompletion<'a> {
    phase: RefundCaseStatus,
    case_id: Option<Uuid>,
    order_no: Option<String>,
    provider_tx_id: Option<String>,
    customer_message: &'a str,
    summary: String,
}

async fn expire_clarification_session(
    ctx: &mut WorkflowContext<RefundWorkflow>,
    reason: &str,
    customer_message: &str,
) -> WorkflowResult<IntentLoopOutcome> {
    let (case_id, order_no) = ctx.state(|s| (s.case_id, s.order_no.clone()));
    if let Some(cid) = case_id {
        mark_case_terminal(ctx, cid, RefundCaseStatus::Expired, reason).await?;
    }
    let out = finish_with_notification(
        ctx,
        WorkflowCompletion {
            phase: RefundCaseStatus::Expired,
            case_id,
            order_no,
            provider_tx_id: None,
            customer_message,
            summary: reason.to_owned(),
        },
    )
    .await?;
    Ok(IntentLoopOutcome::Finished(out))
}

async fn collect_and_analyze_intent(
    ctx: &mut WorkflowContext<RefundWorkflow>,
) -> WorkflowResult<IntentLoopOutcome> {
    let timings = ctx.state(|s| s.timings.clone());

    loop {
        let turns = ctx.state(|s| s.clarification_turns);
        if turns >= timings.max_clarification_turns {
            return expire_clarification_session(
                ctx,
                "maximum clarification turns exceeded",
                "本次退款諮詢次數已達上限，案件已關閉；若仍需協助請重新發起對話。",
            )
            .await;
        }

        let Some(signal) =
            wait_next_customer_message(ctx, timings.clarification_timeout_secs).await?
        else {
            return expire_clarification_session(
                ctx,
                "customer clarification timeout",
                "等待補充資料逾時，本次退款申請已自動關閉。",
            )
            .await;
        };

        let Some(message_text) = resolve_signal_message_text(ctx, signal.clone()).await? else {
            continue;
        };
        let sanitized_text = domain::redact_pii_string(&message_text);

        let analysis_input = ctx.state_mut(|s| {
            s.phase = RefundCaseStatus::Analyzing;
            s.clarification_turns += 1;
            s.last_reply_token.clone_from(&signal.reply_token);
            if let Some(tp) = signal
                .traceparent
                .as_deref()
                .map(str::trim)
                .filter(|t| !t.is_empty())
            {
                s.traceparent = Some(tp.to_owned());
            }
            let input = AgentAnalysisInput {
                customer_line_id: s.customer_line_id.clone(),
                trace_id: s.trace_id.clone(),
                workflow_id: Some(s.workflow_id.clone()),
                history: s.history.clone(),
                latest_message: sanitized_text.clone(),
            };
            push_history_turn(
                &mut s.history,
                ConversationTurn {
                    role: TurnRole::Customer,
                    text: sanitized_text,
                },
            );
            input
        });

        let analysis = match analyze_message_or_fallback(ctx, analysis_input).await? {
            LlmAnalysisStep::Output(analysis) => analysis,
            LlmAnalysisStep::RetryLater => continue,
            LlmAnalysisStep::Expired(outcome) => return Ok(outcome),
        };

        match analysis.output.decision {
            RefundIntentDecision::ReadyForEvaluation {
                order_no,
                requested_minor,
                reason,
                customer_summary,
            } => {
                ctx.state_mut(|s| {
                    s.order_no = Some(order_no.clone());
                    s.phase = RefundCaseStatus::EvaluatingEligibility;
                });
                return Ok(IntentLoopOutcome::Ready(ReadyIntent {
                    order_no,
                    requested_minor,
                    reason,
                    customer_summary,
                }));
            }
            RefundIntentDecision::NeedClarification { reply_text, .. }
            | RefundIntentDecision::OutOfScope { reply_text } => {
                ctx.state_mut(|s| {
                    s.phase = RefundCaseStatus::WaitingCustomerInfo;
                    push_history_turn(
                        &mut s.history,
                        ConversationTurn {
                            role: TurnRole::Assistant,
                            text: reply_text.clone(),
                        },
                    );
                });
                let _ = notify_customer_best_effort(ctx, &reply_text).await?;
            }
        }
    }
}

async fn resolve_signal_message_text(
    ctx: &mut WorkflowContext<RefundWorkflow>,
    signal: CustomerMessageSignal,
) -> WorkflowResult<Option<String>> {
    let Some(message_id) = signal.image_message_id else {
        return Ok(Some(signal.text));
    };

    let ingest_input = ctx.state_mut(|s| {
        s.last_reply_token.clone_from(&signal.reply_token);
        if let Some(tp) = signal
            .traceparent
            .as_deref()
            .map(str::trim)
            .filter(|t| !t.is_empty())
        {
            s.traceparent = Some(tp.to_owned());
        }
        IngestLineImageInput {
            trace_id: s.trace_id.clone(),
            event_id: signal.event_id,
            workflow_id: s.workflow_id.clone(),
            case_id: s.case_id,
            customer_line_id: s.customer_line_id.clone(),
            message_id,
            traceparent: s.traceparent.clone(),
        }
    });

    let outcome = match ctx
        .execute_activity(
            RefundActivities::ingest_line_image_attachment,
            ingest_input,
            standard_activity_options(STANDARD_ACTIVITY_TIMEOUT_SECS),
        )
        .await
    {
        Ok(outcome) => outcome,
        Err(err @ ActivityExecutionError::Cancelled(_)) => return Err(err.into()),
        Err(err) => {
            if !ctx.is_replaying() {
                let workflow_id = ctx.state(|s| s.workflow_id.clone());
                tracing::warn!(
                    workflow_id = %workflow_id,
                    error = %err,
                    "LINE image attachment ingestion failed; degrading to friendly text prompt"
                );
            }
            ctx.state_mut(|s| {
                s.phase = RefundCaseStatus::WaitingCustomerInfo;
                s.clarification_turns = s.clarification_turns.saturating_add(1);
                push_history_turn(
                    &mut s.history,
                    ConversationTurn {
                        role: TurnRole::Assistant,
                        text: IMAGE_INGEST_UNAVAILABLE_REPLY.to_owned(),
                    },
                );
            });
            let _ = notify_customer_best_effort(ctx, IMAGE_INGEST_UNAVAILABLE_REPLY).await?;
            return Ok(None);
        }
    };

    match outcome {
        IngestLineImageOutput::Stored { summary_text, .. } => Ok(Some(summary_text)),
        IngestLineImageOutput::Rejected { reason } => {
            let reply = format!(
                "您上傳的圖片無法處理（{reason}），請重新上傳 5MB 以內的 JPEG / PNG / WebP 圖片。"
            );
            ctx.state_mut(|s| {
                s.phase = RefundCaseStatus::WaitingCustomerInfo;
                s.clarification_turns = s.clarification_turns.saturating_add(1);
                push_history_turn(
                    &mut s.history,
                    ConversationTurn {
                        role: TurnRole::Assistant,
                        text: reply.clone(),
                    },
                );
            });
            let _ = notify_customer_best_effort(ctx, &reply).await?;
            Ok(None)
        }
    }
}

async fn wait_condition_with_timeout<F>(
    ctx: &mut WorkflowContext<RefundWorkflow>,
    timeout_secs: u64,
    predicate: F,
) -> WorkflowResult<bool>
where
    F: Fn(&RefundWorkflow) -> bool,
{
    let mut wait_fut = pin!(ctx.wait_condition(predicate));
    let mut timer_fut = pin!(ctx.timer(Duration::from_secs(timeout_secs.max(1))));

    select! {
        res = wait_fut => {
            res?;
            timer_fut.cancel();
            Ok(true)
        }
        _ = timer_fut => Ok(false),
    }
}

async fn wait_next_customer_message(
    ctx: &mut WorkflowContext<RefundWorkflow>,
    timeout_secs: u64,
) -> WorkflowResult<Option<CustomerMessageSignal>> {
    if let Some(msg) = ctx.state_mut(|s| s.pending_messages.pop_front()) {
        return Ok(Some(msg));
    }

    if wait_condition_with_timeout(ctx, timeout_secs, |s| !s.pending_messages.is_empty()).await? {
        Ok(ctx.state_mut(|s| s.pending_messages.pop_front()))
    } else {
        Ok(None)
    }
}

async fn evaluate_case(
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

fn take_pending_human_decision_input(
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

async fn execute_and_reconcile_refund(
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
        Err(_) => None,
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

async fn finish_with_notification(
    ctx: &mut WorkflowContext<RefundWorkflow>,
    completion: WorkflowCompletion<'_>,
) -> WorkflowResult<RefundWorkflowOutput> {
    let has_queued = ctx.state_mut(|s| {
        s.phase = completion.phase;
        !s.pending_messages.is_empty()
    });
    let final_message = if has_queued {
        format!(
            "{}\n\n（提醒：您剛才傳送的新訊息尚未進入本案處理，請重新發送一次訊息即可開啟新案件。）",
            completion.customer_message
        )
    } else {
        completion.customer_message.to_owned()
    };
    if let Some(case_id) = completion.case_id {
        let event_kind = notification_event_kind_for_terminal_phase(completion.phase);
        let dedupe_key = canonical_case_notification_dedupe_key(case_id, event_kind);
        let _ = notify_customer_durable(ctx, &final_message, Some(case_id), event_kind, dedupe_key)
            .await?;
    } else {
        let _ = notify_customer_best_effort(ctx, &final_message).await?;
    }
    Ok(RefundWorkflowOutput {
        final_status: completion.phase,
        case_id: completion.case_id,
        order_no: completion.order_no,
        provider_tx_id: completion.provider_tx_id,
        summary: completion.summary,
    })
}

async fn complete_case_terminal(
    ctx: &mut WorkflowContext<RefundWorkflow>,
    case_id: Uuid,
    order_no: String,
    phase: RefundCaseStatus,
    reason: &str,
    customer_message: &str,
) -> WorkflowResult<RefundWorkflowOutput> {
    mark_case_terminal(ctx, case_id, phase, reason).await?;
    finish_with_notification(
        ctx,
        WorkflowCompletion {
            phase,
            case_id: Some(case_id),
            order_no: Some(order_no),
            provider_tx_id: None,
            customer_message,
            summary: reason.to_owned(),
        },
    )
    .await
}

async fn mark_case_terminal(
    ctx: &mut WorkflowContext<RefundWorkflow>,
    case_id: Uuid,
    target_status: RefundCaseStatus,
    reason: &str,
) -> WorkflowResult<()> {
    let (trace_id, traceparent) = ctx.state(|s| (s.trace_id.clone(), s.traceparent.clone()));
    ctx.execute_activity(
        RefundActivities::mark_case_terminal,
        MarkCaseTerminalInput {
            trace_id,
            case_id,
            target_status,
            reason: reason.to_owned(),
            traceparent,
        },
        db_activity_options(STANDARD_ACTIVITY_TIMEOUT_SECS),
    )
    .await?;
    Ok(())
}

const fn notification_event_kind_for_terminal_phase(
    phase: RefundCaseStatus,
) -> NotificationEventKind {
    match phase {
        RefundCaseStatus::Refunded => NotificationEventKind::RefundSucceeded,
        RefundCaseStatus::FailedManualReview => NotificationEventKind::RefundFailedManualReview,
        RefundCaseStatus::AutoRejected => NotificationEventKind::AutoRejected,
        RefundCaseStatus::HumanRejected => NotificationEventKind::HumanRejected,
        RefundCaseStatus::Expired => NotificationEventKind::CaseExpired,
        _ => NotificationEventKind::WorkflowUpdate,
    }
}

async fn notify_customer_best_effort(
    ctx: &mut WorkflowContext<RefundWorkflow>,
    message: &str,
) -> WorkflowResult<bool> {
    dispatch_customer_notification(ctx, message, None).await
}

async fn notify_case_milestone(
    ctx: &mut WorkflowContext<RefundWorkflow>,
    case_id: Uuid,
    event_kind: NotificationEventKind,
    round: u32,
    message: &str,
) -> WorkflowResult<bool> {
    let dedupe_key = format!("case:{case_id}:{}:r{round}", event_kind.as_str());
    notify_customer_durable(ctx, message, Some(case_id), event_kind, dedupe_key).await
}

async fn notify_customer_durable(
    ctx: &mut WorkflowContext<RefundWorkflow>,
    message: &str,
    case_id: Option<Uuid>,
    event_kind: NotificationEventKind,
    dedupe_key: String,
) -> WorkflowResult<bool> {
    let outbox = ctx.state(|s| NotifyOutboxMeta {
        dedupe_key,
        case_id,
        workflow_id: s.workflow_id.clone(),
        trace_id: s.trace_id.clone(),
        event_kind,
    });
    dispatch_customer_notification(ctx, message, Some(outbox)).await
}

async fn dispatch_customer_notification(
    ctx: &mut WorkflowContext<RefundWorkflow>,
    message: &str,
    outbox: Option<NotifyOutboxMeta>,
) -> WorkflowResult<bool> {
    let has_outbox = outbox.is_some();
    let notify_input = ctx.state_mut(|s| {
        s.last_message = Some(message.to_owned());
        NotifyCustomerInput {
            customer_line_id: s.customer_line_id.clone(),
            reply_token: s.last_reply_token.take(),
            message: message.to_owned(),
            outbox,
            traceparent: s.traceparent.clone(),
        }
    });
    match ctx
        .execute_activity(
            RefundActivities::notify_line_customer,
            notify_input,
            standard_activity_options(NOTIFY_ACTIVITY_TIMEOUT_SECS),
        )
        .await
    {
        Ok(()) => Ok(true),
        Err(err @ ActivityExecutionError::Cancelled(_)) => Err(err.into()),
        Err(err) => {
            if !ctx.is_replaying() {
                let workflow_id = ctx.state(|s| s.workflow_id.clone());
                if has_outbox {
                    tracing::warn!(
                        workflow_id = %workflow_id,
                        error = %err,
                        "durable LINE notification failed after quick retries; queued in notification_outbox for async relay"
                    );
                } else {
                    tracing::warn!(
                        workflow_id = %workflow_id,
                        error = %err,
                        "customer LINE notification failed after retries; continuing workflow"
                    );
                }
            }
            Ok(false)
        }
    }
}

fn standard_activity_options(start_to_close_secs: u64) -> ActivityOptions {
    ActivityOptions::with_start_to_close_timeout(Duration::from_secs(start_to_close_secs))
        .retry_policy(RetryPolicy::builder().maximum_attempts(3).build())
        .build()
}

fn db_activity_options(start_to_close_secs: u64) -> ActivityOptions {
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

fn llm_activity_options() -> ActivityOptions {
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
    use super::*;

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

        // Wrong phase rejected.
        assert!(state.validate_human_decision_state(&approve).is_err());

        state.phase = RefundCaseStatus::PendingHumanApproval;
        state.approval_task_id = Some(task_id);
        assert!(state.validate_human_decision_state(&approve).is_ok());

        // Mismatched task_id rejected.
        let wrong_task = sample_human_decision(Uuid::new_v4(), ApprovalDecisionKind::Approve);
        assert!(state.validate_human_decision_state(&wrong_task).is_err());

        // Duplicate submission rejected while pending_decision is occupied.
        state.pending_decision = Some(approve.clone());
        assert!(state.validate_human_decision_state(&approve).is_err());
        state.pending_decision = None;

        // RequestInfo blocked once max_request_info_rounds is reached.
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

        // Mismatched expected_task_id fails non-retryably.
        let mismatch = take_pending_human_decision_input(&mut state, case_id, Uuid::new_v4());
        assert!(mismatch.is_err());

        // Restore pending decision and verify consumption clears approval_task_id so a
        // concurrent update arriving while apply_human_decision is in flight is rejected.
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
