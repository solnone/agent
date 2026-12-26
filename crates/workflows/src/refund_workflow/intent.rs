//! Customer intent collection, image attachment ingestion, and LLM clarification loop.

use std::{pin::pin, time::Duration};

use agent::{AgentAnalysisInput, ConversationTurn, RefundIntentDecision, TurnRole};
use domain::RefundCaseStatus;
use temporalio_sdk::{
    ActivityExecutionError, CancellableFuture, WorkflowContext, WorkflowResult, workflows::select,
};

use crate::{
    activities::RefundActivities,
    types::{
        AnalyzeMessageInput, AnalyzeMessageOutput, CustomerMessageSignal, IngestLineImageInput,
        IngestLineImageOutput, RefundWorkflowOutput,
    },
};

use super::{
    IMAGE_INGEST_UNAVAILABLE_REPLY, LLM_CONSECUTIVE_FAILURE_EXPIRE_REPLY,
    LLM_TEMPORARY_UNAVAILABLE_REPLY, MAX_CONSECUTIVE_LLM_FAILURES, RefundWorkflow,
    STANDARD_ACTIVITY_TIMEOUT_SECS, llm_activity_options,
    notify::{
        WorkflowCompletion, finish_with_notification, mark_case_terminal,
        notify_customer_best_effort,
    },
    push_history_turn, standard_activity_options,
};

pub(super) struct ReadyIntent {
    pub(super) order_no: String,
    #[allow(dead_code)]
    pub(super) requested_minor: Option<i64>,
    pub(super) reason: String,
    #[allow(dead_code)]
    pub(super) customer_summary: String,
}

pub(super) enum IntentLoopOutcome {
    Ready(ReadyIntent),
    Finished(RefundWorkflowOutput),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum LlmFailureDisposition {
    RetryLater,
    ExpireSession,
}

pub(super) fn record_llm_analysis_failure(state: &mut RefundWorkflow) -> LlmFailureDisposition {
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

pub(super) async fn collect_and_analyze_intent(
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

pub(super) async fn wait_condition_with_timeout<F>(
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
