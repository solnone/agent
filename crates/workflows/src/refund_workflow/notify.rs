//! Terminal case completion and durable/ephemeral customer notification dispatch helpers.

use domain::{NotificationEventKind, RefundCaseStatus, canonical_case_notification_dedupe_key};
use temporalio_sdk::{ActivityExecutionError, WorkflowContext, WorkflowResult};
use uuid::Uuid;

use crate::{
    activities::RefundActivities,
    types::{MarkCaseTerminalInput, NotifyCustomerInput, NotifyOutboxMeta, RefundWorkflowOutput},
};

use super::{
    NOTIFY_ACTIVITY_TIMEOUT_SECS, RefundWorkflow, STANDARD_ACTIVITY_TIMEOUT_SECS,
    db_activity_options, standard_activity_options,
};

pub(super) struct WorkflowCompletion<'a> {
    pub(super) phase: RefundCaseStatus,
    pub(super) case_id: Option<Uuid>,
    pub(super) order_no: Option<String>,
    pub(super) provider_tx_id: Option<String>,
    pub(super) customer_message: &'a str,
    pub(super) summary: String,
}

impl<'a> WorkflowCompletion<'a> {
    pub(super) fn for_case(
        phase: RefundCaseStatus,
        case_id: Uuid,
        order_no: &str,
        provider_tx_id: Option<String>,
        customer_message: &'a str,
        summary: String,
    ) -> Self {
        Self {
            phase,
            case_id: Some(case_id),
            order_no: Some(order_no.to_owned()),
            provider_tx_id,
            customer_message,
            summary,
        }
    }
}

pub(super) fn warn_non_replay_activity_error(
    ctx: &WorkflowContext<RefundWorkflow>,
    err: &ActivityExecutionError,
    message: &str,
) {
    if !ctx.is_replaying() {
        let workflow_id = ctx.state(|s| s.workflow_id.clone());
        tracing::warn!(workflow_id = %workflow_id, error = %err, "{message}");
    }
}

pub(super) async fn finish_with_notification(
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
        notify_customer_durable(ctx, &final_message, Some(case_id), event_kind, dedupe_key).await?;
    } else {
        notify_customer_best_effort(ctx, &final_message).await?;
    }
    Ok(RefundWorkflowOutput {
        final_status: completion.phase,
        case_id: completion.case_id,
        order_no: completion.order_no,
        provider_tx_id: completion.provider_tx_id,
        summary: completion.summary,
    })
}

pub(super) async fn complete_case_terminal(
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
        WorkflowCompletion::for_case(
            phase,
            case_id,
            &order_no,
            None,
            customer_message,
            reason.to_owned(),
        ),
    )
    .await
}

pub(super) async fn mark_case_terminal(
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

pub(super) async fn notify_customer_best_effort(
    ctx: &mut WorkflowContext<RefundWorkflow>,
    message: &str,
) -> WorkflowResult<()> {
    dispatch_customer_notification(ctx, message, None).await
}

pub(super) async fn notify_case_milestone(
    ctx: &mut WorkflowContext<RefundWorkflow>,
    case_id: Uuid,
    event_kind: NotificationEventKind,
    round: u32,
    message: &str,
) -> WorkflowResult<()> {
    let dedupe_key = format!("case:{case_id}:{}:r{round}", event_kind.as_str());
    notify_customer_durable(ctx, message, Some(case_id), event_kind, dedupe_key).await
}

async fn notify_customer_durable(
    ctx: &mut WorkflowContext<RefundWorkflow>,
    message: &str,
    case_id: Option<Uuid>,
    event_kind: NotificationEventKind,
    dedupe_key: String,
) -> WorkflowResult<()> {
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
) -> WorkflowResult<()> {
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
        Ok(()) => Ok(()),
        Err(err @ ActivityExecutionError::Cancelled(_)) => Err(err.into()),
        Err(err) => {
            let msg = if has_outbox {
                "durable LINE notification failed after quick retries; queued in notification_outbox for async relay"
            } else {
                "customer LINE notification failed after retries; continuing workflow"
            };
            warn_non_replay_activity_error(ctx, &err, msg);
            Ok(())
        }
    }
}
