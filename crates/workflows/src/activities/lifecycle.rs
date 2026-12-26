//! Customer notification delivery and terminal case marking activity implementations.

use std::sync::Arc;

use chrono::Utc;
use domain::{LineNotifier, NewNotificationOutbox, NotificationChannel};
use infrastructure::{DeliveryAttemptResult, NotificationOutboxService};
use temporalio_sdk::activities::{ActivityContext, ActivityError};
use tracing::warn;
use uuid::Uuid;

use crate::types::{MarkCaseTerminalInput, NotifyCustomerInput};

use super::{
    RefundActivities, append_case_audit,
    errors::{map_domain_error, non_retryable},
    load_case,
};

pub(super) async fn run_notify_line_customer(
    activities: &RefundActivities,
    ctx: &ActivityContext,
    input: NotifyCustomerInput,
) -> Result<(), ActivityError> {
    let Some(meta) = input.outbox else {
        let info = ctx.info();
        let retry_key = infrastructure::line_retry_key_from_seed(&format!(
            "ephemeral:{}:{}:{}",
            info.workflow_id.as_deref().unwrap_or(""),
            info.workflow_run_id.as_deref().unwrap_or(""),
            info.activity_id
        ));
        return send_line_ephemeral(
            activities.line_notifier.as_ref(),
            input.reply_token.as_deref(),
            &input.customer_line_id,
            &input.message,
            &retry_key,
        )
        .await;
    };

    let outbox_service = NotificationOutboxService::new(
        Arc::clone(&activities.notification_outbox),
        Arc::clone(&activities.line_notifier),
        Arc::clone(&activities.audit_logs),
        format!("temporal-notify-activity-{}", Uuid::now_v7()),
        activities.notification_config,
    );
    let new_entry = NewNotificationOutbox {
        dedupe_key: meta.dedupe_key,
        case_id: meta.case_id,
        workflow_id: Some(meta.workflow_id),
        trace_id: meta.trace_id,
        channel: NotificationChannel::Line,
        event_kind: meta.event_kind,
        recipient_id: input.customer_line_id,
        message: input.message,
        max_attempts: activities.notification_config.max_attempts,
        next_attempt_at: Utc::now(),
    };

    match outbox_service
        .enqueue_and_deliver_now(new_entry, input.reply_token.as_deref(), true)
        .await
        .map_err(map_domain_error)?
    {
        DeliveryAttemptResult::Sent(_)
        | DeliveryAttemptResult::AlreadySent(_)
        | DeliveryAttemptResult::Deferred(_) => Ok(()),
        DeliveryAttemptResult::FailedRetryable { error, .. } => {
            // Row is already persisted in notification_outbox with exponential backoff
            // (`next_attempt_at`); returning Ok prevents Temporal from immediately
            // burning retry attempts against the already-persisted outbox row.
            warn!(error = %error, "durable LINE notification failed transiently; left in notification_outbox for async relay");
            Ok(())
        }
        DeliveryAttemptResult::DeadLettered { error, .. } => Err(non_retryable(format!(
            "durable LINE notification dead-lettered: {error}"
        ))),
    }
}

pub(super) async fn run_mark_case_terminal(
    activities: &RefundActivities,
    input: MarkCaseTerminalInput,
) -> Result<(), ActivityError> {
    let case = load_case(&activities.cases, input.case_id).await?;
    if case.status == input.target_status || case.status.is_terminal() {
        if case.status != input.target_status {
            warn!(
                case_id = %case.id,
                from = %case.status,
                to = %input.target_status,
                "case already in terminal state; skipping transition"
            );
        }
        if case.status.is_terminal() {
            activities
                .approvals
                .expire_open_by_case_id(case.id)
                .await
                .map_err(map_domain_error)?;
        }
        return Ok(());
    }
    if !case.status.can_transition_to(input.target_status) {
        return Err(non_retryable(format!(
            "cannot transition non-terminal case {} from {} to {}",
            case.id, case.status, input.target_status
        )));
    }
    let updated = activities
        .cases
        .update_status_optimistic(case.id, case.version, input.target_status, None)
        .await
        .map_err(map_domain_error)?;

    append_case_audit(
        &activities.audit_logs,
        &input.trace_id,
        &updated,
        "CASE_MARKED_TERMINAL",
        serde_json::json!({
            "target_status": input.target_status.as_str(),
            "reason": input.reason,
        }),
    )
    .await;
    if input.target_status.is_terminal() {
        activities
            .approvals
            .expire_open_by_case_id(case.id)
            .await
            .map_err(map_domain_error)?;
    }
    Ok(())
}

async fn send_line_ephemeral(
    line_notifier: &dyn LineNotifier,
    reply_token: Option<&str>,
    customer_line_id: &str,
    message: &str,
    retry_key: &str,
) -> Result<(), ActivityError> {
    if let Some(token) = reply_token {
        match line_notifier.reply_text(token, message).await {
            Ok(()) => return Ok(()),
            Err(err) => {
                warn!(error = %err, "LINE reply_token expired or failed; falling back to push_text");
            }
        }
    }
    line_notifier
        .push_text_with_retry_key(customer_line_id, message, Some(retry_key))
        .await
        .map_err(map_domain_error)
}
