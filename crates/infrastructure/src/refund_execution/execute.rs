//! Two-phase payment gateway refund execution and gateway outcome handlers.

use std::time::Instant;

use domain::{
    GatewayError, GatewayRefundRequest, GatewayRefundResponse, NotificationEventKind, RefundCase,
    RefundCaseStatus, RefundTransaction, RefundTxStatus, ReserveRefundCommand, SettleRefundCommand,
    canonical_provider_idempotency_key, notification_templates,
};
use serde_json::json;

use super::{
    RefundExecutionService,
    types::{
        ExecuteRefundCommand, ExecuteRefundOutcome, RefundExecutionError, TxCaseTransition,
        build_case_audit_log, build_case_outbox_notification, load_case, load_order_by_no,
        order_status_label,
    },
};

impl RefundExecutionService {
    /// Executes a two-phase refund using the canonical case idempotency key.
    #[tracing::instrument(skip_all, fields(trace_id = %cmd.trace_id, case_id = %cmd.case_id, order_no = %cmd.order_no))]
    pub async fn execute_refund(
        &self,
        cmd: ExecuteRefundCommand,
    ) -> Result<ExecuteRefundOutcome, RefundExecutionError> {
        let started = Instant::now();
        let result = self.execute_refund_inner(cmd).await;
        record_execution_metrics(started, &result);
        result
    }

    async fn execute_refund_inner(
        &self,
        cmd: ExecuteRefundCommand,
    ) -> Result<ExecuteRefundOutcome, RefundExecutionError> {
        let case = load_case(&self.cases, cmd.case_id).await?;
        let order = load_order_by_no(&self.orders, &cmd.order_no).await?;

        let provider_key = cmd
            .provider_idempotency_key
            .clone()
            .unwrap_or_else(|| canonical_provider_idempotency_key(cmd.case_id));

        let pending_tx = self
            .settlement
            .reserve_refund(ReserveRefundCommand {
                case_id: case.id,
                order_id: order.id,
                provider_idempotency_key: provider_key,
                amount: cmd.amount,
            })
            .await?;
        match pending_tx.status {
            RefundTxStatus::Pending => {}
            RefundTxStatus::Succeeded => return self.replay_success(&case, &pending_tx).await,
            RefundTxStatus::UnknownTimeout => {
                return Ok(ExecuteRefundOutcome::TimeoutUnknown {
                    tx: pending_tx,
                    message: "previous refund attempt timed out with unknown outcome; call reconcile endpoint first".to_owned(),
                });
            }
            RefundTxStatus::Failed => {
                let reason = pending_tx
                    .failure_reason
                    .clone()
                    .unwrap_or_else(|| "refund previously declined".to_owned());
                return Ok(ExecuteRefundOutcome::HardDeclined {
                    tx: pending_tx,
                    reason,
                    already_failed: true,
                });
            }
        }

        let gw_req = GatewayRefundRequest {
            provider_idempotency_key: pending_tx.provider_idempotency_key.clone(),
            order_no: cmd.order_no.clone(),
            amount: pending_tx.amount,
            reason: cmd.reason.clone(),
        };

        match self.payment_gateway.execute_refund(gw_req).await {
            Ok(resp) => {
                self.on_gateway_success(&cmd, &case, &pending_tx, resp)
                    .await
            }
            Err(GatewayError::TimeoutUnknownOutcome(msg)) => {
                self.on_gateway_timeout(&cmd, &case, &pending_tx, msg).await
            }
            Err(GatewayError::TransientUnavailable(msg)) => {
                self.append_audit(
                    &cmd.trace_id,
                    &case,
                    cmd.actor_type,
                    &cmd.actor_id,
                    "REFUND_EXECUTION_TRANSIENT_FAILED",
                    json!({
                        "tx_id": pending_tx.id,
                        "provider_idempotency_key": pending_tx.provider_idempotency_key,
                        "error": msg,
                    }),
                )
                .await;
                Err(GatewayError::TransientUnavailable(msg).into())
            }
            Err(GatewayError::PermanentDecline(reason)) => {
                self.on_gateway_decline(&cmd, &case, &pending_tx, reason)
                    .await
            }
        }
    }

    async fn replay_success(
        &self,
        case: &RefundCase,
        existing: &RefundTransaction,
    ) -> Result<ExecuteRefundOutcome, RefundExecutionError> {
        let settled = self.replay_settlement(existing, false).await?;
        Ok(ExecuteRefundOutcome::Succeeded {
            settled_at: settled.tx.updated_at,
            tx: settled.tx,
            case_id: case.id,
            order_status: order_status_label(settled.order.as_ref()),
            already_succeeded: true,
        })
    }

    async fn on_gateway_success(
        &self,
        cmd: &ExecuteRefundCommand,
        case: &RefundCase,
        pending_tx: &RefundTransaction,
        resp: GatewayRefundResponse,
    ) -> Result<ExecuteRefundOutcome, RefundExecutionError> {
        let outbox_notification = Some(build_case_outbox_notification(
            case,
            &cmd.trace_id,
            NotificationEventKind::RefundSucceeded,
            notification_templates::refund_succeeded_message(&cmd.order_no, &resp.provider_tx_id),
            cmd.actor_type,
            self.notification_max_attempts,
        ));
        let audit_entry = build_case_audit_log(
            case,
            &cmd.trace_id,
            cmd.actor_type,
            &cmd.actor_id,
            "REFUND_EXECUTED_SUCCEEDED",
            json!({
                "tx_id": pending_tx.id,
                "provider_tx_id": resp.provider_tx_id,
                "amount_minor": pending_tx.amount.minor(),
                "currency": pending_tx.amount.currency().as_str(),
            }),
        );
        let settled = self
            .settlement
            .settle_succeeded_refund(SettleRefundCommand {
                tx_id: pending_tx.id,
                case_id: case.id,
                provider_tx_id: resp.provider_tx_id.clone(),
                reconciled_at: None,
                allow_failed_manual_review_resolution: false,
                audit_entry: Some(audit_entry),
                outbox_notification,
            })
            .await?;

        Ok(ExecuteRefundOutcome::Succeeded {
            tx: settled.tx,
            case_id: case.id,
            order_status: order_status_label(settled.order.as_ref()),
            already_succeeded: false,
            settled_at: resp.settled_at,
        })
    }

    async fn on_gateway_timeout(
        &self,
        cmd: &ExecuteRefundCommand,
        case: &RefundCase,
        pending_tx: &RefundTransaction,
        msg: String,
    ) -> Result<ExecuteRefundOutcome, RefundExecutionError> {
        let updated_tx = self
            .transition_tx_and_case(TxCaseTransition {
                trace_id: &cmd.trace_id,
                case,
                actor_type: cmd.actor_type,
                actor_id: &cmd.actor_id,
                tx_id: pending_tx.id,
                next_tx_status: RefundTxStatus::UnknownTimeout,
                failure_reason: Some(msg.clone()),
                increment_attempt: false,
                reconciled_at: None,
                next_case_status: RefundCaseStatus::Reconciling,
                audit_action: "REFUND_EXECUTION_TIMEOUT_RECONCILE_REQUIRED",
                audit_payload: json!({
                    "tx_id": pending_tx.id,
                    "provider_idempotency_key": pending_tx.provider_idempotency_key,
                    "reason": msg,
                }),
                outbox_notification: None,
            })
            .await?;

        Ok(ExecuteRefundOutcome::TimeoutUnknown {
            tx: updated_tx,
            message: msg,
        })
    }

    async fn on_gateway_decline(
        &self,
        cmd: &ExecuteRefundCommand,
        case: &RefundCase,
        pending_tx: &RefundTransaction,
        reason: String,
    ) -> Result<ExecuteRefundOutcome, RefundExecutionError> {
        let outbox_notification = Some(build_case_outbox_notification(
            case,
            &cmd.trace_id,
            NotificationEventKind::RefundFailedManualReview,
            notification_templates::refund_hard_declined_message(&cmd.order_no, &reason),
            cmd.actor_type,
            self.notification_max_attempts,
        ));
        let updated_tx = self
            .transition_tx_and_case(TxCaseTransition {
                trace_id: &cmd.trace_id,
                case,
                actor_type: cmd.actor_type,
                actor_id: &cmd.actor_id,
                tx_id: pending_tx.id,
                next_tx_status: RefundTxStatus::Failed,
                failure_reason: Some(reason.clone()),
                increment_attempt: false,
                reconciled_at: None,
                next_case_status: RefundCaseStatus::FailedManualReview,
                audit_action: "REFUND_EXECUTION_HARD_DECLINED",
                audit_payload: json!({
                    "tx_id": pending_tx.id,
                    "reason": reason,
                }),
                outbox_notification,
            })
            .await?;

        Ok(ExecuteRefundOutcome::HardDeclined {
            tx: updated_tx,
            reason,
            already_failed: false,
        })
    }
}

fn record_execution_metrics(
    started: Instant,
    result: &Result<ExecuteRefundOutcome, RefundExecutionError>,
) {
    let outcome = match result {
        Ok(ExecuteRefundOutcome::Succeeded { .. }) => "succeeded",
        Ok(ExecuteRefundOutcome::TimeoutUnknown { .. }) => "timeout_unknown",
        Ok(ExecuteRefundOutcome::HardDeclined { .. }) => "hard_declined",
        Err(RefundExecutionError::Gateway(GatewayError::TransientUnavailable(_))) => {
            "transient_unavailable"
        }
        Err(_) => "error",
    };
    metrics::counter!("refund_execution_total", "outcome" => outcome).increment(1);
    metrics::histogram!("refund_execution_duration_seconds", "outcome" => outcome)
        .record(started.elapsed().as_secs_f64());
}
