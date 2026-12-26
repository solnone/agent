//! Reconcile-before-retry logic for uncertain/timed-out refund transactions.

use chrono::Utc;
use domain::{
    DomainError, GatewayQueryResult, NotificationEventKind, RefundCase, RefundCaseStatus,
    RefundTransaction, RefundTxStatus, SettleRefundCommand, notification_templates,
};
use serde_json::json;

use super::{
    RefundExecutionService,
    types::{
        ReconcileCaseLatestCommand, ReconcileRefundCommand, ReconcileRefundOutcome,
        RefundExecutionError, TxCaseTransition, build_case_audit_log,
        build_case_outbox_notification, load_case, order_status_label,
    },
};

impl RefundExecutionService {
    /// Reconciles an `UnknownTimeout` transaction by querying the gateway using its idempotency key.
    #[tracing::instrument(skip_all, fields(trace_id = %cmd.trace_id, tx_id = %cmd.tx_id))]
    pub async fn reconcile_refund(
        &self,
        cmd: ReconcileRefundCommand,
    ) -> Result<ReconcileRefundOutcome, RefundExecutionError> {
        let result = self.reconcile_refund_inner(cmd).await;
        record_reconcile_metrics(&result);
        result
    }

    /// Reconciles the latest balance-holding (`PENDING` / `UNKNOWN_TIMEOUT`) transaction for `cmd.case_id`.
    /// Returns `Ok(None)` when no unresolved transaction exists for the case.
    pub async fn reconcile_latest_open_for_case(
        &self,
        cmd: ReconcileCaseLatestCommand,
    ) -> Result<Option<ReconcileRefundOutcome>, RefundExecutionError> {
        let txs = self.refund_txs.list_by_case(cmd.case_id).await?;
        let Some(open_tx) = txs
            .into_iter()
            .rev()
            .find(|tx| tx.status.holds_refund_balance())
        else {
            return Ok(None);
        };
        self.reconcile_refund(ReconcileRefundCommand {
            trace_id: cmd.trace_id,
            tx_id: open_tx.id,
            expected_case_id: Some(cmd.case_id),
            order_no: cmd.order_no,
            actor_type: cmd.actor_type,
            actor_id: cmd.actor_id,
            fail_on_not_found: cmd.fail_on_not_found,
        })
        .await
        .map(Some)
    }

    async fn reconcile_refund_inner(
        &self,
        mut cmd: ReconcileRefundCommand,
    ) -> Result<ReconcileRefundOutcome, RefundExecutionError> {
        let tx = self
            .refund_txs
            .find_by_id(cmd.tx_id)
            .await?
            .ok_or_else(|| {
                DomainError::NotFound(format!("refund transaction {} not found", cmd.tx_id))
            })?;

        if let Some(expected_case_id) = cmd.expected_case_id
            && tx.case_id != expected_case_id
        {
            return Err(DomainError::Conflict(format!(
                "refund transaction {} belongs to case {}, expected {expected_case_id}",
                tx.id, tx.case_id
            ))
            .into());
        }

        let case = load_case(&self.cases, tx.case_id).await?;
        if tx.status == RefundTxStatus::Succeeded {
            let settled = self.replay_settlement(&tx, true).await?;
            return Ok(ReconcileRefundOutcome::AlreadySucceeded {
                tx: settled.tx,
                case_id: case.id,
                order_status: order_status_label(settled.order.as_ref()),
            });
        }

        if !tx.status.holds_refund_balance() {
            return Err(DomainError::InvalidStateTransition {
                from: tx.status.as_str().to_owned(),
                to: RefundTxStatus::UnknownTimeout.as_str().to_owned(),
            }
            .into());
        }

        let query_res = self
            .payment_gateway
            .query_refund_by_idempotency_key(&tx.provider_idempotency_key)
            .await?;

        match query_res {
            GatewayQueryResult::FoundSucceeded {
                provider_tx_id,
                amount_minor,
            } => {
                if case.order_id.is_none() {
                    return Err(DomainError::Conflict(
                        "gateway confirmed a refund for a case with no linked order; investigate before settling"
                            .to_owned(),
                    )
                    .into());
                }
                if amount_minor != tx.amount.minor() {
                    return Err(DomainError::Conflict(format!(
                        "gateway settled amount {amount_minor} does not match expected {}",
                        tx.amount.minor()
                    ))
                    .into());
                }
                cmd.order_no = self
                    .resolve_case_order_no(cmd.order_no.as_deref(), &case)
                    .await?;
                self.on_reconcile_succeeded(&cmd, &case, &tx, provider_tx_id)
                    .await
            }
            GatewayQueryResult::NotFound => self.on_reconcile_not_found(&cmd, &case, &tx).await,
            GatewayQueryResult::FoundFailed { reason } => {
                cmd.order_no = self
                    .resolve_case_order_no(cmd.order_no.as_deref(), &case)
                    .await?;
                self.on_reconcile_failed(&cmd, &case, &tx, reason).await
            }
        }
    }

    async fn on_reconcile_succeeded(
        &self,
        cmd: &ReconcileRefundCommand,
        case: &RefundCase,
        tx: &RefundTransaction,
        provider_tx_id: String,
    ) -> Result<ReconcileRefundOutcome, RefundExecutionError> {
        let label = cmd.order_no.as_deref().unwrap_or(&case.case_no);
        let outbox_notification = Some(build_case_outbox_notification(
            case,
            &cmd.trace_id,
            NotificationEventKind::RefundSucceeded,
            notification_templates::refund_reconcile_succeeded_message(label, &provider_tx_id),
            cmd.actor_type,
            self.notification_max_attempts,
        ));
        let audit_entry = build_case_audit_log(
            case,
            &cmd.trace_id,
            cmd.actor_type,
            &cmd.actor_id,
            "REFUND_RECONCILED_CONFIRMED_SUCCEEDED",
            json!({
                "tx_id": tx.id,
                "provider_tx_id": provider_tx_id,
            }),
        );
        let settled = self
            .settlement
            .settle_succeeded_refund(SettleRefundCommand {
                tx_id: tx.id,
                case_id: case.id,
                provider_tx_id: provider_tx_id.clone(),
                reconciled_at: Some(Utc::now()),
                allow_failed_manual_review_resolution: true,
                audit_entry: Some(audit_entry),
                outbox_notification,
            })
            .await?;

        Ok(ReconcileRefundOutcome::ConfirmedSucceeded {
            tx: settled.tx,
            case_id: case.id,
            order_status: order_status_label(settled.order.as_ref()),
            provider_tx_id,
        })
    }

    async fn on_reconcile_not_found(
        &self,
        cmd: &ReconcileRefundCommand,
        case: &RefundCase,
        tx: &RefundTransaction,
    ) -> Result<ReconcileRefundOutcome, RefundExecutionError> {
        if case.status == RefundCaseStatus::FailedManualReview || cmd.fail_on_not_found {
            let reason =
                "gateway reports no record for idempotency key; no refund was disbursed".to_owned();
            let updated_tx = self
                .transition_tx_and_case(TxCaseTransition {
                    trace_id: &cmd.trace_id,
                    case,
                    actor_type: cmd.actor_type,
                    actor_id: &cmd.actor_id,
                    tx_id: tx.id,
                    next_tx_status: RefundTxStatus::Failed,
                    failure_reason: Some(reason.clone()),
                    increment_attempt: false,
                    reconciled_at: Some(Utc::now()),
                    next_case_status: RefundCaseStatus::FailedManualReview,
                    audit_action: "REFUND_RECONCILED_NOT_FOUND_MANUAL_REVIEW",
                    audit_payload: json!({
                        "tx_id": tx.id,
                        "provider_idempotency_key": tx.provider_idempotency_key,
                        "reason": reason,
                    }),
                    outbox_notification: None,
                })
                .await?;
            return Ok(ReconcileRefundOutcome::ConfirmedFailed {
                tx: updated_tx,
                case_id: case.id,
                reason,
            });
        }

        // A pending transaction with no gateway record is already safe to retry with the same key.
        if tx.status == RefundTxStatus::Pending {
            return Ok(ReconcileRefundOutcome::NotFoundSafeToRetry {
                tx: tx.clone(),
                case_id: case.id,
            });
        }

        let updated_tx = self
            .transition_tx_and_case(TxCaseTransition {
                trace_id: &cmd.trace_id,
                case,
                actor_type: cmd.actor_type,
                actor_id: &cmd.actor_id,
                tx_id: tx.id,
                next_tx_status: RefundTxStatus::Pending,
                failure_reason: None,
                increment_attempt: true,
                reconciled_at: Some(Utc::now()),
                next_case_status: RefundCaseStatus::RefundExecuting,
                audit_action: "REFUND_RECONCILED_NOT_FOUND_SAFE_TO_RETRY",
                audit_payload: json!({
                    "tx_id": tx.id,
                    "provider_idempotency_key": tx.provider_idempotency_key,
                }),
                outbox_notification: None,
            })
            .await?;

        Ok(ReconcileRefundOutcome::NotFoundSafeToRetry {
            tx: updated_tx,
            case_id: case.id,
        })
    }

    async fn on_reconcile_failed(
        &self,
        cmd: &ReconcileRefundCommand,
        case: &RefundCase,
        tx: &RefundTransaction,
        reason: String,
    ) -> Result<ReconcileRefundOutcome, RefundExecutionError> {
        let label = cmd.order_no.as_deref().unwrap_or(&case.case_no);
        let outbox_notification = Some(build_case_outbox_notification(
            case,
            &cmd.trace_id,
            NotificationEventKind::RefundFailedManualReview,
            notification_templates::refund_reconcile_failed_message(label, &reason),
            cmd.actor_type,
            self.notification_max_attempts,
        ));
        let updated_tx = self
            .transition_tx_and_case(TxCaseTransition {
                trace_id: &cmd.trace_id,
                case,
                actor_type: cmd.actor_type,
                actor_id: &cmd.actor_id,
                tx_id: tx.id,
                next_tx_status: RefundTxStatus::Failed,
                failure_reason: Some(reason.clone()),
                increment_attempt: false,
                reconciled_at: Some(Utc::now()),
                next_case_status: RefundCaseStatus::FailedManualReview,
                audit_action: "REFUND_RECONCILED_CONFIRMED_FAILED",
                audit_payload: json!({
                    "tx_id": tx.id,
                    "reason": reason,
                }),
                outbox_notification,
            })
            .await?;

        Ok(ReconcileRefundOutcome::ConfirmedFailed {
            tx: updated_tx,
            case_id: case.id,
            reason,
        })
    }
}

fn record_reconcile_metrics(result: &Result<ReconcileRefundOutcome, RefundExecutionError>) {
    let outcome = match result {
        Ok(ReconcileRefundOutcome::AlreadySucceeded { .. }) => "already_succeeded",
        Ok(ReconcileRefundOutcome::ConfirmedSucceeded { .. }) => "confirmed_succeeded",
        Ok(ReconcileRefundOutcome::NotFoundSafeToRetry { .. }) => "not_found_retry",
        Ok(ReconcileRefundOutcome::ConfirmedFailed { .. }) => "confirmed_failed",
        Err(_) => "error",
    };
    metrics::counter!("refund_reconcile_total", "outcome" => outcome).increment(1);
}
