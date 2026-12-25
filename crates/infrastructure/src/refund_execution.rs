//! Shared two-phase payment refund execution and reconcile-before-retry service.
//!
//! Used by both Role 3 HTTP handlers (`api`) and Role 2 Temporal activities (`workflows`)
//! so idempotency keys, ledger settlement, amount checks, and audit trails are identical.

use std::{sync::Arc, time::Instant};

use chrono::{DateTime, Duration, Utc};
use domain::{
    ActorType, AuditLogRepository, DEFAULT_NOTIFICATION_MAX_ATTEMPTS, DomainError, GatewayError,
    GatewayQueryResult, GatewayRefundRequest, GatewayRefundResponse, Money, NewAuditLog,
    NewNotificationOutbox, NotificationChannel, NotificationEventKind, Order, OrderRepository,
    PaymentGateway, RefundCase, RefundCaseRepository, RefundCaseStatus, RefundSettlementRepository,
    RefundTransaction, RefundTransactionRepository, RefundTxStatus, ReserveRefundCommand,
    SettleRefundCommand, SettleRefundOutcome, TransitionRefundTxCommand,
    canonical_case_notification_dedupe_key, canonical_provider_idempotency_key,
    notification_templates,
};
use serde_json::json;
use thiserror::Error;
use tracing::warn;
use uuid::Uuid;

/// Command to execute a refund against the payment gateway.
#[derive(Debug, Clone)]
pub struct ExecuteRefundCommand {
    pub trace_id: String,
    pub case_id: Uuid,
    pub order_no: String,
    pub amount: Money,
    pub reason: String,
    pub provider_idempotency_key: Option<String>,
    pub actor_type: ActorType,
    pub actor_id: String,
}

/// Outcome of executing a refund against the payment gateway.
#[derive(Debug, Clone)]
pub enum ExecuteRefundOutcome {
    Succeeded {
        tx: RefundTransaction,
        case_id: Uuid,
        order_status: String,
        already_succeeded: bool,
        settled_at: DateTime<Utc>,
    },
    TimeoutUnknown {
        tx: RefundTransaction,
        message: String,
    },
    HardDeclined {
        tx: RefundTransaction,
        reason: String,
        already_failed: bool,
    },
}

/// Command to reconcile an uncertain/timed-out refund transaction with the gateway.
#[derive(Debug, Clone)]
pub struct ReconcileRefundCommand {
    pub trace_id: String,
    pub tx_id: Uuid,
    pub expected_case_id: Option<Uuid>,
    pub order_no: Option<String>,
    pub actor_type: ActorType,
    pub actor_id: String,
    /// When `true`, marks a `NotFound` transaction `Failed` and moves the case to `FailedManualReview`
    /// instead of leaving it `Pending` (used on the final workflow retry attempt or exhaustion).
    pub fail_on_not_found: bool,
}

/// Command to reconcile the latest open (balance-holding) refund transaction for a case.
#[derive(Debug, Clone)]
pub struct ReconcileCaseLatestCommand {
    pub trace_id: String,
    pub case_id: Uuid,
    pub order_no: Option<String>,
    pub actor_type: ActorType,
    pub actor_id: String,
    pub fail_on_not_found: bool,
}

/// Outcome of reconciling an uncertain refund transaction.
#[derive(Debug, Clone)]
pub enum ReconcileRefundOutcome {
    AlreadySucceeded {
        tx: RefundTransaction,
        case_id: Uuid,
        order_status: String,
    },
    ConfirmedSucceeded {
        tx: RefundTransaction,
        case_id: Uuid,
        order_status: String,
        provider_tx_id: String,
    },
    NotFoundSafeToRetry {
        tx: RefundTransaction,
        case_id: Uuid,
    },
    ConfirmedFailed {
        tx: RefundTransaction,
        case_id: Uuid,
        reason: String,
    },
}

/// Error emitted by [`RefundExecutionService`], separating domain/infra errors from gateway errors.
#[derive(Debug, Error)]
pub enum RefundExecutionError {
    #[error(transparent)]
    Domain(#[from] DomainError),

    #[error(transparent)]
    Gateway(#[from] GatewayError),
}

struct TxCaseTransition<'a> {
    trace_id: &'a str,
    workflow_id: &'a str,
    actor_type: ActorType,
    actor_id: &'a str,
    case_id: Uuid,
    tx_id: Uuid,
    next_tx_status: RefundTxStatus,
    failure_reason: Option<String>,
    increment_attempt: bool,
    reconciled_at: Option<DateTime<Utc>>,
    next_case_status: RefundCaseStatus,
    audit_action: &'a str,
    audit_payload: serde_json::Value,
    outbox_notification: Option<NewNotificationOutbox>,
}

/// Shared service orchestrating two-phase refund execution and timeout reconciliation.
#[derive(Clone)]
pub struct RefundExecutionService {
    orders: Arc<dyn OrderRepository>,
    cases: Arc<dyn RefundCaseRepository>,
    refund_txs: Arc<dyn RefundTransactionRepository>,
    settlement: Arc<dyn RefundSettlementRepository>,
    audit_logs: Arc<dyn AuditLogRepository>,
    payment_gateway: Arc<dyn PaymentGateway>,
    notification_max_attempts: i32,
}

impl RefundExecutionService {
    /// Creates a new [`RefundExecutionService`].
    pub fn new(
        orders: Arc<dyn OrderRepository>,
        cases: Arc<dyn RefundCaseRepository>,
        refund_txs: Arc<dyn RefundTransactionRepository>,
        settlement: Arc<dyn RefundSettlementRepository>,
        audit_logs: Arc<dyn AuditLogRepository>,
        payment_gateway: Arc<dyn PaymentGateway>,
    ) -> Self {
        Self {
            orders,
            cases,
            refund_txs,
            settlement,
            audit_logs,
            payment_gateway,
            notification_max_attempts: DEFAULT_NOTIFICATION_MAX_ATTEMPTS,
        }
    }

    /// Configures the maximum delivery attempts assigned to outbox notifications created during settlement.
    #[must_use]
    pub fn with_notification_max_attempts(mut self, max_attempts: i32) -> Self {
        self.notification_max_attempts = max_attempts.max(1);
        self
    }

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

    async fn replay_settlement(
        &self,
        tx: &RefundTransaction,
        allow_failed_manual_review_resolution: bool,
    ) -> Result<SettleRefundOutcome, DomainError> {
        self.settlement
            .settle_succeeded_refund(SettleRefundCommand {
                tx_id: tx.id,
                case_id: tx.case_id,
                provider_tx_id: tx.provider_tx_id.clone().unwrap_or_default(),
                reconciled_at: None,
                allow_failed_manual_review_resolution,
                audit_entry: None,
                outbox_notification: None,
            })
            .await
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
        let settled = self
            .settlement
            .settle_succeeded_refund(SettleRefundCommand {
                tx_id: pending_tx.id,
                case_id: case.id,
                provider_tx_id: resp.provider_tx_id.clone(),
                reconciled_at: None,
                allow_failed_manual_review_resolution: false,
                audit_entry: Some(NewAuditLog {
                    trace_id: cmd.trace_id.clone(),
                    workflow_id: Some(case.workflow_id.clone()),
                    entity_type: "refund_case".to_owned(),
                    entity_id: case.id.to_string(),
                    actor_type: cmd.actor_type,
                    actor_id: cmd.actor_id.clone(),
                    action: "REFUND_EXECUTED_SUCCEEDED".to_owned(),
                    payload_json: json!({
                        "tx_id": pending_tx.id,
                        "provider_tx_id": resp.provider_tx_id,
                        "amount_minor": pending_tx.amount.minor(),
                        "currency": pending_tx.amount.currency().as_str(),
                    }),
                }),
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

    async fn transition_tx_and_case(
        &self,
        transition: TxCaseTransition<'_>,
    ) -> Result<RefundTransaction, DomainError> {
        let outcome = self
            .settlement
            .transition_tx_and_case(TransitionRefundTxCommand {
                tx_id: transition.tx_id,
                case_id: transition.case_id,
                next_tx_status: transition.next_tx_status,
                failure_reason: transition.failure_reason,
                increment_attempt: transition.increment_attempt,
                reconciled_at: transition.reconciled_at,
                next_case_status: transition.next_case_status,
                audit_entry: Some(NewAuditLog {
                    trace_id: transition.trace_id.to_owned(),
                    workflow_id: Some(transition.workflow_id.to_owned()),
                    entity_type: "refund_case".to_owned(),
                    entity_id: transition.case_id.to_string(),
                    actor_type: transition.actor_type,
                    actor_id: transition.actor_id.to_owned(),
                    action: transition.audit_action.to_owned(),
                    payload_json: transition.audit_payload,
                }),
                outbox_notification: transition.outbox_notification,
            })
            .await?;

        Ok(outcome.tx)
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
                workflow_id: &case.workflow_id,
                actor_type: cmd.actor_type,
                actor_id: &cmd.actor_id,
                case_id: case.id,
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
                workflow_id: &case.workflow_id,
                actor_type: cmd.actor_type,
                actor_id: &cmd.actor_id,
                case_id: case.id,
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
        let settled = self
            .settlement
            .settle_succeeded_refund(SettleRefundCommand {
                tx_id: tx.id,
                case_id: case.id,
                provider_tx_id: provider_tx_id.clone(),
                reconciled_at: Some(Utc::now()),
                allow_failed_manual_review_resolution: true,
                audit_entry: Some(NewAuditLog {
                    trace_id: cmd.trace_id.clone(),
                    workflow_id: Some(case.workflow_id.clone()),
                    entity_type: "refund_case".to_owned(),
                    entity_id: case.id.to_string(),
                    actor_type: cmd.actor_type,
                    actor_id: cmd.actor_id.clone(),
                    action: "REFUND_RECONCILED_CONFIRMED_SUCCEEDED".to_owned(),
                    payload_json: json!({
                        "tx_id": tx.id,
                        "provider_tx_id": provider_tx_id,
                    }),
                }),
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
                    workflow_id: &case.workflow_id,
                    actor_type: cmd.actor_type,
                    actor_id: &cmd.actor_id,
                    case_id: case.id,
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
                workflow_id: &case.workflow_id,
                actor_type: cmd.actor_type,
                actor_id: &cmd.actor_id,
                case_id: case.id,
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
                workflow_id: &case.workflow_id,
                actor_type: cmd.actor_type,
                actor_id: &cmd.actor_id,
                case_id: case.id,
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

    async fn resolve_case_order_no(
        &self,
        explicit: Option<&str>,
        case: &RefundCase,
    ) -> Result<Option<String>, DomainError> {
        if let Some(order_no) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
            return Ok(Some(order_no.to_owned()));
        }
        let Some(order_id) = case.order_id else {
            return Ok(None);
        };
        Ok(self.orders.find_by_id(order_id).await?.map(|o| o.order_no))
    }

    async fn append_audit(
        &self,
        trace_id: &str,
        case: &RefundCase,
        actor_type: ActorType,
        actor_id: &str,
        action: &str,
        payload_json: serde_json::Value,
    ) {
        if let Err(err) = self
            .audit_logs
            .append(NewAuditLog {
                trace_id: trace_id.to_owned(),
                workflow_id: Some(case.workflow_id.clone()),
                entity_type: "refund_case".to_owned(),
                entity_id: case.id.to_string(),
                actor_type,
                actor_id: actor_id.to_owned(),
                action: action.to_owned(),
                payload_json,
            })
            .await
        {
            warn!(case_id = %case.id, action, error = %err, "failed to append refund audit log");
        }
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

fn order_status_label(order: Option<&Order>) -> String {
    order.map_or_else(|| "UNKNOWN".to_owned(), |o| o.status.as_str().to_owned())
}

async fn load_case(
    cases: &Arc<dyn RefundCaseRepository>,
    case_id: Uuid,
) -> Result<RefundCase, DomainError> {
    cases
        .find_by_id(case_id)
        .await?
        .ok_or_else(|| DomainError::NotFound(format!("refund case {case_id} not found")))
}

async fn load_order_by_no(
    orders: &Arc<dyn OrderRepository>,
    order_no: &str,
) -> Result<Order, DomainError> {
    orders
        .find_by_order_no(order_no)
        .await?
        .ok_or_else(|| DomainError::NotFound(format!("order '{order_no}' not found")))
}

fn build_case_outbox_notification(
    case: &RefundCase,
    trace_id: &str,
    event_kind: NotificationEventKind,
    message: String,
    actor_type: ActorType,
    max_attempts: i32,
) -> NewNotificationOutbox {
    let now = Utc::now();
    // Give workflow fast-path delivery (which may hold a fresh reply_token) a brief head start.
    let next_attempt_at = if actor_type == ActorType::Workflow {
        now + Duration::seconds(5)
    } else {
        now
    };
    NewNotificationOutbox {
        dedupe_key: canonical_case_notification_dedupe_key(case.id, event_kind),
        case_id: Some(case.id),
        workflow_id: Some(case.workflow_id.clone()),
        trace_id: trace_id.to_owned(),
        channel: NotificationChannel::Line,
        event_kind,
        recipient_id: case.customer_line_id.clone(),
        message,
        max_attempts: max_attempts.max(1),
        next_attempt_at,
    }
}
