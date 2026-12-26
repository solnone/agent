//! Shared two-phase payment refund execution and reconcile-before-retry service.
//!
//! Used by both Role 3 HTTP handlers (`api`) and Role 2 Temporal activities (`workflows`)
//! so idempotency keys, ledger settlement, amount checks, and audit trails are identical.

mod execute;
mod reconcile;
mod types;

use std::sync::Arc;

use chrono::{DateTime, Utc};
use domain::{
    ActorType, AuditLogRepository, DEFAULT_NOTIFICATION_MAX_ATTEMPTS, DomainError,
    NotificationEventKind, OrderRepository, PaymentGateway, RefundCase, RefundCaseRepository,
    RefundCaseStatus, RefundSettlementRepository, RefundTransaction, RefundTransactionRepository,
    RefundTxStatus, SettleRefundCommand, SettleRefundOutcome, TransitionRefundTxCommand,
};
use serde_json::Value;
use tracing::warn;

pub use types::{
    ExecuteRefundCommand, ExecuteRefundOutcome, ReconcileCaseLatestCommand, ReconcileRefundCommand,
    ReconcileRefundOutcome, RefundExecutionError,
};

use types::{TxCaseTransition, build_case_audit_log, build_case_outbox_notification};

pub(super) struct SettleConfirmedParams<'a> {
    trace_id: &'a str,
    case: &'a RefundCase,
    tx: &'a RefundTransaction,
    actor_type: ActorType,
    actor_id: &'a str,
    provider_tx_id: &'a str,
    reconciled_at: Option<DateTime<Utc>>,
    allow_failed_manual_review_resolution: bool,
    audit_action: &'a str,
    audit_payload: Value,
    notification_message: String,
}

pub(super) struct FailManualReviewParams<'a> {
    trace_id: &'a str,
    case: &'a RefundCase,
    tx: &'a RefundTransaction,
    actor_type: ActorType,
    actor_id: &'a str,
    reason: &'a str,
    reconciled_at: Option<DateTime<Utc>>,
    audit_action: &'a str,
    notification_message: String,
}

/// Shared service orchestrating two-phase refund execution and timeout reconciliation.
#[derive(Clone)]
pub struct RefundExecutionService {
    pub(super) orders: Arc<dyn OrderRepository>,
    pub(super) cases: Arc<dyn RefundCaseRepository>,
    pub(super) refund_txs: Arc<dyn RefundTransactionRepository>,
    pub(super) settlement: Arc<dyn RefundSettlementRepository>,
    pub(super) audit_logs: Arc<dyn AuditLogRepository>,
    pub(super) payment_gateway: Arc<dyn PaymentGateway>,
    pub(super) notification_max_attempts: i32,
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

    pub(super) async fn replay_settlement(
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

    async fn transition_tx_and_case(
        &self,
        transition: TxCaseTransition<'_>,
    ) -> Result<RefundTransaction, DomainError> {
        let audit_entry = build_case_audit_log(
            transition.case,
            transition.trace_id,
            transition.actor_type,
            transition.actor_id,
            transition.audit_action,
            transition.audit_payload,
        );
        let outcome = self
            .settlement
            .transition_tx_and_case(TransitionRefundTxCommand {
                tx_id: transition.tx_id,
                case_id: transition.case.id,
                next_tx_status: transition.next_tx_status,
                failure_reason: transition.failure_reason,
                increment_attempt: transition.increment_attempt,
                reconciled_at: transition.reconciled_at,
                next_case_status: transition.next_case_status,
                audit_entry: Some(audit_entry),
                outbox_notification: transition.outbox_notification,
            })
            .await?;

        Ok(outcome.tx)
    }

    pub(super) async fn settle_confirmed_refund(
        &self,
        params: SettleConfirmedParams<'_>,
    ) -> Result<SettleRefundOutcome, DomainError> {
        let outbox_notification = Some(build_case_outbox_notification(
            params.case,
            params.trace_id,
            NotificationEventKind::RefundSucceeded,
            params.notification_message,
            params.actor_type,
            self.notification_max_attempts,
        ));
        let audit_entry = build_case_audit_log(
            params.case,
            params.trace_id,
            params.actor_type,
            params.actor_id,
            params.audit_action,
            params.audit_payload,
        );
        self.settlement
            .settle_succeeded_refund(SettleRefundCommand {
                tx_id: params.tx.id,
                case_id: params.case.id,
                provider_tx_id: params.provider_tx_id.to_owned(),
                reconciled_at: params.reconciled_at,
                allow_failed_manual_review_resolution: params.allow_failed_manual_review_resolution,
                audit_entry: Some(audit_entry),
                outbox_notification,
            })
            .await
    }

    pub(super) async fn fail_tx_to_manual_review(
        &self,
        params: FailManualReviewParams<'_>,
    ) -> Result<RefundTransaction, DomainError> {
        let outbox_notification = Some(build_case_outbox_notification(
            params.case,
            params.trace_id,
            NotificationEventKind::RefundFailedManualReview,
            params.notification_message,
            params.actor_type,
            self.notification_max_attempts,
        ));
        self.transition_tx_and_case(TxCaseTransition {
            trace_id: params.trace_id,
            case: params.case,
            actor_type: params.actor_type,
            actor_id: params.actor_id,
            tx_id: params.tx.id,
            next_tx_status: RefundTxStatus::Failed,
            failure_reason: Some(params.reason.to_owned()),
            increment_attempt: false,
            reconciled_at: params.reconciled_at,
            next_case_status: RefundCaseStatus::FailedManualReview,
            audit_action: params.audit_action,
            audit_payload: serde_json::json!({
                "tx_id": params.tx.id,
                "reason": params.reason,
            }),
            outbox_notification,
        })
        .await
    }

    pub(super) async fn resolve_case_order_label(
        &self,
        explicit: Option<&str>,
        case: &RefundCase,
    ) -> Result<String, DomainError> {
        if let Some(order_no) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
            return Ok(order_no.to_owned());
        }
        if let Some(order_id) = case.order_id
            && let Some(order) = self.orders.find_by_id(order_id).await?
        {
            return Ok(order.order_no);
        }
        Ok(case.case_no.clone())
    }

    pub(super) async fn append_audit(
        &self,
        trace_id: &str,
        case: &RefundCase,
        actor_type: ActorType,
        actor_id: &str,
        action: &str,
        payload_json: serde_json::Value,
    ) {
        let entry =
            build_case_audit_log(case, trace_id, actor_type, actor_id, action, payload_json);
        if let Err(err) = self.audit_logs.append(entry).await {
            warn!(case_id = %case.id, action, error = %err, "failed to append refund audit log");
        }
    }
}
