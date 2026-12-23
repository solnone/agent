//! Atomic in-memory `RefundSettlementRepository`.

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use domain::{
    DomainError, ManualResolutionKind, ManualResolveCaseCommand, ManualResolveCaseOutcome,
    RefundCase, RefundCaseStatus, RefundSettlementRepository, RefundTxStatus, SettleRefundCommand,
    SettleRefundOutcome, TransitionRefundTxCommand, TransitionRefundTxOutcome,
};

use super::{
    InMemoryAuditLogRepository, InMemoryNotificationOutboxRepository, InMemoryOrderRepository,
    InMemoryRefundCaseRepository, InMemoryRefundTransactionRepository, lock_err,
};

/// Atomic in-memory refund settlement repository matching `PgRefundSettlementRepository` semantics.
#[derive(Debug, Clone)]
pub struct InMemoryRefundSettlementRepository {
    orders: InMemoryOrderRepository,
    cases: InMemoryRefundCaseRepository,
    refund_txs: InMemoryRefundTransactionRepository,
    audit_logs: Option<InMemoryAuditLogRepository>,
    notification_outbox: Option<InMemoryNotificationOutboxRepository>,
    settlement_lock: Arc<Mutex<()>>,
}

impl InMemoryRefundSettlementRepository {
    /// Creates a new in-memory settlement repository coordinating the given stores.
    pub fn new(
        orders: InMemoryOrderRepository,
        cases: InMemoryRefundCaseRepository,
        refund_txs: InMemoryRefundTransactionRepository,
    ) -> Self {
        Self {
            orders,
            cases,
            refund_txs,
            audit_logs: None,
            notification_outbox: None,
            settlement_lock: Arc::new(Mutex::new(())),
        }
    }

    /// Attaches an audit log repository so settlement audit entries append atomically under the lock.
    #[must_use]
    pub fn with_audit_logs(mut self, audit_logs: InMemoryAuditLogRepository) -> Self {
        self.audit_logs = Some(audit_logs);
        self
    }

    /// Attaches a notification outbox repository so notifications enqueue atomically under the lock.
    #[must_use]
    pub fn with_notification_outbox(
        mut self,
        notification_outbox: InMemoryNotificationOutboxRepository,
    ) -> Self {
        self.notification_outbox = Some(notification_outbox);
        self
    }
}

fn apply_case_status(
    case: &mut RefundCase,
    next_status: RefundCaseStatus,
    now: DateTime<Utc>,
) -> Result<(), DomainError> {
    if case.status == next_status {
        return Ok(());
    }
    let validated = case.status.transition_to(next_status)?;
    set_case_status(case, validated, now)
}

fn set_case_status(
    case: &mut RefundCase,
    next_status: RefundCaseStatus,
    now: DateTime<Utc>,
) -> Result<(), DomainError> {
    if case.status == next_status {
        return Ok(());
    }
    case.status = next_status;
    case.version = case
        .version
        .checked_add(1)
        .ok_or_else(|| DomainError::Conflict("refund case version overflow".to_owned()))?;
    case.updated_at = now;
    Ok(())
}

#[async_trait]
impl RefundSettlementRepository for InMemoryRefundSettlementRepository {
    async fn settle_succeeded_refund(
        &self,
        cmd: SettleRefundCommand,
    ) -> Result<SettleRefundOutcome, DomainError> {
        let tx_id = cmd.tx_id;
        let case_id = cmd.case_id;
        let _guard = self.settlement_lock.lock().map_err(|e| lock_err(&e))?;
        let mut txs_guard = self.refund_txs.txs.lock().map_err(|e| lock_err(&e))?;
        let mut cases_guard = self.cases.cases.lock().map_err(|e| lock_err(&e))?;
        let mut orders_guard = self.orders.orders.lock().map_err(|e| lock_err(&e))?;

        let tx = txs_guard.get_mut(&tx_id).ok_or_else(|| {
            DomainError::NotFound(format!("refund transaction {tx_id} not found"))
        })?;
        if tx.case_id != case_id {
            return Err(DomainError::Conflict(format!(
                "refund transaction {tx_id} belongs to case {}, expected {case_id}",
                tx.case_id
            )));
        }

        let case = cases_guard
            .get_mut(&case_id)
            .ok_or_else(|| DomainError::NotFound(format!("refund case {case_id} not found")))?;

        if tx.status == RefundTxStatus::Succeeded {
            let next_case_status = case
                .status
                .resolve_gateway_settlement(cmd.allow_failed_manual_review_resolution)?;
            set_case_status(case, next_case_status, Utc::now())?;
            let order = case
                .order_id
                .and_then(|oid| orders_guard.get(&oid).cloned());
            let outbox_notification = match (&self.notification_outbox, cmd.outbox_notification) {
                (Some(outbox_repo), Some(notif)) => {
                    outbox_repo.find_by_dedupe_sync(&notif.dedupe_key)?
                }
                _ => None,
            };
            return Ok(SettleRefundOutcome {
                tx: tx.clone(),
                order,
                case: case.clone(),
                already_settled: true,
                outbox_notification,
            });
        }

        let next_tx_status = tx.status.transition_to(RefundTxStatus::Succeeded)?;
        // Enforce case state transition strictly BEFORE mutating order balance or tx.
        let next_case_status = case
            .status
            .resolve_gateway_settlement(cmd.allow_failed_manual_review_resolution)?;

        let updated_order = match case.order_id {
            Some(oid) => {
                let order = orders_guard
                    .get_mut(&oid)
                    .ok_or_else(|| DomainError::NotFound(format!("order {oid} not found")))?;
                let (new_refunded, next_status) = order.apply_refund(tx.amount)?;
                order.refunded = new_refunded;
                order.status = next_status;
                order.updated_at = Utc::now();
                Some(order.clone())
            }
            None => None,
        };

        let now = Utc::now();
        tx.status = next_tx_status;
        tx.provider_tx_id = Some(cmd.provider_tx_id);
        tx.failure_reason = None;
        if let Some(ts) = cmd.reconciled_at {
            tx.last_reconciled_at = Some(ts);
        }
        tx.updated_at = now;

        set_case_status(case, next_case_status, now)?;

        let outbox_notification = match (&self.notification_outbox, cmd.outbox_notification) {
            (Some(outbox_repo), Some(notif)) => Some(outbox_repo.enqueue_sync(notif)?.0),
            _ => None,
        };

        if let (Some(audit_repo), Some(audit_entry)) = (&self.audit_logs, cmd.audit_entry) {
            audit_repo.append_sync(audit_entry)?;
        }

        Ok(SettleRefundOutcome {
            tx: tx.clone(),
            order: updated_order,
            case: case.clone(),
            already_settled: false,
            outbox_notification,
        })
    }

    async fn transition_tx_and_case(
        &self,
        cmd: TransitionRefundTxCommand,
    ) -> Result<TransitionRefundTxOutcome, DomainError> {
        let _guard = self.settlement_lock.lock().map_err(|e| lock_err(&e))?;
        let mut txs_guard = self.refund_txs.txs.lock().map_err(|e| lock_err(&e))?;
        let mut cases_guard = self.cases.cases.lock().map_err(|e| lock_err(&e))?;

        let tx = txs_guard.get_mut(&cmd.tx_id).ok_or_else(|| {
            DomainError::NotFound(format!("refund transaction {} not found", cmd.tx_id))
        })?;
        if tx.case_id != cmd.case_id {
            return Err(DomainError::Conflict(format!(
                "refund transaction {} belongs to case {}, expected {}",
                cmd.tx_id, tx.case_id, cmd.case_id
            )));
        }

        let case = cases_guard.get_mut(&cmd.case_id).ok_or_else(|| {
            DomainError::NotFound(format!("refund case {} not found", cmd.case_id))
        })?;

        let next_tx_status = tx.status.transition_to(cmd.next_tx_status)?;
        if case.status != cmd.next_case_status {
            case.status.transition_to(cmd.next_case_status)?;
        }

        let now = Utc::now();
        tx.status = next_tx_status;
        if cmd.increment_attempt {
            tx.attempt_count = tx.attempt_count.saturating_add(1);
        }
        if let Some(reason) = cmd.failure_reason {
            tx.failure_reason = Some(reason);
        } else if matches!(
            next_tx_status,
            RefundTxStatus::Succeeded | RefundTxStatus::Pending
        ) {
            tx.failure_reason = None;
        }
        if let Some(ts) = cmd.reconciled_at {
            tx.last_reconciled_at = Some(ts);
        }
        tx.updated_at = now;

        apply_case_status(case, cmd.next_case_status, now)?;

        let outbox_notification = match (&self.notification_outbox, cmd.outbox_notification) {
            (Some(outbox_repo), Some(notif)) => Some(outbox_repo.enqueue_sync(notif)?.0),
            _ => None,
        };

        if let (Some(audit_repo), Some(audit_entry)) = (&self.audit_logs, cmd.audit_entry) {
            audit_repo.append_sync(audit_entry)?;
        }

        Ok(TransitionRefundTxOutcome {
            tx: tx.clone(),
            case: case.clone(),
            outbox_notification,
        })
    }

    async fn resolve_manual_review(
        &self,
        cmd: ManualResolveCaseCommand,
    ) -> Result<ManualResolveCaseOutcome, DomainError> {
        let _guard = self.settlement_lock.lock().map_err(|e| lock_err(&e))?;
        let txs_guard = self.refund_txs.txs.lock().map_err(|e| lock_err(&e))?;
        let mut cases_guard = self.cases.cases.lock().map_err(|e| lock_err(&e))?;
        let mut orders_guard = self.orders.orders.lock().map_err(|e| lock_err(&e))?;

        let case = cases_guard.get_mut(&cmd.case_id).ok_or_else(|| {
            DomainError::NotFound(format!("refund case {} not found", cmd.case_id))
        })?;
        let next_status = case.status.resolve_manually(cmd.resolution)?;

        for tx in txs_guard.values().filter(|t| t.case_id == cmd.case_id) {
            tx.status.ensure_manual_resolution_allowed()?;
        }

        let now = Utc::now();
        let updated_order = match cmd.resolution {
            ManualResolutionKind::MarkRefunded => {
                let amount = case.requested_amount.ok_or_else(|| {
                    DomainError::Validation(
                        "refund case has no requested amount to settle".to_owned(),
                    )
                })?;
                let oid = case.order_id.ok_or_else(|| {
                    DomainError::Validation("refund case is not linked to an order".to_owned())
                })?;
                let order = orders_guard
                    .get_mut(&oid)
                    .ok_or_else(|| DomainError::NotFound(format!("order {oid} not found")))?;
                let (new_refunded, next_order_status) = order.apply_refund(amount)?;
                order.refunded = new_refunded;
                order.status = next_order_status;
                order.updated_at = now;
                Some(order.clone())
            }
            ManualResolutionKind::CloseRejected => case
                .order_id
                .and_then(|oid| orders_guard.get(&oid).cloned()),
        };

        case.status = next_status;
        case.version = case
            .version
            .checked_add(1)
            .ok_or_else(|| DomainError::Conflict("refund case version overflow".to_owned()))?;
        case.updated_at = now;

        let outbox_notification = match (&self.notification_outbox, cmd.outbox_notification) {
            (Some(outbox_repo), Some(notif)) => Some(outbox_repo.enqueue_sync(notif)?.0),
            _ => None,
        };

        if let (Some(audit_repo), Some(audit_entry)) = (&self.audit_logs, cmd.audit_entry) {
            audit_repo.append_sync(audit_entry)?;
        }

        Ok(ManualResolveCaseOutcome {
            case: case.clone(),
            order: updated_order,
            outbox_notification,
        })
    }
}
