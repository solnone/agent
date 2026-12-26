//! Atomic in-memory `RefundSettlementRepository`.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use domain::{
    DomainError, ManualResolutionKind, ManualResolveCaseCommand, ManualResolveCaseOutcome,
    NewAuditLog, NewNotificationOutbox, NotificationOutboxEntry, RefundCase, RefundCaseStatus,
    RefundSettlementRepository, RefundTransaction, RefundTxStatus, ReserveRefundCommand,
    SettleRefundCommand, SettleRefundOutcome, TransitionRefundTxCommand, TransitionRefundTxOutcome,
};
use uuid::Uuid;

use super::{
    InMemoryAuditLogRepository, InMemoryNotificationOutboxRepository, InMemoryOrderRepository,
    InMemoryRefundCaseRepository, InMemoryRefundTransactionRepository, lock_err, refund_tx,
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

    fn finalize_tx_side_effects(
        &self,
        outbox_notification: Option<NewNotificationOutbox>,
        audit_entry: Option<NewAuditLog>,
    ) -> Result<Option<NotificationOutboxEntry>, DomainError> {
        let enqueued = match (&self.notification_outbox, outbox_notification) {
            (Some(outbox_repo), Some(notif)) => Some(outbox_repo.enqueue_sync(notif)?.0),
            _ => None,
        };
        if let (Some(audit_repo), Some(entry)) = (&self.audit_logs, audit_entry) {
            audit_repo.append_sync(entry)?;
        }
        Ok(enqueued)
    }
}

fn load_optional_order_in_memory(
    orders: &HashMap<Uuid, domain::Order>,
    order_id: Option<Uuid>,
) -> Result<Option<domain::Order>, DomainError> {
    let Some(oid) = order_id else {
        return Ok(None);
    };
    orders
        .get(&oid)
        .cloned()
        .ok_or_else(|| DomainError::NotFound(format!("order {oid} not found")))
        .map(Some)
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
    case.version = case
        .version
        .checked_add(1)
        .ok_or_else(|| DomainError::Conflict("refund case version overflow".to_owned()))?;
    case.status = next_status;
    case.updated_at = now;
    Ok(())
}

fn reserved_refund_minor(
    txs: &HashMap<Uuid, RefundTransaction>,
    cases: &HashMap<Uuid, RefundCase>,
    order_id: Uuid,
    excluding_tx_id: Option<Uuid>,
) -> i64 {
    txs.values()
        .filter(|tx| {
            Some(tx.id) != excluding_tx_id
                && tx.status.holds_refund_balance()
                && cases.get(&tx.case_id).and_then(|case| case.order_id) == Some(order_id)
        })
        .fold(0_i64, |total, tx| total.saturating_add(tx.amount.minor()))
}

#[async_trait]
impl RefundSettlementRepository for InMemoryRefundSettlementRepository {
    async fn reserve_refund(
        &self,
        cmd: ReserveRefundCommand,
    ) -> Result<RefundTransaction, DomainError> {
        let _guard = self.settlement_lock.lock().map_err(|e| lock_err(&e))?;
        let mut txs = self.refund_txs.txs.lock().map_err(|e| lock_err(&e))?;
        let mut cases = self.cases.cases.lock().map_err(|e| lock_err(&e))?;
        let orders = self.orders.orders.lock().map_err(|e| lock_err(&e))?;
        let existing = txs
            .values()
            .find(|tx| tx.provider_idempotency_key == cmd.provider_idempotency_key);
        let reserved_minor =
            reserved_refund_minor(&txs, &cases, cmd.order_id, existing.map(|tx| tx.id));
        let case = cases.get_mut(&cmd.case_id).ok_or_else(|| {
            DomainError::NotFound(format!("refund case {} not found", cmd.case_id))
        })?;
        cmd.ensure_order_matches(case)?;

        if let Some(existing) = existing {
            if cmd.should_resume(case, existing)? {
                let order = orders.get(&cmd.order_id).ok_or_else(|| {
                    DomainError::NotFound(format!("order {} not found", cmd.order_id))
                })?;
                order.ensure_refund_capacity(existing.amount, reserved_minor)?;
                apply_case_status(case, RefundCaseStatus::RefundExecuting, Utc::now())?;
            }
            return Ok(existing.clone());
        }

        let order = orders
            .get(&cmd.order_id)
            .ok_or_else(|| DomainError::NotFound(format!("order {} not found", cmd.order_id)))?;
        cmd.ensure_order_owner(case, order)?;
        order.ensure_refund_capacity(cmd.amount, reserved_minor)?;
        let now = Utc::now();
        let needs_status = case.status != RefundCaseStatus::RefundExecuting;
        let needs_order = case.order_id.is_none();
        if needs_status || needs_order {
            if needs_status {
                case.status = case
                    .status
                    .transition_to(RefundCaseStatus::RefundExecuting)?;
            }
            if needs_order {
                case.order_id = Some(order.id);
            }
            case.version = case
                .version
                .checked_add(1)
                .ok_or_else(|| DomainError::Conflict("refund case version overflow".to_owned()))?;
            case.updated_at = now;
        }
        Ok(refund_tx::insert_pending(
            &mut txs,
            cmd.case_id,
            &cmd.provider_idempotency_key,
            cmd.amount,
        ))
    }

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
            let order = load_optional_order_in_memory(&orders_guard, case.order_id)?;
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

        let now = Utc::now();
        let updated_order = match case.order_id {
            Some(oid) => {
                let order = orders_guard
                    .get_mut(&oid)
                    .ok_or_else(|| DomainError::NotFound(format!("order {oid} not found")))?;
                apply_order_refund_in_memory(order, tx.amount, now)?;
                Some(order.clone())
            }
            None => None,
        };

        tx.status = next_tx_status;
        tx.provider_tx_id = Some(cmd.provider_tx_id);
        tx.failure_reason = None;
        if let Some(ts) = cmd.reconciled_at {
            tx.last_reconciled_at = Some(ts);
        }
        tx.updated_at = now;

        set_case_status(case, next_case_status, now)?;

        let outbox_notification =
            self.finalize_tx_side_effects(cmd.outbox_notification, cmd.audit_entry)?;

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
        } else if next_tx_status.clears_failure_reason() {
            tx.failure_reason = None;
        }
        if let Some(ts) = cmd.reconciled_at {
            tx.last_reconciled_at = Some(ts);
        }
        tx.updated_at = now;

        apply_case_status(case, cmd.next_case_status, now)?;

        let outbox_notification =
            self.finalize_tx_side_effects(cmd.outbox_notification, cmd.audit_entry)?;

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

        let case = cases_guard.get(&cmd.case_id).ok_or_else(|| {
            DomainError::NotFound(format!("refund case {} not found", cmd.case_id))
        })?;
        let next_status = case.status.resolve_manually(cmd.resolution)?;

        for tx in txs_guard.values().filter(|t| t.case_id == cmd.case_id) {
            tx.status.ensure_manual_resolution_allowed()?;
        }

        let now = Utc::now();
        let updated_order = match cmd.resolution {
            ManualResolutionKind::MarkRefunded => {
                let (oid, amount) = case.manual_refund_target()?;
                let order = orders_guard
                    .get_mut(&oid)
                    .ok_or_else(|| DomainError::NotFound(format!("order {oid} not found")))?;
                order.ensure_refund_capacity(
                    amount,
                    reserved_refund_minor(&txs_guard, &cases_guard, oid, None),
                )?;
                apply_order_refund_in_memory(order, amount, now)?;
                Some(order.clone())
            }
            ManualResolutionKind::CloseRejected => {
                load_optional_order_in_memory(&orders_guard, case.order_id)?
            }
        };

        let case = cases_guard.get_mut(&cmd.case_id).ok_or_else(|| {
            DomainError::NotFound(format!("refund case {} not found", cmd.case_id))
        })?;
        set_case_status(case, next_status, now)?;
        let case = case.clone();

        let outbox_notification =
            self.finalize_tx_side_effects(cmd.outbox_notification, cmd.audit_entry)?;

        Ok(ManualResolveCaseOutcome {
            case,
            order: updated_order,
            outbox_notification,
        })
    }
}

fn apply_order_refund_in_memory(
    order: &mut domain::Order,
    amount: domain::Money,
    now: chrono::DateTime<Utc>,
) -> Result<(), DomainError> {
    let (new_refunded, next_order_status) = order.apply_refund(amount)?;
    order.refunded = new_refunded;
    order.status = next_order_status;
    order.updated_at = now;
    Ok(())
}
