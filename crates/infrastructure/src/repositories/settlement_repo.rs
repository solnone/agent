//! Atomic multi-table `PostgreSQL` refund settlement repository.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use domain::{
    DomainError, ManualResolutionKind, ManualResolveCaseCommand, ManualResolveCaseOutcome, Order,
    RefundCase, RefundCaseStatus, RefundSettlementRepository, RefundTransaction, RefundTxStatus,
    ReserveRefundCommand, SettleRefundCommand, SettleRefundOutcome, TransitionRefundTxCommand,
    TransitionRefundTxOutcome,
};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, DatabaseConnection, DatabaseTransaction,
    DbBackend, EntityTrait, QueryFilter, QueryOrder, QuerySelect, Set, Statement, TransactionTrait,
};
use secrecy::SecretString;
use uuid::Uuid;

use crate::{
    audit::{MAX_AUDIT_CHAIN_SHARDS, append_audit_in_tx},
    entities::{orders, refund_cases, refund_transactions},
    repositories::{
        notification_outbox_repo::{enqueue_outbox_in_tx, find_outbox_by_dedupe_in_tx},
        order_repo, refund_case_repo, refund_tx_repo,
    },
};

/// `SeaORM`-backed atomic settlement repository locking `refund_cases`, `refund_transactions`,
/// `orders`, `notification_outbox`, and audit chain in strict parent-first order in one DB transaction.
#[derive(Clone)]
pub struct PgRefundSettlementRepository {
    db: DatabaseConnection,
    audit_shard_count: u16,
    audit_hmac_key: Option<SecretString>,
}

impl PgRefundSettlementRepository {
    /// Creates a new `PgRefundSettlementRepository` using a single audit chain shard (`1`).
    pub const fn new(db: DatabaseConnection) -> Self {
        Self {
            db,
            audit_shard_count: 1,
            audit_hmac_key: None,
        }
    }

    /// Creates a new `PgRefundSettlementRepository` matching `audit_shard_count` (`1..=64`).
    pub fn with_audit_shards(db: DatabaseConnection, audit_shard_count: u16) -> Self {
        Self {
            db,
            audit_shard_count: audit_shard_count.clamp(1, MAX_AUDIT_CHAIN_SHARDS),
            audit_hmac_key: None,
        }
    }

    /// Configures an optional HMAC-SHA256 key for audit entries appended inside settlement transactions.
    #[must_use]
    pub fn with_audit_hmac_key(mut self, audit_hmac_key: Option<SecretString>) -> Self {
        self.audit_hmac_key = audit_hmac_key;
        self
    }
}

#[async_trait]
impl RefundSettlementRepository for PgRefundSettlementRepository {
    async fn reserve_refund(
        &self,
        cmd: ReserveRefundCommand,
    ) -> Result<RefundTransaction, DomainError> {
        let db_tx = self.db.begin().await.map_err(|err| {
            DomainError::Infrastructure(format!("refund reservation tx begin failed: {err}"))
        })?;

        let case = lock_case(&db_tx, cmd.case_id).await?;
        cmd.ensure_order_matches(&case)?;
        let existing = refund_transactions::Entity::find()
            .filter(
                refund_transactions::Column::ProviderIdempotencyKey
                    .eq(&cmd.provider_idempotency_key),
            )
            .lock_exclusive()
            .one(&db_tx)
            .await
            .map_err(|err| {
                DomainError::Infrastructure(format!("refund reservation lookup failed: {err}"))
            })?;

        let tx = if let Some(existing) = existing {
            let tx = refund_tx_repo::model_to_domain(existing)?;
            if cmd.should_resume(&case, &tx)? {
                let order = lock_order(&db_tx, cmd.order_id).await?;
                let reserved = reserved_refund_minor(&db_tx, order.id, Some(tx.id)).await?;
                order.ensure_refund_capacity(tx.amount, reserved)?;
                update_case_status_in_tx(&db_tx, case, RefundCaseStatus::RefundExecuting).await?;
            }
            tx
        } else {
            let order = lock_order(&db_tx, cmd.order_id).await?;
            cmd.ensure_order_owner(&case, &order)?;
            order.ensure_refund_capacity(
                cmd.amount,
                reserved_refund_minor(&db_tx, order.id, None).await?,
            )?;
            persist_case_reservation_in_tx(&db_tx, case, order.id).await?;
            refund_tx_repo::insert_pending(
                &db_tx,
                cmd.case_id,
                &cmd.provider_idempotency_key,
                cmd.amount,
            )
            .await?
        };

        db_tx.commit().await.map_err(|err| {
            DomainError::Infrastructure(format!("refund reservation tx commit failed: {err}"))
        })?;
        Ok(tx)
    }

    async fn settle_succeeded_refund(
        &self,
        cmd: SettleRefundCommand,
    ) -> Result<SettleRefundOutcome, DomainError> {
        let tx_id = cmd.tx_id;
        let case_id = cmd.case_id;
        let db_tx = self.db.begin().await.map_err(|err| {
            DomainError::Infrastructure(format!("settlement tx begin failed: {err}"))
        })?;

        let (domain_tx, domain_case) = lock_tx_and_case(&db_tx, tx_id, case_id).await?;

        if domain_tx.status == RefundTxStatus::Succeeded {
            let next_case_status = domain_case
                .status
                .resolve_gateway_settlement(cmd.allow_failed_manual_review_resolution)?;
            let final_case =
                persist_settlement_case_status_in_tx(&db_tx, domain_case, next_case_status).await?;
            let order = load_optional_order(&db_tx, final_case.order_id, false).await?;
            let outbox_notification = match cmd.outbox_notification {
                Some(notif) => find_outbox_by_dedupe_in_tx(&db_tx, &notif.dedupe_key).await?,
                None => None,
            };
            db_tx.commit().await.map_err(|err| {
                DomainError::Infrastructure(format!("settlement tx commit failed: {err}"))
            })?;
            return Ok(SettleRefundOutcome {
                tx: domain_tx,
                order,
                case: final_case,
                already_settled: true,
                outbox_notification,
            });
        }

        let next_tx_status = domain_tx.status.transition_to(RefundTxStatus::Succeeded)?;
        // Enforce case state transition strictly BEFORE deducting order balance or mutating tx.
        let next_case_status = domain_case
            .status
            .resolve_gateway_settlement(cmd.allow_failed_manual_review_resolution)?;

        let updated_order = apply_order_refund_in_tx(&db_tx, &domain_case, &domain_tx).await?;
        let updated_tx = mark_tx_succeeded_in_tx(
            &db_tx,
            tx_id,
            next_tx_status,
            cmd.provider_tx_id,
            cmd.reconciled_at,
        )
        .await?;
        let final_case =
            persist_settlement_case_status_in_tx(&db_tx, domain_case, next_case_status).await?;

        // Enqueue durable notification inside the same DB transaction strictly BEFORE
        // acquiring the audit advisory lock to preserve global lock ordering:
        // refund_cases -> refund_transactions -> orders -> notification_outbox -> audit lock.
        let outbox_notification = match cmd.outbox_notification {
            Some(notif) => Some(enqueue_outbox_in_tx(&db_tx, notif).await?.0),
            None => None,
        };

        // Acquire the audit advisory lock strictly AFTER row locks on tx, case, and order
        // to preserve a consistent global lock order and prevent deadlocks.
        if let Some(audit_entry) = cmd.audit_entry {
            append_audit_in_tx(
                &db_tx,
                self.audit_shard_count,
                self.audit_hmac_key.as_ref(),
                audit_entry,
            )
            .await?;
        }

        db_tx.commit().await.map_err(|err| {
            DomainError::Infrastructure(format!("settlement tx commit failed: {err}"))
        })?;

        Ok(SettleRefundOutcome {
            tx: updated_tx,
            order: updated_order,
            case: final_case,
            already_settled: false,
            outbox_notification,
        })
    }

    async fn transition_tx_and_case(
        &self,
        cmd: TransitionRefundTxCommand,
    ) -> Result<TransitionRefundTxOutcome, DomainError> {
        let db_tx = self.db.begin().await.map_err(|err| {
            DomainError::Infrastructure(format!("transition tx begin failed: {err}"))
        })?;

        let (domain_tx, domain_case) = lock_tx_and_case(&db_tx, cmd.tx_id, cmd.case_id).await?;

        let next_tx_status = domain_tx.status.transition_to(cmd.next_tx_status)?;
        if domain_case.status != cmd.next_case_status {
            domain_case.status.transition_to(cmd.next_case_status)?;
        }

        let updated_tx = update_tx_in_tx(&db_tx, &domain_tx, next_tx_status, &cmd).await?;
        let updated_case =
            update_case_status_in_tx(&db_tx, domain_case, cmd.next_case_status).await?;

        let outbox_notification = match cmd.outbox_notification {
            Some(notif) => Some(enqueue_outbox_in_tx(&db_tx, notif).await?.0),
            None => None,
        };

        // Acquire the audit advisory lock strictly AFTER row locks on tx and case.
        if let Some(audit_entry) = cmd.audit_entry {
            append_audit_in_tx(
                &db_tx,
                self.audit_shard_count,
                self.audit_hmac_key.as_ref(),
                audit_entry,
            )
            .await?;
        }

        db_tx.commit().await.map_err(|err| {
            DomainError::Infrastructure(format!("transition tx commit failed: {err}"))
        })?;

        Ok(TransitionRefundTxOutcome {
            tx: updated_tx,
            case: updated_case,
            outbox_notification,
        })
    }

    async fn resolve_manual_review(
        &self,
        cmd: ManualResolveCaseCommand,
    ) -> Result<ManualResolveCaseOutcome, DomainError> {
        let db_tx = self.db.begin().await.map_err(|err| {
            DomainError::Infrastructure(format!("manual resolve tx begin failed: {err}"))
        })?;

        // Global parent-first lock order: refund_cases -> refund_transactions -> orders
        // -> notification_outbox -> audit lock.
        let domain_case = lock_case(&db_tx, cmd.case_id).await?;
        let next_status = domain_case.status.resolve_manually(cmd.resolution)?;
        let tx_models = refund_transactions::Entity::find()
            .filter(refund_transactions::Column::CaseId.eq(cmd.case_id))
            .order_by_asc(refund_transactions::Column::Id)
            .lock_exclusive()
            .all(&db_tx)
            .await
            .map_err(|err| {
                DomainError::Infrastructure(format!("case refund tx lock query failed: {err}"))
            })?;

        for tx_model in tx_models {
            let parsed = refund_tx_repo::model_to_domain(tx_model)?;
            parsed.status.ensure_manual_resolution_allowed()?;
        }

        let updated_order = match cmd.resolution {
            ManualResolutionKind::MarkRefunded => {
                let amount = domain_case.requested_amount.ok_or_else(|| {
                    DomainError::Validation(
                        "refund case has no requested amount to settle".to_owned(),
                    )
                })?;
                let order_id = domain_case.order_id.ok_or_else(|| {
                    DomainError::Validation("refund case is not linked to an order".to_owned())
                })?;
                let order = lock_order(&db_tx, order_id).await?;
                order.ensure_refund_capacity(
                    amount,
                    reserved_refund_minor(&db_tx, order.id, None).await?,
                )?;
                Some(persist_order_refund_in_tx(&db_tx, &order, amount).await?)
            }
            ManualResolutionKind::CloseRejected => {
                load_optional_order(&db_tx, domain_case.order_id, false).await?
            }
        };

        let final_case = persist_case_status_in_tx(&db_tx, domain_case, next_status).await?;

        let outbox_notification = match cmd.outbox_notification {
            Some(notif) => Some(enqueue_outbox_in_tx(&db_tx, notif).await?.0),
            None => None,
        };

        if let Some(audit_entry) = cmd.audit_entry {
            append_audit_in_tx(
                &db_tx,
                self.audit_shard_count,
                self.audit_hmac_key.as_ref(),
                audit_entry,
            )
            .await?;
        }

        db_tx.commit().await.map_err(|err| {
            DomainError::Infrastructure(format!("manual resolve tx commit failed: {err}"))
        })?;

        Ok(ManualResolveCaseOutcome {
            case: final_case,
            order: updated_order,
            outbox_notification,
        })
    }
}

async fn lock_tx_and_case(
    db_tx: &DatabaseTransaction,
    tx_id: Uuid,
    case_id: Uuid,
) -> Result<(domain::RefundTransaction, RefundCase), DomainError> {
    // Always lock parent refund_cases before child refund_transactions to match
    // reserve_refund and resolve_manual_review and prevent lock-order inversion deadlocks.
    let domain_case = lock_case(db_tx, case_id).await?;
    let tx_model = refund_transactions::Entity::find_by_id(tx_id)
        .lock_exclusive()
        .one(db_tx)
        .await
        .map_err(|err| DomainError::Infrastructure(format!("tx lock query failed: {err}")))?
        .ok_or_else(|| DomainError::NotFound(format!("refund transaction {tx_id} not found")))?;
    let domain_tx = refund_tx_repo::model_to_domain(tx_model)?;

    if domain_tx.case_id != case_id {
        return Err(DomainError::Conflict(format!(
            "refund transaction {tx_id} belongs to case {}, expected {case_id}",
            domain_tx.case_id
        )));
    }

    Ok((domain_tx, domain_case))
}

async fn lock_case(db_tx: &DatabaseTransaction, case_id: Uuid) -> Result<RefundCase, DomainError> {
    let case_model = refund_cases::Entity::find_by_id(case_id)
        .lock_exclusive()
        .one(db_tx)
        .await
        .map_err(|err| DomainError::Infrastructure(format!("case lock query failed: {err}")))?
        .ok_or_else(|| DomainError::NotFound(format!("refund case {case_id} not found")))?;
    refund_case_repo::model_to_domain(case_model)
}

async fn lock_order(db_tx: &DatabaseTransaction, order_id: Uuid) -> Result<Order, DomainError> {
    load_optional_order(db_tx, Some(order_id), true)
        .await?
        .ok_or_else(|| DomainError::NotFound(format!("order {order_id} not found")))
}

// Run after locking the order, in a separate statement, to see reservations committed
// by earlier holders of the lock. The pending transaction itself is the reservation.
async fn reserved_refund_minor(
    db_tx: &DatabaseTransaction,
    order_id: Uuid,
    excluding_tx_id: Option<Uuid>,
) -> Result<i64, DomainError> {
    let row = db_tx
        .query_one_raw(Statement::from_sql_and_values(
            DbBackend::Postgres,
            "SELECT LEAST(COALESCE(SUM(tx.amount_minor), 0), 9223372036854775807)::bigint AS reserved_minor \
             FROM refund_transactions tx JOIN refund_cases c ON c.id = tx.case_id \
             WHERE c.order_id = $1 AND tx.status IN ($2, $3) AND tx.id IS DISTINCT FROM $4",
            [
                order_id.into(),
                RefundTxStatus::Pending.as_str().into(),
                RefundTxStatus::UnknownTimeout.as_str().into(),
                excluding_tx_id.into(),
            ],
        ))
        .await
        .map_err(|err| DomainError::Infrastructure(format!("refund reservation sum failed: {err}")))?
        .ok_or_else(|| DomainError::Infrastructure("refund reservation sum missing".to_owned()))?;
    row.try_get("", "reserved_minor").map_err(|err| {
        DomainError::Infrastructure(format!("invalid refund reservation sum: {err}"))
    })
}

async fn update_tx_in_tx(
    db_tx: &DatabaseTransaction,
    current: &domain::RefundTransaction,
    next_status: RefundTxStatus,
    cmd: &TransitionRefundTxCommand,
) -> Result<domain::RefundTransaction, DomainError> {
    let attempt_count = if cmd.increment_attempt {
        current.attempt_count.saturating_add(1)
    } else {
        current.attempt_count
    };
    let mut active = refund_transactions::ActiveModel {
        id: Set(current.id),
        status: Set(next_status.as_str().to_owned()),
        attempt_count: Set(attempt_count),
        updated_at: Set(Utc::now().fixed_offset()),
        ..Default::default()
    };
    if let Some(reason) = &cmd.failure_reason {
        active.failure_reason = Set(Some(reason.clone()));
    } else if matches!(
        next_status,
        RefundTxStatus::Succeeded | RefundTxStatus::Pending
    ) {
        active.failure_reason = Set(None);
    }
    if let Some(ts) = cmd.reconciled_at {
        active.last_reconciled_at = Set(Some(ts.fixed_offset()));
    }
    let updated = active
        .update(db_tx)
        .await
        .map_err(|err| DomainError::Infrastructure(format!("refund tx update failed: {err}")))?;
    refund_tx_repo::model_to_domain(updated)
}

async fn load_optional_order(
    db_tx: &DatabaseTransaction,
    order_id: Option<Uuid>,
    lock: bool,
) -> Result<Option<Order>, DomainError> {
    let Some(oid) = order_id else {
        return Ok(None);
    };
    let mut query = orders::Entity::find_by_id(oid);
    if lock {
        query = query.lock_exclusive();
    }
    let row = query
        .one(db_tx)
        .await
        .map_err(|err| DomainError::Infrastructure(format!("order query failed: {err}")))?
        .ok_or_else(|| DomainError::NotFound(format!("order {oid} not found")))?;
    order_repo::model_to_domain(row).map(Some)
}

async fn apply_order_refund_in_tx(
    db_tx: &DatabaseTransaction,
    case: &RefundCase,
    tx: &domain::RefundTransaction,
) -> Result<Option<Order>, DomainError> {
    let Some(domain_order) = load_optional_order(db_tx, case.order_id, true).await? else {
        return Ok(None);
    };
    persist_order_refund_in_tx(db_tx, &domain_order, tx.amount)
        .await
        .map(Some)
}

async fn persist_order_refund_in_tx(
    db_tx: &DatabaseTransaction,
    domain_order: &Order,
    refund_amount: domain::Money,
) -> Result<Order, DomainError> {
    let (new_refunded, next_status) = domain_order.apply_refund(refund_amount)?;
    let active = orders::ActiveModel {
        id: Set(domain_order.id),
        refunded_minor: Set(new_refunded.minor()),
        status: Set(next_status.as_str().to_owned()),
        updated_at: Set(Utc::now().fixed_offset()),
        ..Default::default()
    };
    let updated = active
        .update(db_tx)
        .await
        .map_err(|err| DomainError::Infrastructure(format!("order refund update failed: {err}")))?;
    order_repo::model_to_domain(updated)
}

async fn mark_tx_succeeded_in_tx(
    db_tx: &DatabaseTransaction,
    tx_id: Uuid,
    status: RefundTxStatus,
    provider_tx_id: String,
    reconciled_at: Option<DateTime<Utc>>,
) -> Result<domain::RefundTransaction, DomainError> {
    let mut active = refund_transactions::ActiveModel {
        id: Set(tx_id),
        status: Set(status.as_str().to_owned()),
        provider_tx_id: Set(Some(provider_tx_id)),
        failure_reason: Set(None),
        updated_at: Set(Utc::now().fixed_offset()),
        ..Default::default()
    };
    if let Some(ts) = reconciled_at {
        active.last_reconciled_at = Set(Some(ts.fixed_offset()));
    }
    let updated = active
        .update(db_tx)
        .await
        .map_err(|err| DomainError::Infrastructure(format!("refund tx update failed: {err}")))?;
    refund_tx_repo::model_to_domain(updated)
}

async fn persist_case_reservation_in_tx(
    db_tx: &DatabaseTransaction,
    case: RefundCase,
    order_id: Uuid,
) -> Result<RefundCase, DomainError> {
    let needs_status = case.status != RefundCaseStatus::RefundExecuting;
    let needs_order = case.order_id.is_none();
    if !needs_status && !needs_order {
        return Ok(case);
    }
    let validated_status = if needs_status {
        case.status
            .transition_to(RefundCaseStatus::RefundExecuting)?
    } else {
        case.status
    };
    let next_version = case
        .version
        .checked_add(1)
        .ok_or_else(|| DomainError::Conflict("refund case version overflow".to_owned()))?;
    let mut active = refund_cases::ActiveModel {
        id: Set(case.id),
        status: Set(validated_status.as_str().to_owned()),
        version: Set(next_version),
        updated_at: Set(Utc::now().fixed_offset()),
        ..Default::default()
    };
    if needs_order {
        active.order_id = Set(Some(order_id));
    }
    let updated = active.update(db_tx).await.map_err(|err| {
        DomainError::Infrastructure(format!("refund case reservation update failed: {err}"))
    })?;
    refund_case_repo::model_to_domain(updated)
}

async fn update_case_status_in_tx(
    db_tx: &DatabaseTransaction,
    case: RefundCase,
    next_status: RefundCaseStatus,
) -> Result<RefundCase, DomainError> {
    if case.status == next_status {
        return Ok(case);
    }
    let validated_status = case.status.transition_to(next_status)?;
    persist_case_status_in_tx(db_tx, case, validated_status).await
}

async fn persist_settlement_case_status_in_tx(
    db_tx: &DatabaseTransaction,
    case: RefundCase,
    next_status: RefundCaseStatus,
) -> Result<RefundCase, DomainError> {
    if case.status == next_status {
        Ok(case)
    } else {
        persist_case_status_in_tx(db_tx, case, next_status).await
    }
}

async fn persist_case_status_in_tx(
    db_tx: &DatabaseTransaction,
    case: RefundCase,
    validated_status: RefundCaseStatus,
) -> Result<RefundCase, DomainError> {
    let next_version = case
        .version
        .checked_add(1)
        .ok_or_else(|| DomainError::Conflict("refund case version overflow".to_owned()))?;
    let active = refund_cases::ActiveModel {
        id: Set(case.id),
        status: Set(validated_status.as_str().to_owned()),
        version: Set(next_version),
        updated_at: Set(Utc::now().fixed_offset()),
        ..Default::default()
    };
    let updated = active
        .update(db_tx)
        .await
        .map_err(|err| DomainError::Infrastructure(format!("refund case update failed: {err}")))?;
    refund_case_repo::model_to_domain(updated)
}
