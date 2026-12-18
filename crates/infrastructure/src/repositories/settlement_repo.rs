//! Atomic multi-table `PostgreSQL` refund settlement repository.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use domain::{
    DomainError, Order, RefundCase, RefundCaseStatus, RefundSettlementRepository, RefundTxStatus,
    SettleRefundOutcome,
};
use sea_orm::{
    ActiveModelTrait, DatabaseConnection, DatabaseTransaction, EntityTrait, QuerySelect, Set,
    TransactionTrait,
};
use uuid::Uuid;

use crate::{
    entities::{orders, refund_cases, refund_transactions},
    repositories::{order_repo, refund_case_repo, refund_tx_repo},
};

/// `SeaORM`-backed atomic settlement repository locking tx, case, and order in one DB transaction.
#[derive(Clone)]
pub struct PgRefundSettlementRepository {
    db: DatabaseConnection,
}

impl PgRefundSettlementRepository {
    /// Creates a new `PgRefundSettlementRepository`.
    pub const fn new(db: DatabaseConnection) -> Self {
        Self { db }
    }
}

#[async_trait]
impl RefundSettlementRepository for PgRefundSettlementRepository {
    async fn settle_succeeded_refund(
        &self,
        tx_id: Uuid,
        case_id: Uuid,
        provider_tx_id: String,
        reconciled_at: Option<DateTime<Utc>>,
    ) -> Result<SettleRefundOutcome, DomainError> {
        let db_tx = self.db.begin().await.map_err(|err| {
            DomainError::Infrastructure(format!("settlement tx begin failed: {err}"))
        })?;

        let tx_model = refund_transactions::Entity::find_by_id(tx_id)
            .lock_exclusive()
            .one(&db_tx)
            .await
            .map_err(|err| DomainError::Infrastructure(format!("tx lock query failed: {err}")))?
            .ok_or_else(|| {
                DomainError::NotFound(format!("refund transaction {tx_id} not found"))
            })?;
        let domain_tx = refund_tx_repo::model_to_domain(tx_model)?;

        if domain_tx.case_id != case_id {
            return Err(DomainError::Conflict(format!(
                "refund transaction {tx_id} belongs to case {}, expected {case_id}",
                domain_tx.case_id
            )));
        }

        let case_model = refund_cases::Entity::find_by_id(case_id)
            .lock_exclusive()
            .one(&db_tx)
            .await
            .map_err(|err| DomainError::Infrastructure(format!("case lock query failed: {err}")))?
            .ok_or_else(|| DomainError::NotFound(format!("refund case {case_id} not found")))?;
        let domain_case = refund_case_repo::model_to_domain(case_model)?;

        if domain_tx.status == RefundTxStatus::Succeeded {
            let final_case = mark_case_refunded_in_tx(&db_tx, domain_case).await?;
            let order = load_optional_order(&db_tx, final_case.order_id, false).await?;
            db_tx.commit().await.map_err(|err| {
                DomainError::Infrastructure(format!("settlement tx commit failed: {err}"))
            })?;
            return Ok(SettleRefundOutcome {
                tx: domain_tx,
                order,
                case: final_case,
                already_settled: true,
            });
        }

        let next_tx_status = domain_tx.status.transition_to(RefundTxStatus::Succeeded)?;
        let updated_order = apply_order_refund_in_tx(&db_tx, &domain_case, &domain_tx).await?;
        let updated_tx =
            mark_tx_succeeded_in_tx(&db_tx, tx_id, next_tx_status, provider_tx_id, reconciled_at)
                .await?;
        let final_case = mark_case_refunded_in_tx(&db_tx, domain_case).await?;

        db_tx.commit().await.map_err(|err| {
            DomainError::Infrastructure(format!("settlement tx commit failed: {err}"))
        })?;

        Ok(SettleRefundOutcome {
            tx: updated_tx,
            order: updated_order,
            case: final_case,
            already_settled: false,
        })
    }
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
    let (new_refunded, next_status) = domain_order.apply_refund(tx.amount)?;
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
    order_repo::model_to_domain(updated).map(Some)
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

async fn mark_case_refunded_in_tx(
    db_tx: &DatabaseTransaction,
    case: RefundCase,
) -> Result<RefundCase, DomainError> {
    if case.status == RefundCaseStatus::Refunded
        || !case.status.can_transition_to(RefundCaseStatus::Refunded)
    {
        return Ok(case);
    }
    let next_version = case
        .version
        .checked_add(1)
        .ok_or_else(|| DomainError::Conflict("refund case version overflow".to_owned()))?;
    let active = refund_cases::ActiveModel {
        id: Set(case.id),
        status: Set(RefundCaseStatus::Refunded.as_str().to_owned()),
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
