//! `PostgreSQL` repository for two-phase payment gateway refund transactions.

use std::str::FromStr;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use domain::{
    Currency, DomainError, Money, RefundTransaction, RefundTransactionRepository, RefundTxStatus,
};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, DatabaseConnection, EntityTrait, QueryFilter,
    QueryOrder, QuerySelect, Set, TransactionTrait,
};
use uuid::Uuid;

use crate::{entities::refund_transactions, repositories::map_insert_err};

/// `SeaORM`-backed `RefundTransactionRepository`.
#[derive(Clone)]
pub struct PgRefundTransactionRepository {
    db: DatabaseConnection,
}

impl PgRefundTransactionRepository {
    /// Creates a new `PgRefundTransactionRepository`.
    pub const fn new(db: DatabaseConnection) -> Self {
        Self { db }
    }
}

pub(super) async fn insert_pending(
    db: &impl ConnectionTrait,
    case_id: Uuid,
    provider_idempotency_key: &str,
    amount: Money,
) -> Result<RefundTransaction, DomainError> {
    let now = Utc::now().fixed_offset();
    let active = refund_transactions::ActiveModel {
        id: Set(Uuid::now_v7()),
        case_id: Set(case_id),
        provider_idempotency_key: Set(provider_idempotency_key.to_owned()),
        amount_minor: Set(amount.minor()),
        currency: Set(amount.currency().as_str().to_owned()),
        status: Set(RefundTxStatus::Pending.as_str().to_owned()),
        provider_tx_id: Set(None),
        failure_reason: Set(None),
        attempt_count: Set(1),
        last_reconciled_at: Set(None),
        created_at: Set(now),
        updated_at: Set(now),
    };
    let inserted = active
        .insert(db)
        .await
        .map_err(|err| map_insert_err("failed to create pending refund tx", &err))?;
    model_to_domain(inserted)
}

#[async_trait]
impl RefundTransactionRepository for PgRefundTransactionRepository {
    async fn create_pending(
        &self,
        case_id: Uuid,
        provider_idempotency_key: &str,
        amount: Money,
    ) -> Result<RefundTransaction, DomainError> {
        insert_pending(&self.db, case_id, provider_idempotency_key, amount).await
    }

    async fn find_by_id(&self, id: Uuid) -> Result<Option<RefundTransaction>, DomainError> {
        let row = refund_transactions::Entity::find_by_id(id)
            .one(&self.db)
            .await
            .map_err(|err| DomainError::Infrastructure(format!("refund tx query failed: {err}")))?;

        row.map(model_to_domain).transpose()
    }

    async fn find_by_idempotency_key(
        &self,
        provider_idempotency_key: &str,
    ) -> Result<Option<RefundTransaction>, DomainError> {
        let row = refund_transactions::Entity::find()
            .filter(
                refund_transactions::Column::ProviderIdempotencyKey.eq(provider_idempotency_key),
            )
            .one(&self.db)
            .await
            .map_err(|err| DomainError::Infrastructure(format!("refund tx query failed: {err}")))?;

        row.map(model_to_domain).transpose()
    }

    async fn list_by_case(&self, case_id: Uuid) -> Result<Vec<RefundTransaction>, DomainError> {
        let rows = refund_transactions::Entity::find()
            .filter(refund_transactions::Column::CaseId.eq(case_id))
            .order_by_asc(refund_transactions::Column::CreatedAt)
            .order_by_asc(refund_transactions::Column::Id)
            .all(&self.db)
            .await
            .map_err(|err| {
                DomainError::Infrastructure(format!("refund tx list query failed: {err}"))
            })?;

        rows.into_iter().map(model_to_domain).collect()
    }

    async fn update_status(
        &self,
        id: Uuid,
        status: RefundTxStatus,
        provider_tx_id: Option<String>,
        failure_reason: Option<String>,
        increment_attempt: bool,
        reconciled_at: Option<DateTime<Utc>>,
    ) -> Result<RefundTransaction, DomainError> {
        let tx =
            self.db.begin().await.map_err(|err| {
                DomainError::Infrastructure(format!("refund tx begin failed: {err}"))
            })?;

        let existing_model = refund_transactions::Entity::find_by_id(id)
            .lock_exclusive()
            .one(&tx)
            .await
            .map_err(|err| {
                DomainError::Infrastructure(format!("refund tx lock query failed: {err}"))
            })?
            .ok_or_else(|| DomainError::NotFound(format!("refund transaction {id} not found")))?;

        let existing = model_to_domain(existing_model)?;
        let validated = existing.status.transition_to(status)?;
        let active = build_tx_status_active_model(
            &existing,
            validated,
            increment_attempt,
            provider_tx_id,
            failure_reason,
            reconciled_at,
        );

        let updated = active.update(&tx).await.map_err(|err| {
            DomainError::Infrastructure(format!("refund tx update failed: {err}"))
        })?;

        tx.commit().await.map_err(|err| {
            DomainError::Infrastructure(format!("refund tx commit failed: {err}"))
        })?;

        model_to_domain(updated)
    }
}

pub(super) fn build_tx_status_active_model(
    existing: &RefundTransaction,
    next_status: RefundTxStatus,
    increment_attempt: bool,
    provider_tx_id: Option<String>,
    failure_reason: Option<String>,
    reconciled_at: Option<DateTime<Utc>>,
) -> refund_transactions::ActiveModel {
    let next_attempts = if increment_attempt {
        existing.attempt_count.saturating_add(1)
    } else {
        existing.attempt_count
    };
    let mut active = refund_transactions::ActiveModel {
        id: Set(existing.id),
        status: Set(next_status.as_str().to_owned()),
        attempt_count: Set(next_attempts),
        updated_at: Set(Utc::now().fixed_offset()),
        ..Default::default()
    };
    if let Some(tx_id) = provider_tx_id {
        active.provider_tx_id = Set(Some(tx_id));
    }
    if let Some(reason) = failure_reason {
        active.failure_reason = Set(Some(reason));
    } else if next_status.clears_failure_reason() {
        active.failure_reason = Set(None);
    }
    if let Some(ts) = reconciled_at {
        active.last_reconciled_at = Set(Some(ts.fixed_offset()));
    }
    active
}

pub(crate) fn model_to_domain(
    m: refund_transactions::Model,
) -> Result<RefundTransaction, DomainError> {
    let currency = Currency::from_str(&m.currency)?;
    Ok(RefundTransaction {
        id: m.id,
        case_id: m.case_id,
        provider_idempotency_key: m.provider_idempotency_key,
        amount: Money::new(m.amount_minor, currency)?,
        status: RefundTxStatus::from_str(&m.status)?,
        provider_tx_id: m.provider_tx_id,
        failure_reason: m.failure_reason,
        attempt_count: m.attempt_count,
        last_reconciled_at: m.last_reconciled_at.map(|dt| dt.with_timezone(&Utc)),
        created_at: m.created_at.with_timezone(&Utc),
        updated_at: m.updated_at.with_timezone(&Utc),
    })
}
