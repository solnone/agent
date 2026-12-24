//! In-memory `RefundTransactionRepository`.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use domain::{DomainError, Money, RefundTransaction, RefundTransactionRepository, RefundTxStatus};
use uuid::Uuid;

use super::lock_err;

/// In-memory `RefundTransactionRepository`.
#[derive(Debug, Default, Clone)]
pub struct InMemoryRefundTransactionRepository {
    pub(super) txs: Arc<Mutex<HashMap<Uuid, RefundTransaction>>>,
}

impl InMemoryRefundTransactionRepository {
    /// Creates an empty repository.
    pub fn new() -> Self {
        Self::default()
    }
}

pub(super) fn insert_pending(
    txs: &mut HashMap<Uuid, RefundTransaction>,
    case_id: Uuid,
    provider_idempotency_key: &str,
    amount: Money,
) -> RefundTransaction {
    let now = Utc::now();
    let tx = RefundTransaction {
        id: Uuid::now_v7(),
        case_id,
        provider_idempotency_key: provider_idempotency_key.to_owned(),
        amount,
        status: RefundTxStatus::Pending,
        provider_tx_id: None,
        failure_reason: None,
        attempt_count: 1,
        last_reconciled_at: None,
        created_at: now,
        updated_at: now,
    };
    txs.insert(tx.id, tx.clone());
    tx
}

#[async_trait]
impl RefundTransactionRepository for InMemoryRefundTransactionRepository {
    async fn create_pending(
        &self,
        case_id: Uuid,
        provider_idempotency_key: &str,
        amount: Money,
    ) -> Result<RefundTransaction, DomainError> {
        let mut guard = self.txs.lock().map_err(|e| lock_err(&e))?;
        if guard
            .values()
            .any(|t| t.provider_idempotency_key == provider_idempotency_key)
        {
            return Err(DomainError::Conflict(format!(
                "duplicate provider_idempotency_key '{provider_idempotency_key}'"
            )));
        }
        Ok(insert_pending(
            &mut guard,
            case_id,
            provider_idempotency_key,
            amount,
        ))
    }

    async fn find_by_id(&self, id: Uuid) -> Result<Option<RefundTransaction>, DomainError> {
        let guard = self.txs.lock().map_err(|e| lock_err(&e))?;
        Ok(guard.get(&id).cloned())
    }

    async fn find_by_idempotency_key(
        &self,
        provider_idempotency_key: &str,
    ) -> Result<Option<RefundTransaction>, DomainError> {
        let guard = self.txs.lock().map_err(|e| lock_err(&e))?;
        Ok(guard
            .values()
            .find(|t| t.provider_idempotency_key == provider_idempotency_key)
            .cloned())
    }

    async fn list_by_case(&self, case_id: Uuid) -> Result<Vec<RefundTransaction>, DomainError> {
        let guard = self.txs.lock().map_err(|e| lock_err(&e))?;
        let mut items: Vec<RefundTransaction> = guard
            .values()
            .filter(|t| t.case_id == case_id)
            .cloned()
            .collect();
        items.sort_by_key(|t| (t.created_at, t.id));
        Ok(items)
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
        let mut guard = self.txs.lock().map_err(|e| lock_err(&e))?;
        let tx = guard
            .get_mut(&id)
            .ok_or_else(|| DomainError::NotFound(format!("refund transaction {id} not found")))?;
        tx.status = tx.status.transition_to(status)?;
        if increment_attempt {
            tx.attempt_count = tx.attempt_count.saturating_add(1);
        }
        if let Some(ptx) = provider_tx_id {
            tx.provider_tx_id = Some(ptx);
        }
        if let Some(reason) = failure_reason {
            tx.failure_reason = Some(reason);
        } else if tx.status == RefundTxStatus::Succeeded {
            tx.failure_reason = None;
        }
        if let Some(ts) = reconciled_at {
            tx.last_reconciled_at = Some(ts);
        }
        tx.updated_at = Utc::now();
        Ok(tx.clone())
    }
}
