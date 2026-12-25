//! Persistent per-shard verification checkpoint stores for [`crate::AuditChainMonitor`].

use std::{
    collections::{BTreeMap, HashMap},
    sync::{Arc, Mutex},
};

use async_trait::async_trait;
use chrono::Utc;
use domain::DomainError;
use sea_orm::{
    ConnectionTrait, DatabaseConnection, DbBackend, EntityTrait, Statement, TransactionTrait,
};

use crate::{audit::ShardVerifyState, entities::audit_verify_checkpoints};

const UPSERT_CHECKPOINT_SQL: &str = "\
INSERT INTO audit_verify_checkpoints (shard_id, last_verified_id, last_verified_hash, updated_at)
VALUES ($1, $2, $3, $4)
ON CONFLICT (shard_id) DO UPDATE
SET last_verified_id = EXCLUDED.last_verified_id,
    last_verified_hash = EXCLUDED.last_verified_hash,
    updated_at = EXCLUDED.updated_at
WHERE audit_verify_checkpoints.last_verified_id <= EXCLUDED.last_verified_id";

/// Persistence port storing incremental audit hash-chain verification cursors per shard.
#[async_trait]
pub trait AuditVerifyCheckpointStore: Send + Sync {
    /// Loads all persisted per-shard verification anchors.
    async fn load_all(&self) -> Result<HashMap<i16, ShardVerifyState>, DomainError>;

    /// Atomically persists updated shard anchors monotonically (never regresses `last_verified_id`).
    async fn save_batch(&self, states: &HashMap<i16, ShardVerifyState>) -> Result<(), DomainError>;
}

/// `PostgreSQL`-backed [`AuditVerifyCheckpointStore`].
#[derive(Clone)]
pub struct PgAuditVerifyCheckpointStore {
    db: DatabaseConnection,
}

impl PgAuditVerifyCheckpointStore {
    /// Creates a new `PostgreSQL` checkpoint store.
    pub const fn new(db: DatabaseConnection) -> Self {
        Self { db }
    }
}

#[async_trait]
impl AuditVerifyCheckpointStore for PgAuditVerifyCheckpointStore {
    async fn load_all(&self) -> Result<HashMap<i16, ShardVerifyState>, DomainError> {
        let rows = audit_verify_checkpoints::Entity::find()
            .all(&self.db)
            .await
            .map_err(|err| {
                DomainError::Infrastructure(format!("audit checkpoint load failed: {err}"))
            })?;

        let mut map = HashMap::with_capacity(rows.len());
        for row in rows {
            map.insert(
                row.shard_id,
                ShardVerifyState {
                    last_id: row.last_verified_id,
                    last_hash: row.last_verified_hash,
                },
            );
        }
        Ok(map)
    }

    async fn save_batch(&self, states: &HashMap<i16, ShardVerifyState>) -> Result<(), DomainError> {
        if states.is_empty() {
            return Ok(());
        }
        // Sort shard IDs ascending to guarantee deterministic row-lock ordering.
        let ordered: BTreeMap<i16, &ShardVerifyState> = states
            .iter()
            .map(|(&shard, state)| (shard, state))
            .collect();
        let now = Utc::now().fixed_offset();

        let tx = self.db.begin().await.map_err(|err| {
            DomainError::Infrastructure(format!("audit checkpoint tx begin failed: {err}"))
        })?;
        for (shard_id, state) in ordered {
            tx.execute_raw(Statement::from_sql_and_values(
                DbBackend::Postgres,
                UPSERT_CHECKPOINT_SQL,
                [
                    shard_id.into(),
                    state.last_id.into(),
                    state.last_hash.clone().into(),
                    now.into(),
                ],
            ))
            .await
            .map_err(|err| {
                DomainError::Infrastructure(format!("audit checkpoint upsert failed: {err}"))
            })?;
        }
        tx.commit().await.map_err(|err| {
            DomainError::Infrastructure(format!("audit checkpoint tx commit failed: {err}"))
        })?;
        Ok(())
    }
}

/// Thread-safe in-memory [`AuditVerifyCheckpointStore`] enforcing monotonic checkpoint updates.
#[derive(Debug, Default, Clone)]
pub struct InMemoryAuditVerifyCheckpointStore {
    inner: Arc<Mutex<HashMap<i16, ShardVerifyState>>>,
}

impl InMemoryAuditVerifyCheckpointStore {
    /// Creates an empty in-memory checkpoint store.
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl AuditVerifyCheckpointStore for InMemoryAuditVerifyCheckpointStore {
    async fn load_all(&self) -> Result<HashMap<i16, ShardVerifyState>, DomainError> {
        let guard = self.inner.lock().map_err(|err| {
            DomainError::Infrastructure(format!("audit checkpoint lock poisoned: {err}"))
        })?;
        Ok(guard.clone())
    }

    async fn save_batch(&self, states: &HashMap<i16, ShardVerifyState>) -> Result<(), DomainError> {
        if states.is_empty() {
            return Ok(());
        }
        let mut guard = self.inner.lock().map_err(|err| {
            DomainError::Infrastructure(format!("audit checkpoint lock poisoned: {err}"))
        })?;
        for (&shard_id, state) in states {
            let should_update = guard
                .get(&shard_id)
                .is_none_or(|existing| existing.last_id <= state.last_id);
            if should_update {
                guard.insert(shard_id, state.clone());
            }
        }
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn in_memory_checkpoint_store_persists_monotonically() {
        let store = InMemoryAuditVerifyCheckpointStore::new();
        let mut batch = HashMap::new();
        batch.insert(
            0,
            ShardVerifyState {
                last_id: 10,
                last_hash: "h10".to_owned(),
            },
        );
        store.save_batch(&batch).await.unwrap();

        // Older cursor must not regress persisted checkpoint.
        batch.insert(
            0,
            ShardVerifyState {
                last_id: 5,
                last_hash: "h5".to_owned(),
            },
        );
        store.save_batch(&batch).await.unwrap();
        let loaded = store.load_all().await.unwrap();
        assert_eq!(loaded.get(&0).map(|s| s.last_id), Some(10));
        assert_eq!(loaded.get(&0).map(|s| s.last_hash.as_str()), Some("h10"));
    }
}
