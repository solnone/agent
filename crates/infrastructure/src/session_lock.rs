//! Pluggable per-customer distributed locks serializing `session_router` and workflow dispatch.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

use async_trait::async_trait;
use domain::{CustomerSessionLock, DomainError, SessionLockGuard};
use sea_orm::{
    ConnectionTrait, DatabaseConnection, DatabaseTransaction, DbBackend, Statement,
    TransactionTrait,
};
use sha2::{Digest, Sha256};
use tokio::sync::OwnedMutexGuard;

use crate::config::{DEFAULT_SESSION_LOCK_TIMEOUT_MS, MIN_SESSION_LOCK_TIMEOUT_MS};

const IN_MEMORY_LOCK_PRUNE_THRESHOLD: usize = 1_024;

/// Derives a deterministic 64-bit `PostgreSQL` advisory lock key scoped to a customer's session routing.
pub fn compute_session_lock_key(customer_line_id: &str) -> i64 {
    let mut hasher = Sha256::new();
    hasher.update(b"session_route:");
    hasher.update(customer_line_id.as_bytes());
    let digest = hasher.finalize();
    let mut prefix = [0u8; 8];
    prefix.copy_from_slice(&digest[..8]);
    i64::from_be_bytes(prefix)
}

/// `PostgreSQL` transaction-scoped advisory lock preventing cross-replica `session_router` races.
#[derive(Clone)]
pub struct PgCustomerSessionLock {
    db: DatabaseConnection,
    lock_timeout_ms: u64,
}

impl PgCustomerSessionLock {
    /// Creates a new lock manager using the default 5-second `lock_timeout`.
    pub const fn new(db: DatabaseConnection) -> Self {
        Self {
            db,
            lock_timeout_ms: DEFAULT_SESSION_LOCK_TIMEOUT_MS,
        }
    }

    /// Overrides the per-acquisition `lock_timeout` in milliseconds (clamped to at least 100ms).
    #[must_use]
    pub fn with_lock_timeout_ms(mut self, lock_timeout_ms: u64) -> Self {
        self.lock_timeout_ms = lock_timeout_ms.max(MIN_SESSION_LOCK_TIMEOUT_MS);
        self
    }
}

struct PgSessionLockGuard {
    tx: DatabaseTransaction,
}

#[async_trait]
impl SessionLockGuard for PgSessionLockGuard {
    async fn release(self: Box<Self>) {
        let _ = self.tx.rollback().await;
    }
}

#[async_trait]
impl CustomerSessionLock for PgCustomerSessionLock {
    async fn acquire(
        &self,
        customer_line_id: &str,
    ) -> Result<Box<dyn SessionLockGuard>, DomainError> {
        let lock_key = compute_session_lock_key(customer_line_id);
        let tx = self.db.begin().await.map_err(|err| {
            DomainError::Infrastructure(format!("session lock tx begin failed: {err}"))
        })?;
        tx.execute_unprepared(&format!(
            "SET LOCAL lock_timeout = '{}ms'",
            self.lock_timeout_ms
        ))
        .await
        .map_err(|err| {
            DomainError::Infrastructure(format!("session lock timeout config failed: {err}"))
        })?;
        tx.execute_raw(Statement::from_sql_and_values(
            DbBackend::Postgres,
            "SELECT pg_advisory_xact_lock($1)",
            [lock_key.into()],
        ))
        .await
        .map_err(|err| {
            DomainError::Infrastructure(format!("session advisory lock acquire failed: {err}"))
        })?;
        Ok(Box::new(PgSessionLockGuard { tx }))
    }
}

/// Thread-safe in-memory [`CustomerSessionLock`] for single-process and contract tests.
#[derive(Debug, Default, Clone)]
pub struct InMemoryCustomerSessionLock {
    locks: Arc<Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>>,
}

impl InMemoryCustomerSessionLock {
    /// Creates an empty in-memory session lock table.
    pub fn new() -> Self {
        Self::default()
    }
}

struct InMemorySessionLockGuard {
    _guard: OwnedMutexGuard<()>,
}

#[async_trait]
impl SessionLockGuard for InMemorySessionLockGuard {
    async fn release(self: Box<Self>) {
        drop(self);
    }
}

#[async_trait]
impl CustomerSessionLock for InMemoryCustomerSessionLock {
    async fn acquire(
        &self,
        customer_line_id: &str,
    ) -> Result<Box<dyn SessionLockGuard>, DomainError> {
        let mutex = {
            let mut guard = self.locks.lock().map_err(|err| {
                DomainError::Infrastructure(format!("session lock map poisoned: {err}"))
            })?;
            if guard.len() >= IN_MEMORY_LOCK_PRUNE_THRESHOLD {
                guard.retain(|_, mutex| Arc::strong_count(mutex) > 1);
            }
            Arc::clone(
                guard
                    .entry(customer_line_id.to_owned())
                    .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))),
            )
        };
        let owned = mutex.lock_owned().await;
        Ok(Box::new(InMemorySessionLockGuard { _guard: owned }))
    }
}
