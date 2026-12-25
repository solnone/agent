//! Non-blocking transaction-scoped advisory leader locks deduplicating background daemons
//! across multi-replica `refund-api` and `refund-worker` deployments.

use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use async_trait::async_trait;
use domain::DomainError;
use sea_orm::{
    ConnectionTrait, DatabaseConnection, DatabaseTransaction, DbBackend, Statement,
    TransactionTrait,
};

/// Advisory lock key serializing periodic `AuditChainMonitor` sweeps across worker replicas.
pub const AUDIT_MONITOR_LEADER_LOCK_KEY: i64 = 7_319_482_105;

/// Advisory lock key serializing periodic `refund-api` background GC cycles across API replicas.
pub const BACKGROUND_GC_LEADER_LOCK_KEY: i64 = 7_319_482_106;

/// Active leadership lease released explicitly or automatically on transaction drop.
#[async_trait]
pub trait LeaderLease: Send + Sync {
    /// Releases the underlying leadership lock cleanly.
    async fn release(self: Box<Self>);
}

/// Non-blocking distributed leader lock ensuring at most one replica executes a maintenance tick.
#[async_trait]
pub trait BackgroundLeaderLock: Send + Sync {
    /// Attempts to acquire leadership without blocking.
    /// Returns `Ok(None)` when another replica currently holds the lock.
    async fn try_acquire(&self) -> Result<Option<Box<dyn LeaderLease>>, DomainError>;
}

/// `PostgreSQL` transaction-scoped `pg_try_advisory_xact_lock` implementation.
///
/// Using a transaction-scoped lock guarantees crashed or disconnected holders automatically
/// release leadership when the pool drops the transaction.
#[derive(Clone)]
pub struct PgAdvisoryLeaderLock {
    db: DatabaseConnection,
    lock_key: i64,
}

impl PgAdvisoryLeaderLock {
    /// Creates a new non-blocking leader lock scoped to `lock_key`.
    pub const fn new(db: DatabaseConnection, lock_key: i64) -> Self {
        Self { db, lock_key }
    }
}

struct PgLeaderLease {
    tx: DatabaseTransaction,
}

#[async_trait]
impl LeaderLease for PgLeaderLease {
    async fn release(self: Box<Self>) {
        let _ = self.tx.rollback().await;
    }
}

#[async_trait]
impl BackgroundLeaderLock for PgAdvisoryLeaderLock {
    async fn try_acquire(&self) -> Result<Option<Box<dyn LeaderLease>>, DomainError> {
        let tx = self.db.begin().await.map_err(|err| {
            DomainError::Infrastructure(format!("leader lock tx begin failed: {err}"))
        })?;
        let row = tx
            .query_one_raw(Statement::from_sql_and_values(
                DbBackend::Postgres,
                "SELECT pg_try_advisory_xact_lock($1) AS acquired",
                [self.lock_key.into()],
            ))
            .await
            .map_err(|err| DomainError::Infrastructure(format!("leader lock query failed: {err}")))?
            .ok_or_else(|| {
                DomainError::Infrastructure("leader lock query returned no row".to_owned())
            })?;
        let acquired: bool = row.try_get("", "acquired").map_err(|err| {
            DomainError::Infrastructure(format!("leader lock decode failed: {err}"))
        })?;
        if acquired {
            Ok(Some(Box::new(PgLeaderLease { tx })))
        } else {
            let _ = tx.rollback().await;
            Ok(None)
        }
    }
}

/// Thread-safe in-memory [`BackgroundLeaderLock`] for unit and contract tests.
#[derive(Debug, Default, Clone)]
pub struct InMemoryLeaderLock {
    held: Arc<AtomicBool>,
}

impl InMemoryLeaderLock {
    /// Creates an initially unlocked in-memory leader lock.
    pub fn new() -> Self {
        Self::default()
    }
}

struct InMemoryLeaderLease {
    held: Arc<AtomicBool>,
}

impl Drop for InMemoryLeaderLease {
    fn drop(&mut self) {
        self.held.store(false, Ordering::Release);
    }
}

#[async_trait]
impl LeaderLease for InMemoryLeaderLease {
    async fn release(self: Box<Self>) {
        drop(self);
    }
}

#[async_trait]
impl BackgroundLeaderLock for InMemoryLeaderLock {
    async fn try_acquire(&self) -> Result<Option<Box<dyn LeaderLease>>, DomainError> {
        if self
            .held
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
        {
            Ok(Some(Box::new(InMemoryLeaderLease {
                held: Arc::clone(&self.held),
            })))
        } else {
            Ok(None)
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn in_memory_leader_lock_is_exclusive_non_blocking_and_drop_safe() {
        let lock = InMemoryLeaderLock::new();
        let lease = lock.try_acquire().await.unwrap().expect("first acquire");
        assert!(lock.try_acquire().await.unwrap().is_none());

        lease.release().await;
        let dropped_lease = lock.try_acquire().await.unwrap().expect("second acquire");
        assert!(lock.try_acquire().await.unwrap().is_none());

        drop(dropped_lease);
        assert!(lock.try_acquire().await.unwrap().is_some());
    }
}
