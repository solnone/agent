//! JWT revocation stores (`PostgreSQL`-backed and in-memory) supporting logout and incident response.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use domain::{DomainError, TokenRevocationStore};
use sea_orm::{ConnectionTrait, DatabaseConnection, DbBackend, EntityTrait, Statement};
use uuid::Uuid;

use crate::entities::revoked_tokens;

const IN_MEMORY_PRUNE_THRESHOLD: usize = 1_024;

/// `PostgreSQL`-backed JWT revocation store shared across all API replicas.
#[derive(Clone)]
pub struct PgTokenRevocationStore {
    db: DatabaseConnection,
}

impl PgTokenRevocationStore {
    /// Creates a new revocation store backed by `PostgreSQL`.
    pub const fn new(db: DatabaseConnection) -> Self {
        Self { db }
    }
}

#[async_trait]
impl TokenRevocationStore for PgTokenRevocationStore {
    async fn revoke(&self, jti: Uuid, expires_at: DateTime<Utc>) -> Result<(), DomainError> {
        self.db
            .execute_raw(Statement::from_sql_and_values(
                DbBackend::Postgres,
                "INSERT INTO revoked_tokens (jti, expires_at) \
                 VALUES ($1, $2) \
                 ON CONFLICT (jti) DO UPDATE \
                 SET expires_at = GREATEST(revoked_tokens.expires_at, EXCLUDED.expires_at)",
                [jti.into(), expires_at.fixed_offset().into()],
            ))
            .await
            .map_err(|err| {
                DomainError::Infrastructure(format!("token revocation insert failed: {err}"))
            })?;
        Ok(())
    }

    async fn is_revoked(&self, jti: Uuid) -> Result<bool, DomainError> {
        let row = revoked_tokens::Entity::find_by_id(jti)
            .one(&self.db)
            .await
            .map_err(|err| {
                DomainError::Infrastructure(format!("token revocation lookup failed: {err}"))
            })?;
        Ok(row.is_some_and(|record| record.expires_at.with_timezone(&Utc) > Utc::now()))
    }

    async fn purge_expired(
        &self,
        now: DateTime<Utc>,
        batch_limit: u64,
    ) -> Result<u64, DomainError> {
        let limit = i64::try_from(batch_limit).unwrap_or(i64::MAX).max(1);
        let res = self
            .db
            .execute_raw(Statement::from_sql_and_values(
                DbBackend::Postgres,
                "DELETE FROM revoked_tokens \
                 WHERE jti IN ( \
                     SELECT jti FROM revoked_tokens \
                     WHERE expires_at <= $1 \
                     ORDER BY expires_at ASC \
                     LIMIT $2 \
                 )",
                [now.fixed_offset().into(), limit.into()],
            ))
            .await
            .map_err(|err| {
                DomainError::Infrastructure(format!("token revocation purge failed: {err}"))
            })?;
        Ok(res.rows_affected())
    }
}

/// Thread-safe in-memory [`TokenRevocationStore`] matching `PgTokenRevocationStore` semantics.
#[derive(Debug, Default, Clone)]
pub struct InMemoryTokenRevocationStore {
    entries: Arc<Mutex<HashMap<Uuid, DateTime<Utc>>>>,
}

impl InMemoryTokenRevocationStore {
    /// Creates an empty in-memory revocation store.
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl TokenRevocationStore for InMemoryTokenRevocationStore {
    async fn revoke(&self, jti: Uuid, expires_at: DateTime<Utc>) -> Result<(), DomainError> {
        let now = Utc::now();
        let mut guard = self.entries.lock().map_err(|err| {
            DomainError::Infrastructure(format!("token revocation lock poisoned: {err}"))
        })?;
        if guard.len() >= IN_MEMORY_PRUNE_THRESHOLD {
            guard.retain(|_, exp| *exp > now);
        }
        guard
            .entry(jti)
            .and_modify(|existing| {
                if expires_at > *existing {
                    *existing = expires_at;
                }
            })
            .or_insert(expires_at);
        Ok(())
    }

    async fn is_revoked(&self, jti: Uuid) -> Result<bool, DomainError> {
        let now = Utc::now();
        let guard = self.entries.lock().map_err(|err| {
            DomainError::Infrastructure(format!("token revocation lock poisoned: {err}"))
        })?;
        Ok(guard.get(&jti).is_some_and(|exp| *exp > now))
    }

    async fn purge_expired(
        &self,
        now: DateTime<Utc>,
        batch_limit: u64,
    ) -> Result<u64, DomainError> {
        let mut guard = self.entries.lock().map_err(|err| {
            DomainError::Infrastructure(format!("token revocation lock poisoned: {err}"))
        })?;
        let max_remove = usize::try_from(batch_limit).unwrap_or(usize::MAX).max(1);
        let mut expired: Vec<(Uuid, DateTime<Utc>)> = guard
            .iter()
            .filter(|(_, exp)| **exp <= now)
            .map(|(jti, exp)| (*jti, *exp))
            .collect();
        expired.sort_by_key(|(_, exp)| *exp);
        let mut removed = 0_u64;
        for (jti, _) in expired.into_iter().take(max_remove) {
            if guard.remove(&jti).is_some() {
                removed += 1;
            }
        }
        Ok(removed)
    }
}

#[cfg(test)]
mod tests {
    use chrono::Duration;

    use super::*;

    #[tokio::test]
    async fn in_memory_revocation_store_revokes_expires_and_purges_bounded() {
        let store = InMemoryTokenRevocationStore::new();
        let now = Utc::now();
        let active_jti = Uuid::now_v7();
        let expired_jti_1 = Uuid::now_v7();
        let expired_jti_2 = Uuid::now_v7();

        assert!(!store.is_revoked(active_jti).await.unwrap());
        store
            .revoke(active_jti, now + Duration::minutes(10))
            .await
            .unwrap();
        store
            .revoke(expired_jti_1, now - Duration::seconds(5))
            .await
            .unwrap();
        store
            .revoke(expired_jti_2, now - Duration::seconds(1))
            .await
            .unwrap();

        assert!(store.is_revoked(active_jti).await.unwrap());
        assert!(!store.is_revoked(expired_jti_1).await.unwrap());

        let purged_one = store.purge_expired(now, 1).await.unwrap();
        assert_eq!(purged_one, 1);
        let purged_rest = store.purge_expired(now, 10).await.unwrap();
        assert_eq!(purged_rest, 1);
        assert!(store.is_revoked(active_jti).await.unwrap());
    }
}
