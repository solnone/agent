//! Distributed fixed-window rate-limit stores (`PostgreSQL`-backed and in-memory).

use std::{
    collections::{BTreeMap, HashMap},
    sync::{Arc, Mutex},
};

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use domain::{DomainError, RateLimitDecision, RateLimitStore};
use sea_orm::{
    ActiveModelTrait, ConnectionTrait, DatabaseConnection, DatabaseTransaction, DbBackend,
    EntityTrait, QuerySelect, Set, Statement, TransactionTrait,
};

use crate::entities::rate_limit_buckets;

const MAX_IN_MEMORY_BUCKETS: usize = 1_024;

/// `PostgreSQL`-backed shared rate-limit store for multi-replica API deployments.
#[derive(Clone)]
pub struct PgRateLimitStore {
    db: DatabaseConnection,
}

impl PgRateLimitStore {
    /// Creates a new store backed by `PostgreSQL`.
    pub const fn new(db: DatabaseConnection) -> Self {
        Self { db }
    }
}

#[async_trait]
impl RateLimitStore for PgRateLimitStore {
    async fn check_and_record_many(
        &self,
        buckets: &[(&str, u32)],
        window_secs: u64,
    ) -> Result<RateLimitDecision, DomainError> {
        let ordered = sort_and_dedup_buckets(buckets);
        if ordered.is_empty() {
            return Ok(RateLimitDecision::Allowed);
        }

        let now = Utc::now();
        let new_expires_at = window_expiry(now, window_secs);

        let tx = self.db.begin().await.map_err(|err| {
            DomainError::Infrastructure(format!("rate-limit tx begin failed: {err}"))
        })?;

        let mut locked_rows = Vec::with_capacity(ordered.len());
        for (&key, &limit) in &ordered {
            let row = lock_pg_bucket(&tx, key, new_expires_at).await?;
            locked_rows.push((row, limit));
        }

        // Check every locked bucket before incrementing any row.
        for (row, limit) in &locked_rows {
            let expires_at = row.window_expires_at.with_timezone(&Utc);
            let count = u32::try_from(row.attempt_count.max(0)).unwrap_or(u32::MAX);
            if expires_at > now && count >= *limit {
                let retry_after = retry_after_secs(expires_at, now);
                let _ = tx.rollback().await;
                return Ok(RateLimitDecision::Limited {
                    retry_after_secs: retry_after,
                });
            }
        }

        for (row, _) in locked_rows {
            let expires_at = row.window_expires_at.with_timezone(&Utc);
            let (next_count, next_expires) = if expires_at <= now || row.attempt_count <= 0 {
                (1_i32, new_expires_at.fixed_offset())
            } else {
                (row.attempt_count.saturating_add(1), row.window_expires_at)
            };
            let active = rate_limit_buckets::ActiveModel {
                bucket_key: Set(row.bucket_key),
                attempt_count: Set(next_count),
                window_expires_at: Set(next_expires),
            };
            active.update(&tx).await.map_err(|err| {
                DomainError::Infrastructure(format!("rate-limit update failed: {err}"))
            })?;
        }

        tx.commit().await.map_err(|err| {
            DomainError::Infrastructure(format!("rate-limit commit failed: {err}"))
        })?;

        Ok(RateLimitDecision::Allowed)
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
                "DELETE FROM rate_limit_buckets \
                 WHERE bucket_key IN ( \
                     SELECT bucket_key \
                     FROM rate_limit_buckets \
                     WHERE window_expires_at <= $1 \
                     ORDER BY window_expires_at ASC \
                     LIMIT $2 \
                 )",
                [now.fixed_offset().into(), limit.into()],
            ))
            .await
            .map_err(|err| {
                DomainError::Infrastructure(format!("rate-limit purge failed: {err}"))
            })?;
        Ok(res.rows_affected())
    }
}

#[derive(Debug, Clone, Copy)]
struct InMemoryBucket {
    attempt_count: u32,
    window_expires_at: DateTime<Utc>,
}

/// Thread-safe in-memory [`RateLimitStore`] matching `PgRateLimitStore` semantics.
#[derive(Debug, Default, Clone)]
pub struct InMemoryRateLimitStore {
    buckets: Arc<Mutex<HashMap<String, InMemoryBucket>>>,
}

impl InMemoryRateLimitStore {
    /// Creates an empty in-memory rate-limit store.
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl RateLimitStore for InMemoryRateLimitStore {
    async fn check_and_record_many(
        &self,
        buckets: &[(&str, u32)],
        window_secs: u64,
    ) -> Result<RateLimitDecision, DomainError> {
        let ordered = sort_and_dedup_buckets(buckets);
        if ordered.is_empty() {
            return Ok(RateLimitDecision::Allowed);
        }

        let now = Utc::now();
        let new_expires_at = window_expiry(now, window_secs);

        let mut guard = self.buckets.lock().map_err(|err| {
            DomainError::Infrastructure(format!("rate-limit mutex poisoned: {err}"))
        })?;
        if guard.len() >= MAX_IN_MEMORY_BUCKETS {
            guard.retain(|_, b| b.window_expires_at > now);
        }

        for (&key, &limit) in &ordered {
            if let Some(existing) = guard.get(key)
                && existing.window_expires_at > now
                && existing.attempt_count >= limit
            {
                let retry_after = retry_after_secs(existing.window_expires_at, now);
                return Ok(RateLimitDecision::Limited {
                    retry_after_secs: retry_after,
                });
            }
        }

        for (key, _) in ordered {
            let entry = guard.entry(key.to_owned()).or_insert(InMemoryBucket {
                attempt_count: 0,
                window_expires_at: now,
            });
            if entry.window_expires_at <= now {
                entry.attempt_count = 1;
                entry.window_expires_at = new_expires_at;
            } else {
                entry.attempt_count = entry.attempt_count.saturating_add(1);
            }
        }

        Ok(RateLimitDecision::Allowed)
    }

    async fn purge_expired(
        &self,
        now: DateTime<Utc>,
        batch_limit: u64,
    ) -> Result<u64, DomainError> {
        let mut guard = self.buckets.lock().map_err(|err| {
            DomainError::Infrastructure(format!("rate-limit mutex poisoned: {err}"))
        })?;
        let max_remove = usize::try_from(batch_limit).unwrap_or(usize::MAX).max(1);
        let mut expired: Vec<(String, DateTime<Utc>)> = guard
            .iter()
            .filter(|(_, b)| b.window_expires_at <= now)
            .map(|(k, b)| (k.clone(), b.window_expires_at))
            .collect();
        expired.sort_by_key(|(_, exp)| *exp);

        let mut removed = 0_u64;
        for (key, _) in expired.into_iter().take(max_remove) {
            if guard.remove(&key).is_some() {
                removed += 1;
            }
        }
        Ok(removed)
    }
}

fn window_expiry(now: DateTime<Utc>, window_secs: u64) -> DateTime<Utc> {
    let window_i64 = i64::try_from(window_secs.max(1)).unwrap_or(i64::MAX);
    now + Duration::seconds(window_i64)
}

fn retry_after_secs(expires_at: DateTime<Utc>, now: DateTime<Utc>) -> u64 {
    u64::try_from((expires_at - now).num_seconds().max(1)).unwrap_or(1)
}

async fn lock_pg_bucket(
    tx: &DatabaseTransaction,
    key: &str,
    seed_expires_at: DateTime<Utc>,
) -> Result<rate_limit_buckets::Model, DomainError> {
    for _ in 0..2 {
        tx.execute_raw(Statement::from_sql_and_values(
            DbBackend::Postgres,
            "INSERT INTO rate_limit_buckets (bucket_key, attempt_count, window_expires_at) \
             VALUES ($1, 0, $2) \
             ON CONFLICT (bucket_key) DO NOTHING",
            [key.into(), seed_expires_at.fixed_offset().into()],
        ))
        .await
        .map_err(|err| DomainError::Infrastructure(format!("rate-limit insert failed: {err}")))?;

        if let Some(row) = rate_limit_buckets::Entity::find_by_id(key.to_owned())
            .lock_exclusive()
            .one(tx)
            .await
            .map_err(|err| {
                DomainError::Infrastructure(format!("rate-limit lock query failed: {err}"))
            })?
        {
            return Ok(row);
        }
        // Retry once if a concurrent purge_expired removed a pre-existing expired row
        // between ON CONFLICT DO NOTHING and SELECT ... FOR UPDATE.
    }

    Err(DomainError::Infrastructure(format!(
        "rate-limit bucket '{key}' disappeared"
    )))
}

fn sort_and_dedup_buckets<'a>(buckets: &[(&'a str, u32)]) -> BTreeMap<&'a str, u32> {
    let mut map = BTreeMap::new();
    for &(key, limit) in buckets {
        let effective = limit.max(1);
        map.entry(key)
            .and_modify(|existing: &mut u32| *existing = (*existing).min(effective))
            .or_insert(effective);
    }
    map
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sort_and_dedup_buckets_takes_strictest_limit_and_clamps_zero() {
        let ordered = sort_and_dedup_buckets(&[("b", 5), ("a", 0), ("b", 2), ("a", 10)]);
        let pairs: Vec<(&str, u32)> = ordered.into_iter().collect();
        assert_eq!(pairs, vec![("a", 1), ("b", 2)]);
    }

    #[test]
    fn retry_after_secs_returns_at_least_one() {
        let now = Utc::now();
        assert_eq!(retry_after_secs(now - Duration::seconds(10), now), 1);
        assert_eq!(retry_after_secs(now, now), 1);
        assert_eq!(retry_after_secs(now + Duration::seconds(42), now), 42);
    }

    #[tokio::test]
    async fn in_memory_store_checks_atomically_and_purges_expired_with_limit() {
        let store = InMemoryRateLimitStore::new();
        assert_eq!(
            store
                .check_and_record_many(&[("pair", 1), ("ip", 3)], 60)
                .await
                .unwrap(),
            RateLimitDecision::Allowed
        );
        assert!(matches!(
            store
                .check_and_record_many(&[("pair", 1), ("ip", 3)], 60)
                .await
                .unwrap(),
            RateLimitDecision::Limited { retry_after_secs } if retry_after_secs >= 1
        ));

        // Sibling bucket "ip" must not have been incremented by the rejected request.
        assert_eq!(
            store.check_and_record_many(&[("ip", 2)], 60).await.unwrap(),
            RateLimitDecision::Allowed
        );

        let now = Utc::now();
        let expired_time = now - Duration::seconds(5);
        let active_time = now + Duration::seconds(60);
        {
            let mut guard = store.buckets.lock().unwrap();
            guard.clear();
            guard.insert(
                "exp-1".to_owned(),
                InMemoryBucket {
                    attempt_count: 1,
                    window_expires_at: expired_time,
                },
            );
            guard.insert(
                "exp-2".to_owned(),
                InMemoryBucket {
                    attempt_count: 1,
                    window_expires_at: expired_time + Duration::seconds(1),
                },
            );
            guard.insert(
                "active".to_owned(),
                InMemoryBucket {
                    attempt_count: 1,
                    window_expires_at: active_time,
                },
            );
        }

        assert_eq!(store.purge_expired(now, 1).await.unwrap(), 1);
        assert_eq!(store.purge_expired(now, 10).await.unwrap(), 1);
        assert_eq!(store.purge_expired(now, 10).await.unwrap(), 0);
        assert!(store.buckets.lock().unwrap().contains_key("active"));
    }
}
