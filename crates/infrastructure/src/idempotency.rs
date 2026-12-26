//! Multi-layer idempotency stores (`PostgreSQL`-backed and in-memory).

use std::{
    collections::HashMap,
    str::FromStr,
    sync::{Arc, Mutex},
};

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use domain::{
    DomainError, IdempotencyBeginResult, IdempotencyRecord, IdempotencyStatus, IdempotencyStore,
};
use sea_orm::{
    ActiveModelTrait, ConnectionTrait, DatabaseConnection, DbBackend, EntityTrait, QuerySelect,
    Set, Statement, TransactionTrait,
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::entities::idempotency_keys;

/// Computes lowercase hex SHA-256 fingerprint of raw bytes.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

fn expires_after(now: DateTime<Utc>, secs: i64) -> chrono::DateTime<chrono::FixedOffset> {
    (now + Duration::seconds(secs)).fixed_offset()
}

/// `PostgreSQL`-backed idempotency store supporting concurrency locking and cached response replay.
#[derive(Clone)]
pub struct PgIdempotencyStore {
    db: DatabaseConnection,
}

impl PgIdempotencyStore {
    /// Creates a new store backed by `PostgreSQL`.
    pub const fn new(db: DatabaseConnection) -> Self {
        Self { db }
    }
}

#[async_trait]
impl IdempotencyStore for PgIdempotencyStore {
    async fn begin(
        &self,
        scope: &str,
        key: &str,
        request_hash: &str,
        lease_secs: i64,
    ) -> Result<IdempotencyBeginResult, DomainError> {
        for _attempt in 0..2 {
            let now = Utc::now();
            let expires_at = expires_after(now, lease_secs);
            let lease_token = Uuid::now_v7();
            let tx = self.db.begin().await.map_err(|err| {
                DomainError::Infrastructure(format!("idempotency tx begin failed: {err}"))
            })?;

            let inserted = tx
                .query_one_raw(Statement::from_sql_and_values(
                    DbBackend::Postgres,
                    "INSERT INTO idempotency_keys \
                     (scope, idempotency_key, request_hash, status, response_status, response_body, lease_token, expires_at) \
                     VALUES ($1, $2, $3, $4, NULL, NULL, $5, $6) \
                     ON CONFLICT (scope, idempotency_key) DO NOTHING \
                     RETURNING scope",
                    [
                        scope.into(),
                        key.into(),
                        request_hash.into(),
                        IdempotencyStatus::InProgress.as_str().into(),
                        lease_token.into(),
                        expires_at.into(),
                    ],
                ))
                .await
                .map_err(|err| {
                    DomainError::Infrastructure(format!("idempotency insert failed: {err}"))
                })?;

            if inserted.is_some() {
                tx.commit().await.map_err(|err| {
                    DomainError::Infrastructure(format!("idempotency commit failed: {err}"))
                })?;
                return Ok(IdempotencyBeginResult::Acquired { lease_token });
            }

            let existing = idempotency_keys::Entity::find_by_id((scope.to_owned(), key.to_owned()))
                .lock_exclusive()
                .one(&tx)
                .await
                .map_err(|err| {
                    DomainError::Infrastructure(format!("idempotency lock lookup failed: {err}"))
                })?;

            let Some(row) = existing else {
                // Concurrently released between INSERT DO NOTHING and SELECT FOR UPDATE; retry once.
                let _ = tx.rollback().await;
                continue;
            };

            if row.expires_at.with_timezone(&Utc) <= now {
                let active = idempotency_keys::ActiveModel {
                    scope: Set(scope.to_owned()),
                    idempotency_key: Set(key.to_owned()),
                    request_hash: Set(request_hash.to_owned()),
                    status: Set(IdempotencyStatus::InProgress.as_str().to_owned()),
                    response_status: Set(None),
                    response_body: Set(None),
                    lease_token: Set(Some(lease_token)),
                    expires_at: Set(expires_at),
                };
                active.update(&tx).await.map_err(|err| {
                    DomainError::Infrastructure(format!("idempotency expired reset failed: {err}"))
                })?;
                tx.commit().await.map_err(|err| {
                    DomainError::Infrastructure(format!("idempotency commit failed: {err}"))
                })?;
                return Ok(IdempotencyBeginResult::Acquired { lease_token });
            }

            if row.request_hash != request_hash {
                let _ = tx.rollback().await;
                return Err(DomainError::IdempotencyPayloadMismatch {
                    scope: scope.to_owned(),
                    key: key.to_owned(),
                });
            }

            let status = match IdempotencyStatus::from_str(&row.status) {
                Ok(status) => status,
                Err(err) => {
                    let _ = tx.rollback().await;
                    return Err(err);
                }
            };
            let _ = tx.rollback().await;
            return match status {
                IdempotencyStatus::InProgress => Err(DomainError::IdempotencyInProgress {
                    scope: scope.to_owned(),
                    key: key.to_owned(),
                }),
                IdempotencyStatus::Completed => Ok(IdempotencyBeginResult::Replay {
                    response_status: row.response_status.unwrap_or(200),
                    response_body: row.response_body.unwrap_or(Value::Null),
                }),
            };
        }

        Err(DomainError::IdempotencyInProgress {
            scope: scope.to_owned(),
            key: key.to_owned(),
        })
    }

    async fn complete(
        &self,
        scope: &str,
        key: &str,
        lease_token: Uuid,
        response_status: i16,
        response_body: Value,
        ttl_secs: i64,
    ) -> Result<(), DomainError> {
        let expires_at = expires_after(Utc::now(), ttl_secs);
        self.db
            .execute_raw(Statement::from_sql_and_values(
                DbBackend::Postgres,
                "UPDATE idempotency_keys \
                 SET status = $3, response_status = $4, response_body = $5, expires_at = $6, lease_token = NULL \
                 WHERE scope = $1 AND idempotency_key = $2 AND status = $7 AND lease_token = $8",
                [
                    scope.into(),
                    key.into(),
                    IdempotencyStatus::Completed.as_str().into(),
                    response_status.into(),
                    response_body.into(),
                    expires_at.into(),
                    IdempotencyStatus::InProgress.as_str().into(),
                    lease_token.into(),
                ],
            ))
            .await
            .map_err(|err| {
                DomainError::Infrastructure(format!("idempotency complete failed: {err}"))
            })?;
        Ok(())
    }

    async fn release(&self, scope: &str, key: &str, lease_token: Uuid) -> Result<(), DomainError> {
        self.db
            .execute_raw(Statement::from_sql_and_values(
                DbBackend::Postgres,
                "DELETE FROM idempotency_keys \
                 WHERE scope = $1 AND idempotency_key = $2 AND status = $3 AND lease_token = $4",
                [
                    scope.into(),
                    key.into(),
                    IdempotencyStatus::InProgress.as_str().into(),
                    lease_token.into(),
                ],
            ))
            .await
            .map_err(|err| {
                DomainError::Infrastructure(format!("idempotency release failed: {err}"))
            })?;
        Ok(())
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
                "DELETE FROM idempotency_keys \
                 WHERE (scope, idempotency_key) IN ( \
                     SELECT scope, idempotency_key \
                     FROM idempotency_keys \
                     WHERE expires_at <= $1 \
                     ORDER BY expires_at ASC \
                     LIMIT $2 \
                 )",
                [now.fixed_offset().into(), limit.into()],
            ))
            .await
            .map_err(|err| {
                DomainError::Infrastructure(format!("idempotency purge failed: {err}"))
            })?;
        Ok(res.rows_affected())
    }
}

/// Thread-safe in-memory idempotency store implementing the exact `PgIdempotencyStore` contract.
#[derive(Debug, Default, Clone)]
pub struct InMemoryIdempotencyStore {
    inner: Arc<Mutex<HashMap<(String, String), IdempotencyRecord>>>,
}

impl InMemoryIdempotencyStore {
    /// Creates an empty in-memory store.
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl IdempotencyStore for InMemoryIdempotencyStore {
    async fn begin(
        &self,
        scope: &str,
        key: &str,
        request_hash: &str,
        lease_secs: i64,
    ) -> Result<IdempotencyBeginResult, DomainError> {
        let now = Utc::now();
        let mut guard = self.inner.lock().map_err(|err| {
            DomainError::Infrastructure(format!("idempotency mutex poisoned: {err}"))
        })?;
        if guard.len() >= 1024 {
            guard.retain(|_, entry| entry.expires_at > now);
        }
        let map_key = (scope.to_owned(), key.to_owned());

        if let Some(existing) = guard.get(&map_key)
            && existing.expires_at > now
        {
            if existing.request_hash != request_hash {
                return Err(DomainError::IdempotencyPayloadMismatch {
                    scope: scope.to_owned(),
                    key: key.to_owned(),
                });
            }
            return match existing.status {
                IdempotencyStatus::InProgress => Err(DomainError::IdempotencyInProgress {
                    scope: scope.to_owned(),
                    key: key.to_owned(),
                }),
                IdempotencyStatus::Completed => Ok(IdempotencyBeginResult::Replay {
                    response_status: existing.response_status.unwrap_or(200),
                    response_body: existing.response_body.clone().unwrap_or(Value::Null),
                }),
            };
        }

        let lease_token = Uuid::now_v7();
        guard.insert(
            map_key,
            IdempotencyRecord {
                scope: scope.to_owned(),
                idempotency_key: key.to_owned(),
                request_hash: request_hash.to_owned(),
                status: IdempotencyStatus::InProgress,
                response_status: None,
                response_body: None,
                lease_token: Some(lease_token),
                expires_at: now + Duration::seconds(lease_secs),
            },
        );
        Ok(IdempotencyBeginResult::Acquired { lease_token })
    }

    async fn complete(
        &self,
        scope: &str,
        key: &str,
        lease_token: Uuid,
        response_status: i16,
        response_body: Value,
        ttl_secs: i64,
    ) -> Result<(), DomainError> {
        let mut guard = self.inner.lock().map_err(|err| {
            DomainError::Infrastructure(format!("idempotency mutex poisoned: {err}"))
        })?;
        if let Some(entry) = guard.get_mut(&(scope.to_owned(), key.to_owned()))
            && entry.status == IdempotencyStatus::InProgress
            && entry.lease_token == Some(lease_token)
        {
            entry.status = IdempotencyStatus::Completed;
            entry.response_status = Some(response_status);
            entry.response_body = Some(response_body);
            entry.lease_token = None;
            entry.expires_at = Utc::now() + Duration::seconds(ttl_secs);
        }
        Ok(())
    }

    async fn release(&self, scope: &str, key: &str, lease_token: Uuid) -> Result<(), DomainError> {
        let mut guard = self.inner.lock().map_err(|err| {
            DomainError::Infrastructure(format!("idempotency mutex poisoned: {err}"))
        })?;
        let map_key = (scope.to_owned(), key.to_owned());
        if guard.get(&map_key).is_some_and(|entry| {
            entry.status == IdempotencyStatus::InProgress && entry.lease_token == Some(lease_token)
        }) {
            guard.remove(&map_key);
        }
        Ok(())
    }

    async fn purge_expired(
        &self,
        now: DateTime<Utc>,
        batch_limit: u64,
    ) -> Result<u64, DomainError> {
        let mut guard = self.inner.lock().map_err(|err| {
            DomainError::Infrastructure(format!("idempotency mutex poisoned: {err}"))
        })?;
        let max_remove = usize::try_from(batch_limit).unwrap_or(usize::MAX).max(1);
        let mut expired: Vec<((String, String), DateTime<Utc>)> = guard
            .iter()
            .filter(|(_, entry)| entry.expires_at <= now)
            .map(|(k, entry)| (k.clone(), entry.expires_at))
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

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use serde_json::json;

    #[tokio::test]
    async fn completed_idempotency_entry_is_fenced_from_late_release_or_overwrite() {
        let store = InMemoryIdempotencyStore::new();
        let IdempotencyBeginResult::Acquired { lease_token } =
            store.begin("scope", "k1", "hash-1", 60).await.unwrap()
        else {
            panic!("expected Acquired");
        };
        store
            .complete("scope", "k1", lease_token, 200, json!({"ok": true}), 300)
            .await
            .unwrap();

        // Late release and late complete must not mutate or remove the COMPLETED record.
        store.release("scope", "k1", lease_token).await.unwrap();
        store
            .complete("scope", "k1", lease_token, 500, json!({"bad": true}), 300)
            .await
            .unwrap();

        assert_eq!(
            store.begin("scope", "k1", "hash-1", 60).await.unwrap(),
            IdempotencyBeginResult::Replay {
                response_status: 200,
                response_body: json!({"ok": true}),
            }
        );
    }

    #[tokio::test]
    async fn expired_in_progress_lease_fences_stale_release_and_complete() {
        let store = InMemoryIdempotencyStore::new();
        let IdempotencyBeginResult::Acquired {
            lease_token: lease_a,
        } = store.begin("scope", "k-race", "hash-a", 0).await.unwrap()
        else {
            panic!("expected Acquired for A");
        };
        let IdempotencyBeginResult::Acquired {
            lease_token: lease_b,
        } = store.begin("scope", "k-race", "hash-b", 60).await.unwrap()
        else {
            panic!("expected Acquired for B");
        };
        assert_ne!(lease_a, lease_b);

        // Stale caller A attempting release or complete must not affect caller B's lease.
        store.release("scope", "k-race", lease_a).await.unwrap();
        store
            .complete("scope", "k-race", lease_a, 200, json!({"owner": "A"}), 300)
            .await
            .unwrap();
        assert!(matches!(
            store.begin("scope", "k-race", "hash-b", 60).await,
            Err(DomainError::IdempotencyInProgress { .. })
        ));

        // Caller B completes successfully with its own fencing token.
        store
            .complete("scope", "k-race", lease_b, 200, json!({"owner": "B"}), 300)
            .await
            .unwrap();
        assert_eq!(
            store.begin("scope", "k-race", "hash-b", 60).await.unwrap(),
            IdempotencyBeginResult::Replay {
                response_status: 200,
                response_body: json!({"owner": "B"}),
            }
        );
    }
}
