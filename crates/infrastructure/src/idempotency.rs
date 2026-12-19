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
            let tx = self.db.begin().await.map_err(|err| {
                DomainError::Infrastructure(format!("idempotency tx begin failed: {err}"))
            })?;

            let inserted = tx
                .query_one_raw(Statement::from_sql_and_values(
                    DbBackend::Postgres,
                    "INSERT INTO idempotency_keys \
                     (scope, idempotency_key, request_hash, status, response_status, response_body, expires_at) \
                     VALUES ($1, $2, $3, $4, NULL, NULL, $5) \
                     ON CONFLICT (scope, idempotency_key) DO NOTHING \
                     RETURNING scope",
                    [
                        scope.into(),
                        key.into(),
                        request_hash.into(),
                        IdempotencyStatus::InProgress.as_str().into(),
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
                return Ok(IdempotencyBeginResult::Acquired);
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
                    expires_at: Set(expires_at),
                };
                active.update(&tx).await.map_err(|err| {
                    DomainError::Infrastructure(format!("idempotency expired reset failed: {err}"))
                })?;
                tx.commit().await.map_err(|err| {
                    DomainError::Infrastructure(format!("idempotency commit failed: {err}"))
                })?;
                return Ok(IdempotencyBeginResult::Acquired);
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
        response_status: i16,
        response_body: Value,
        ttl_secs: i64,
    ) -> Result<(), DomainError> {
        let model = idempotency_keys::ActiveModel {
            scope: Set(scope.to_owned()),
            idempotency_key: Set(key.to_owned()),
            status: Set(IdempotencyStatus::Completed.as_str().to_owned()),
            response_status: Set(Some(response_status)),
            response_body: Set(Some(response_body)),
            expires_at: Set(expires_after(Utc::now(), ttl_secs)),
            ..Default::default()
        };

        idempotency_keys::Entity::update(model)
            .exec(&self.db)
            .await
            .map_err(|err| {
                DomainError::Infrastructure(format!("idempotency complete failed: {err}"))
            })?;
        Ok(())
    }

    async fn release(&self, scope: &str, key: &str) -> Result<(), DomainError> {
        idempotency_keys::Entity::delete_by_id((scope.to_owned(), key.to_owned()))
            .exec(&self.db)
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

        guard.insert(
            map_key,
            IdempotencyRecord {
                scope: scope.to_owned(),
                idempotency_key: key.to_owned(),
                request_hash: request_hash.to_owned(),
                status: IdempotencyStatus::InProgress,
                response_status: None,
                response_body: None,
                expires_at: now + Duration::seconds(lease_secs),
            },
        );
        Ok(IdempotencyBeginResult::Acquired)
    }

    async fn complete(
        &self,
        scope: &str,
        key: &str,
        response_status: i16,
        response_body: Value,
        ttl_secs: i64,
    ) -> Result<(), DomainError> {
        let mut guard = self.inner.lock().map_err(|err| {
            DomainError::Infrastructure(format!("idempotency mutex poisoned: {err}"))
        })?;
        if let Some(entry) = guard.get_mut(&(scope.to_owned(), key.to_owned())) {
            entry.status = IdempotencyStatus::Completed;
            entry.response_status = Some(response_status);
            entry.response_body = Some(response_body);
            entry.expires_at = Utc::now() + Duration::seconds(ttl_secs);
        }
        Ok(())
    }

    async fn release(&self, scope: &str, key: &str) -> Result<(), DomainError> {
        let mut guard = self.inner.lock().map_err(|err| {
            DomainError::Infrastructure(format!("idempotency mutex poisoned: {err}"))
        })?;
        guard.remove(&(scope.to_owned(), key.to_owned()));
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
        let max_remove = usize::try_from(batch_limit).unwrap_or(usize::MAX);
        let expired_keys: Vec<(String, String)> = guard
            .iter()
            .filter(|(_, entry)| entry.expires_at <= now)
            .take(max_remove)
            .map(|(k, _)| k.clone())
            .collect();
        let removed = expired_keys.len();
        for key in expired_keys {
            guard.remove(&key);
        }
        Ok(u64::try_from(removed).unwrap_or(u64::MAX))
    }
}
