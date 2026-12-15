//! Multi-layer idempotency stores (`PostgreSQL`-backed and in-memory).

use std::{
    collections::HashMap,
    str::FromStr,
    sync::{Arc, Mutex},
};

use async_trait::async_trait;
use chrono::{Duration, Utc};
use domain::{
    DomainError, IdempotencyBeginResult, IdempotencyRecord, IdempotencyStatus, IdempotencyStore,
};
use sea_orm::{ActiveModelTrait, DatabaseConnection, EntityTrait, Set, TransactionTrait};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::entities::idempotency_keys;

/// Computes lowercase hex SHA-256 fingerprint of raw bytes.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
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
        ttl_secs: i64,
    ) -> Result<IdempotencyBeginResult, DomainError> {
        let now = Utc::now();
        let expires_at = now + Duration::seconds(ttl_secs);
        let tx = self.db.begin().await.map_err(|err| {
            DomainError::Infrastructure(format!("idempotency tx begin failed: {err}"))
        })?;

        let existing = idempotency_keys::Entity::find_by_id((scope.to_owned(), key.to_owned()))
            .one(&tx)
            .await
            .map_err(|err| {
                DomainError::Infrastructure(format!("idempotency lookup failed: {err}"))
            })?;

        if let Some(row) = existing {
            let row_expires = row.expires_at.with_timezone(&Utc);
            if row_expires <= now {
                idempotency_keys::Entity::delete_by_id((scope.to_owned(), key.to_owned()))
                    .exec(&tx)
                    .await
                    .map_err(|err| {
                        DomainError::Infrastructure(format!("idempotency cleanup failed: {err}"))
                    })?;
            } else if row.request_hash != request_hash {
                return Err(DomainError::IdempotencyPayloadMismatch {
                    scope: scope.to_owned(),
                    key: key.to_owned(),
                });
            } else {
                let status = IdempotencyStatus::from_str(&row.status)?;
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
        }

        let active = idempotency_keys::ActiveModel {
            scope: Set(scope.to_owned()),
            idempotency_key: Set(key.to_owned()),
            request_hash: Set(request_hash.to_owned()),
            status: Set(IdempotencyStatus::InProgress.as_str().to_owned()),
            response_status: Set(None),
            response_body: Set(None),
            expires_at: Set(expires_at.fixed_offset()),
        };

        if let Err(err) = active.insert(&tx).await {
            return Err(DomainError::IdempotencyInProgress {
                scope: scope.to_owned(),
                key: format!("{key} ({err})"),
            });
        }

        tx.commit().await.map_err(|err| {
            DomainError::Infrastructure(format!("idempotency commit failed: {err}"))
        })?;

        Ok(IdempotencyBeginResult::Acquired)
    }

    async fn complete(
        &self,
        scope: &str,
        key: &str,
        response_status: i16,
        response_body: Value,
    ) -> Result<(), DomainError> {
        let model = idempotency_keys::ActiveModel {
            scope: Set(scope.to_owned()),
            idempotency_key: Set(key.to_owned()),
            status: Set(IdempotencyStatus::Completed.as_str().to_owned()),
            response_status: Set(Some(response_status)),
            response_body: Set(Some(response_body)),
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
        ttl_secs: i64,
    ) -> Result<IdempotencyBeginResult, DomainError> {
        let now = Utc::now();
        let mut guard = self.inner.lock().map_err(|err| {
            DomainError::Infrastructure(format!("idempotency mutex poisoned: {err}"))
        })?;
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
                expires_at: now + Duration::seconds(ttl_secs),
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
    ) -> Result<(), DomainError> {
        let mut guard = self.inner.lock().map_err(|err| {
            DomainError::Infrastructure(format!("idempotency mutex poisoned: {err}"))
        })?;
        if let Some(entry) = guard.get_mut(&(scope.to_owned(), key.to_owned())) {
            entry.status = IdempotencyStatus::Completed;
            entry.response_status = Some(response_status);
            entry.response_body = Some(response_body);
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
}
