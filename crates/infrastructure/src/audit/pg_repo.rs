//! `PostgreSQL`-backed append-only audit log repository using per-shard advisory locks.

use std::{collections::HashMap, str::FromStr};

use async_trait::async_trait;
use chrono::Utc;
use domain::{ActorType, AuditLogEntry, AuditLogRepository, DomainError, NewAuditLog};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, DatabaseConnection, DatabaseTransaction,
    DbBackend, EntityTrait, QueryFilter, QueryOrder, QuerySelect, Set, Statement, TransactionTrait,
};
use secrecy::SecretString;

use crate::entities::audit_logs;

use super::crypto::{
    GENESIS_HASH, MAX_AUDIT_CHAIN_SHARDS, compute_audit_shard_id, prepare_audit_entry,
};

const ADVISORY_LOCK_KEY: i64 = 8_472_910_421;

/// `PostgreSQL`-backed append-only audit log repository using per-shard advisory locks.
#[derive(Clone)]
pub struct PgAuditLogRepository {
    db: DatabaseConnection,
    shard_count: u16,
    hmac_key: Option<SecretString>,
}

impl PgAuditLogRepository {
    /// Creates a new repository using a single global chain (`shard_count = 1`).
    pub const fn new(db: DatabaseConnection) -> Self {
        Self {
            db,
            shard_count: 1,
            hmac_key: None,
        }
    }

    /// Creates a new repository distributing writes across `shard_count` independent chains (`1..=64`).
    pub fn with_shards(db: DatabaseConnection, shard_count: u16) -> Self {
        Self {
            db,
            shard_count: shard_count.clamp(1, MAX_AUDIT_CHAIN_SHARDS),
            hmac_key: None,
        }
    }

    /// Configures an optional HMAC-SHA256 key protecting the audit hash chain against DB rewrites.
    #[must_use]
    pub fn with_hmac_key(mut self, hmac_key: Option<SecretString>) -> Self {
        self.hmac_key = hmac_key;
        self
    }
}

pub(crate) async fn append_audit_in_tx(
    tx: &DatabaseTransaction,
    shard_count: u16,
    hmac_key: Option<&SecretString>,
    entry: NewAuditLog,
) -> Result<AuditLogEntry, DomainError> {
    let shard_id = compute_audit_shard_id(&entry.entity_type, &entry.entity_id, shard_count);
    let lock_key = ADVISORY_LOCK_KEY.saturating_add(i64::from(shard_id));

    tx.execute_raw(Statement::from_sql_and_values(
        DbBackend::Postgres,
        "SELECT pg_advisory_xact_lock($1)",
        [lock_key.into()],
    ))
    .await
    .map_err(|err| DomainError::Infrastructure(format!("audit advisory lock failed: {err}")))?;

    let prev_hash = audit_logs::Entity::find()
        .filter(audit_logs::Column::ShardId.eq(shard_id))
        .order_by_desc(audit_logs::Column::Id)
        .one(tx)
        .await
        .map_err(|err| DomainError::Infrastructure(format!("audit query failed: {err}")))?
        .map_or_else(|| GENESIS_HASH.to_owned(), |row| row.entry_hash);

    let (now_millis, redacted, entry_hash) =
        prepare_audit_entry(&prev_hash, &entry, shard_id, hmac_key)?;

    let active = audit_logs::ActiveModel {
        id: sea_orm::ActiveValue::NotSet,
        shard_id: Set(shard_id),
        trace_id: Set(entry.trace_id),
        workflow_id: Set(entry.workflow_id),
        entity_type: Set(entry.entity_type),
        entity_id: Set(entry.entity_id),
        actor_type: Set(entry.actor_type.as_str().to_owned()),
        actor_id: Set(entry.actor_id),
        action: Set(entry.action),
        payload_json: Set(redacted),
        prev_hash: Set(prev_hash),
        entry_hash: Set(entry_hash),
        created_at: Set(now_millis.fixed_offset()),
    };

    let inserted = active
        .insert(tx)
        .await
        .map_err(|err| DomainError::Infrastructure(format!("audit insert failed: {err}")))?;

    model_to_domain(inserted)
}

#[async_trait]
impl AuditLogRepository for PgAuditLogRepository {
    async fn append(&self, entry: NewAuditLog) -> Result<AuditLogEntry, DomainError> {
        let tx =
            self.db.begin().await.map_err(|err| {
                DomainError::Infrastructure(format!("audit tx begin failed: {err}"))
            })?;

        let record =
            append_audit_in_tx(&tx, self.shard_count, self.hmac_key.as_ref(), entry).await?;

        tx.commit()
            .await
            .map_err(|err| DomainError::Infrastructure(format!("audit commit failed: {err}")))?;

        Ok(record)
    }

    async fn list_by_entity(
        &self,
        entity_type: &str,
        entity_id: &str,
    ) -> Result<Vec<AuditLogEntry>, DomainError> {
        let rows = audit_logs::Entity::find()
            .filter(audit_logs::Column::EntityType.eq(entity_type))
            .filter(audit_logs::Column::EntityId.eq(entity_id))
            .order_by_asc(audit_logs::Column::Id)
            .all(&self.db)
            .await
            .map_err(|err| DomainError::Infrastructure(format!("audit list failed: {err}")))?;

        rows.into_iter().map(model_to_domain).collect()
    }

    async fn list_by_entity_after_id(
        &self,
        entity_type: &str,
        entity_id: &str,
        after_id: i64,
        limit: u64,
    ) -> Result<Vec<AuditLogEntry>, DomainError> {
        let rows = audit_logs::Entity::find()
            .filter(audit_logs::Column::EntityType.eq(entity_type))
            .filter(audit_logs::Column::EntityId.eq(entity_id))
            .filter(audit_logs::Column::Id.gt(after_id))
            .order_by_asc(audit_logs::Column::Id)
            .limit(limit.max(1))
            .all(&self.db)
            .await
            .map_err(|err| {
                DomainError::Infrastructure(format!("audit entity cursor list failed: {err}"))
            })?;

        rows.into_iter().map(model_to_domain).collect()
    }

    async fn list_all_ordered(&self, limit: u64) -> Result<Vec<AuditLogEntry>, DomainError> {
        let rows = audit_logs::Entity::find()
            .order_by_asc(audit_logs::Column::Id)
            .limit(limit)
            .all(&self.db)
            .await
            .map_err(|err| DomainError::Infrastructure(format!("audit list failed: {err}")))?;

        rows.into_iter().map(model_to_domain).collect()
    }

    async fn list_after_id(
        &self,
        after_id: i64,
        limit: u64,
    ) -> Result<Vec<AuditLogEntry>, DomainError> {
        let rows = audit_logs::Entity::find()
            .filter(audit_logs::Column::Id.gt(after_id))
            .order_by_asc(audit_logs::Column::Id)
            .limit(limit)
            .all(&self.db)
            .await
            .map_err(|err| {
                DomainError::Infrastructure(format!("audit cursor list failed: {err}"))
            })?;

        rows.into_iter().map(model_to_domain).collect()
    }

    async fn latest_hashes_up_to(
        &self,
        up_to_id: i64,
    ) -> Result<HashMap<i16, String>, DomainError> {
        if up_to_id <= 0 {
            return Ok(HashMap::new());
        }
        let max_shard = i32::from(MAX_AUDIT_CHAIN_SHARDS - 1);
        let rows = self
            .db
            .query_all_raw(Statement::from_sql_and_values(
                DbBackend::Postgres,
                "SELECT s.shard_id::smallint AS shard_id, latest.entry_hash \
                 FROM generate_series(0, $2) AS s(shard_id) \
                 CROSS JOIN LATERAL ( \
                     SELECT entry_hash \
                     FROM audit_logs \
                     WHERE shard_id = s.shard_id::smallint AND id <= $1 \
                     ORDER BY id DESC \
                     LIMIT 1 \
                 ) AS latest",
                [up_to_id.into(), max_shard.into()],
            ))
            .await
            .map_err(|err| {
                DomainError::Infrastructure(format!("audit shard anchor query failed: {err}"))
            })?;

        let mut anchors = HashMap::with_capacity(rows.len());
        for row in rows {
            let shard_id: i16 = row.try_get("", "shard_id").map_err(|err| {
                DomainError::Infrastructure(format!("audit anchor shard_id decode failed: {err}"))
            })?;
            let entry_hash: String = row.try_get("", "entry_hash").map_err(|err| {
                DomainError::Infrastructure(format!("audit anchor entry_hash decode failed: {err}"))
            })?;
            anchors.insert(shard_id, entry_hash);
        }
        Ok(anchors)
    }

    async fn distinct_shard_ids(&self) -> Result<Vec<i16>, DomainError> {
        let max_shard = i32::from(MAX_AUDIT_CHAIN_SHARDS - 1);
        let rows = self
            .db
            .query_all_raw(Statement::from_sql_and_values(
                DbBackend::Postgres,
                "SELECT s.shard_id::smallint AS shard_id \
                 FROM generate_series(0, $1) AS s(shard_id) \
                 WHERE EXISTS ( \
                     SELECT 1 FROM audit_logs WHERE shard_id = s.shard_id::smallint \
                 ) \
                 ORDER BY s.shard_id ASC",
                [max_shard.into()],
            ))
            .await
            .map_err(|err| {
                DomainError::Infrastructure(format!("audit distinct shards query failed: {err}"))
            })?;

        let mut shards = Vec::with_capacity(rows.len());
        for row in rows {
            let shard_id: i16 = row.try_get("", "shard_id").map_err(|err| {
                DomainError::Infrastructure(format!("audit shard_id decode failed: {err}"))
            })?;
            shards.push(shard_id);
        }
        Ok(shards)
    }

    async fn list_shard_after_id(
        &self,
        shard_id: i16,
        after_id: i64,
        limit: u64,
    ) -> Result<Vec<AuditLogEntry>, DomainError> {
        let rows = audit_logs::Entity::find()
            .filter(audit_logs::Column::ShardId.eq(shard_id))
            .filter(audit_logs::Column::Id.gt(after_id))
            .order_by_asc(audit_logs::Column::Id)
            .limit(limit.max(1))
            .all(&self.db)
            .await
            .map_err(|err| {
                DomainError::Infrastructure(format!("audit shard cursor list failed: {err}"))
            })?;

        rows.into_iter().map(model_to_domain).collect()
    }

    async fn list_by_actions(
        &self,
        actions: &[String],
        after_id: i64,
        before_id: Option<i64>,
        descending: bool,
        limit: u64,
    ) -> Result<Vec<AuditLogEntry>, DomainError> {
        if actions.is_empty() {
            return Ok(Vec::new());
        }
        let mut query = audit_logs::Entity::find()
            .filter(audit_logs::Column::Action.is_in(actions.iter().map(String::as_str)));
        if after_id > 0 {
            query = query.filter(audit_logs::Column::Id.gt(after_id));
        }
        if let Some(before) = before_id {
            query = query.filter(audit_logs::Column::Id.lt(before));
        }
        query = if descending {
            query.order_by_desc(audit_logs::Column::Id)
        } else {
            query.order_by_asc(audit_logs::Column::Id)
        };
        let rows = query
            .limit(limit.max(1))
            .all(&self.db)
            .await
            .map_err(|err| {
                DomainError::Infrastructure(format!("audit actions query failed: {err}"))
            })?;

        rows.into_iter().map(model_to_domain).collect()
    }
}

fn model_to_domain(m: audit_logs::Model) -> Result<AuditLogEntry, DomainError> {
    Ok(AuditLogEntry {
        id: m.id,
        shard_id: m.shard_id,
        trace_id: m.trace_id,
        workflow_id: m.workflow_id,
        entity_type: m.entity_type,
        entity_id: m.entity_id,
        actor_type: ActorType::from_str(&m.actor_type)?,
        actor_id: m.actor_id,
        action: m.action,
        payload_json: m.payload_json,
        prev_hash: m.prev_hash,
        entry_hash: m.entry_hash,
        created_at: m.created_at.with_timezone(&Utc),
    })
}
