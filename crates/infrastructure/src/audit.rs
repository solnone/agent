//! Tamper-evident, PII-redacted, hash-chained audit log writer and verifier.

use std::str::FromStr;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use domain::{ActorType, AuditLogEntry, AuditLogRepository, DomainError, NewAuditLog};
use sea_orm::{
    ActiveModelTrait, ConnectionTrait, DatabaseConnection, DbBackend, EntityTrait, QueryOrder,
    QuerySelect, Set, Statement, TransactionTrait,
};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::entities::audit_logs;

/// Fixed 64-zero hex genesis hash anchoring the first entry in the audit chain.
pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

const ADVISORY_LOCK_KEY: i64 = 8_472_910_421;

const SENSITIVE_FIELD_MARKERS: [&str; 10] = [
    "password",
    "secret",
    "token",
    "authorization",
    "card",
    "cvv",
    "phone",
    "mobile",
    "email",
    "address",
];

/// Recursively masks sensitive PII and secret fields inside JSON audit payloads.
pub fn redact_pii(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut out = Map::with_capacity(map.len());
            for (k, v) in map {
                let lower = k.to_ascii_lowercase();
                if SENSITIVE_FIELD_MARKERS
                    .iter()
                    .any(|marker| lower.contains(marker))
                {
                    out.insert(k.clone(), Value::String("[REDACTED]".to_owned()));
                } else {
                    out.insert(k.clone(), redact_pii(v));
                }
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(redact_pii).collect()),
        other => other.clone(),
    }
}

/// Computes the deterministic SHA-256 hash linking an audit record to `prev_hash`.
#[allow(clippy::too_many_arguments)]
pub fn compute_entry_hash(
    prev_hash: &str,
    trace_id: &str,
    workflow_id: Option<&str>,
    entity_type: &str,
    entity_id: &str,
    actor_type: ActorType,
    actor_id: &str,
    action: &str,
    payload_json: &Value,
    created_at: DateTime<Utc>,
) -> Result<String, DomainError> {
    let canonical_payload = serde_json::to_string(payload_json).map_err(|err| {
        DomainError::Infrastructure(format!("failed to serialize audit payload: {err}"))
    })?;

    let mut hasher = Sha256::new();
    for part in [
        prev_hash,
        trace_id,
        workflow_id.unwrap_or(""),
        entity_type,
        entity_id,
        actor_type.as_str(),
        actor_id,
        action,
        &canonical_payload,
        &created_at.timestamp_millis().to_string(),
    ] {
        hasher.update(part.as_bytes());
        hasher.update([0x1f]);
    }

    Ok(hex::encode(hasher.finalize()))
}

/// Verifies the full cryptographic continuity of an ordered slice of audit entries.
pub fn verify_audit_chain(entries: &[AuditLogEntry]) -> Result<(), DomainError> {
    let mut expected_prev = GENESIS_HASH;
    for entry in entries {
        if entry.prev_hash != expected_prev {
            return Err(DomainError::TamperDetected {
                audit_id: entry.id,
                reason: format!(
                    "prev_hash mismatch: expected {expected_prev}, got {}",
                    entry.prev_hash
                ),
            });
        }

        let recomputed = compute_entry_hash(
            &entry.prev_hash,
            &entry.trace_id,
            entry.workflow_id.as_deref(),
            &entry.entity_type,
            &entry.entity_id,
            entry.actor_type,
            &entry.actor_id,
            &entry.action,
            &entry.payload_json,
            entry.created_at,
        )?;

        if entry.entry_hash != recomputed {
            return Err(DomainError::TamperDetected {
                audit_id: entry.id,
                reason: "entry_hash mismatch: payload or metadata tampered".to_owned(),
            });
        }

        expected_prev = &entry.entry_hash;
    }
    Ok(())
}

/// `PostgreSQL`-backed append-only audit log repository using advisory locks to prevent chain forks.
#[derive(Clone)]
pub struct PgAuditLogRepository {
    db: DatabaseConnection,
}

impl PgAuditLogRepository {
    /// Creates a new repository backed by the given `DatabaseConnection`.
    pub const fn new(db: DatabaseConnection) -> Self {
        Self { db }
    }
}

#[async_trait]
impl AuditLogRepository for PgAuditLogRepository {
    async fn append(&self, entry: NewAuditLog) -> Result<AuditLogEntry, DomainError> {
        let tx =
            self.db.begin().await.map_err(|err| {
                DomainError::Infrastructure(format!("audit tx begin failed: {err}"))
            })?;

        tx.execute_raw(Statement::from_sql_and_values(
            DbBackend::Postgres,
            "SELECT pg_advisory_xact_lock($1)",
            [ADVISORY_LOCK_KEY.into()],
        ))
        .await
        .map_err(|err| DomainError::Infrastructure(format!("audit advisory lock failed: {err}")))?;

        let prev_hash = audit_logs::Entity::find()
            .order_by_desc(audit_logs::Column::Id)
            .limit(1)
            .one(&tx)
            .await
            .map_err(|err| DomainError::Infrastructure(format!("audit query failed: {err}")))?
            .map_or_else(|| GENESIS_HASH.to_owned(), |row| row.entry_hash);

        let now = Utc::now();
        // Normalize timestamp to millisecond precision so DB round-trip matches hash calculation.
        let now_millis = DateTime::from_timestamp_millis(now.timestamp_millis())
            .ok_or_else(|| DomainError::Infrastructure("invalid audit timestamp".to_owned()))?;
        let redacted = redact_pii(&entry.payload_json);
        let entry_hash = compute_entry_hash(
            &prev_hash,
            &entry.trace_id,
            entry.workflow_id.as_deref(),
            &entry.entity_type,
            &entry.entity_id,
            entry.actor_type,
            &entry.actor_id,
            &entry.action,
            &redacted,
            now_millis,
        )?;

        let active = audit_logs::ActiveModel {
            id: sea_orm::ActiveValue::NotSet,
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
            .insert(&tx)
            .await
            .map_err(|err| DomainError::Infrastructure(format!("audit insert failed: {err}")))?;

        tx.commit()
            .await
            .map_err(|err| DomainError::Infrastructure(format!("audit commit failed: {err}")))?;

        model_to_domain(inserted)
    }

    async fn list_by_entity(
        &self,
        entity_type: &str,
        entity_id: &str,
    ) -> Result<Vec<AuditLogEntry>, DomainError> {
        use sea_orm::ColumnTrait;
        use sea_orm::QueryFilter;

        let rows = audit_logs::Entity::find()
            .filter(audit_logs::Column::EntityType.eq(entity_type))
            .filter(audit_logs::Column::EntityId.eq(entity_id))
            .order_by_asc(audit_logs::Column::Id)
            .all(&self.db)
            .await
            .map_err(|err| DomainError::Infrastructure(format!("audit list failed: {err}")))?;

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
}

fn model_to_domain(m: audit_logs::Model) -> Result<AuditLogEntry, DomainError> {
    Ok(AuditLogEntry {
        id: m.id,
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
