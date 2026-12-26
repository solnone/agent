//! Tamper-evident, PII-redacted, hash-chained audit log writer and verifier.

use std::{
    collections::{BTreeMap, HashMap},
    fmt::Write as _,
    str::FromStr,
};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use domain::{ActorType, AuditLogEntry, AuditLogRepository, DomainError, NewAuditLog};
use hmac::{Hmac, Mac};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, DatabaseConnection, DatabaseTransaction,
    DbBackend, EntityTrait, QueryFilter, QueryOrder, QuerySelect, Set, Statement, TransactionTrait,
};
use secrecy::{ExposeSecret, SecretString};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::entities::audit_logs;

/// Fixed 64-zero hex genesis hash anchoring the first entry in each audit chain shard.
pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Maximum supported number of independent hash-chain shards.
pub const MAX_AUDIT_CHAIN_SHARDS: u16 = 64;

/// Minimum required length (in bytes) for `AUDIT_HMAC_KEY` when configured.
pub const MIN_AUDIT_HMAC_KEY_LEN: usize = 32;

enum AuditHasher {
    Sha256(Sha256),
    HmacSha256(Box<Hmac<Sha256>>),
}

impl AuditHasher {
    fn new(hmac_key: Option<&SecretString>) -> Result<Self, DomainError> {
        match hmac_key {
            Some(key) => {
                let mac = Hmac::<Sha256>::new_from_slice(key.expose_secret().as_bytes()).map_err(
                    |err| DomainError::Infrastructure(format!("invalid audit HMAC key: {err}")),
                )?;
                Ok(Self::HmacSha256(Box::new(mac)))
            }
            None => Ok(Self::Sha256(Sha256::new())),
        }
    }

    fn update(&mut self, data: &[u8]) {
        match self {
            Self::Sha256(h) => h.update(data),
            Self::HmacSha256(m) => m.update(data),
        }
    }

    fn finalize_hex(self) -> String {
        match self {
            Self::Sha256(h) => hex::encode(h.finalize()),
            Self::HmacSha256(m) => hex::encode(m.finalize().into_bytes()),
        }
    }
}

const ADVISORY_LOCK_KEY: i64 = 8_472_910_421;

const SENSITIVE_FIELD_MARKERS: [&str; 16] = [
    "password",
    "secret",
    "token",
    "authorization",
    "api_key",
    "apikey",
    "cookie",
    "credential",
    "card",
    "cvv",
    "phone",
    "mobile",
    "email",
    "address",
    "national_id",
    "id_number",
];

/// Non-secret numeric LLM telemetry keys whose names contain `"token"`.
/// Only exempted when the JSON value is a number (never strings/objects/arrays).
const SAFE_NUMERIC_TOKEN_TELEMETRY_KEYS: [&str; 4] = [
    "input_tokens",
    "output_tokens",
    "cached_input_tokens",
    "total_tokens",
];

fn is_safe_numeric_telemetry_field(lower_key: &str, value: &Value) -> bool {
    value.is_number() && SAFE_NUMERIC_TOKEN_TELEMETRY_KEYS.contains(&lower_key)
}

/// Input fields hashed into an immutable audit log chain entry.
#[derive(Debug, Clone, Copy)]
pub struct AuditHashInput<'a> {
    pub prev_hash: &'a str,
    pub trace_id: &'a str,
    pub workflow_id: Option<&'a str>,
    pub entity_type: &'a str,
    pub entity_id: &'a str,
    pub actor_type: ActorType,
    pub actor_id: &'a str,
    pub action: &'a str,
    pub payload_json: &'a Value,
    pub created_at: DateTime<Utc>,
}

/// Recursively masks sensitive PII and secret fields inside JSON audit payloads.
pub fn redact_pii(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut out = Map::with_capacity(map.len());
            for (k, v) in map {
                let lower = k.to_ascii_lowercase();
                if !is_safe_numeric_telemetry_field(&lower, v)
                    && SENSITIVE_FIELD_MARKERS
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
        Value::String(text) => Value::String(crate::audit_pii::redact_pii_string(text)),
        other => other.clone(),
    }
}

/// Serializes a JSON value deterministically with recursively sorted object keys.
///
/// Guarantees identical output across `PostgreSQL` `JSONB` round-trips and regardless
/// of map insertion order.
pub fn canonicalize_json(value: &Value) -> Result<String, DomainError> {
    let mut out = String::new();
    write_canonical_json(value, &mut out)?;
    Ok(out)
}

fn write_canonical_json(value: &Value, out: &mut String) -> Result<(), DomainError> {
    match value {
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {
            let encoded = serde_json::to_string(value).map_err(|err| {
                DomainError::Infrastructure(format!("failed to serialize json primitive: {err}"))
            })?;
            out.push_str(&encoded);
        }
        Value::Array(items) => {
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_canonical_json(item, out)?;
            }
            out.push(']');
        }
        Value::Object(map) => {
            let sorted: BTreeMap<&str, &Value> = map.iter().map(|(k, v)| (k.as_str(), v)).collect();
            out.push('{');
            for (idx, (k, v)) in sorted.into_iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                let encoded_key = serde_json::to_string(k).map_err(|err| {
                    DomainError::Infrastructure(format!("failed to serialize json key: {err}"))
                })?;
                let _ = write!(out, "{encoded_key}:");
                write_canonical_json(v, out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

/// Deterministically maps `(entity_type, entity_id)` into shard `0..shard_count`.
///
/// Returns `0` when `shard_count <= 1` (single global chain).
pub fn compute_audit_shard_id(entity_type: &str, entity_id: &str, shard_count: u16) -> i16 {
    if shard_count <= 1 {
        return 0;
    }
    let effective = shard_count.min(MAX_AUDIT_CHAIN_SHARDS);
    let mut hasher = Sha256::new();
    hasher.update(entity_type.as_bytes());
    hasher.update(b":");
    hasher.update(entity_id.as_bytes());
    let digest = hasher.finalize();
    let mut prefix = [0u8; 8];
    prefix.copy_from_slice(&digest[..8]);
    let shard = u64::from_be_bytes(prefix) % u64::from(effective);
    i16::try_from(shard).unwrap_or(0)
}

/// Computes the deterministic SHA-256 hash linking an audit record to `prev_hash` on shard `0`.
pub fn compute_entry_hash(input: &AuditHashInput<'_>) -> Result<String, DomainError> {
    compute_entry_hash_for_shard(input, 0)
}

/// Computes the deterministic SHA-256 hash linking an audit record to `prev_hash` within `shard_id`.
///
/// For `shard_id == 0`, the preimage is byte-for-byte identical to the legacy unsharded format;
/// for `shard_id != 0`, `shard_id` is included in the hash to prevent cross-shard tampering.
pub fn compute_entry_hash_for_shard(
    input: &AuditHashInput<'_>,
    shard_id: i16,
) -> Result<String, DomainError> {
    compute_entry_hash_for_shard_with_key(input, shard_id, None)
}

/// Computes the deterministic hash (HMAC-SHA256 when `hmac_key` is provided, otherwise plain SHA-256)
/// linking an audit record to `prev_hash` within `shard_id`.
pub fn compute_entry_hash_for_shard_with_key(
    input: &AuditHashInput<'_>,
    shard_id: i16,
    hmac_key: Option<&SecretString>,
) -> Result<String, DomainError> {
    let canonical_payload = canonicalize_json(input.payload_json)?;
    let ts_millis = input.created_at.timestamp_millis().to_string();

    let mut hasher = AuditHasher::new(hmac_key)?;
    for part in [
        input.prev_hash,
        input.trace_id,
        input.workflow_id.unwrap_or(""),
        input.entity_type,
        input.entity_id,
        input.actor_type.as_str(),
        input.actor_id,
        input.action,
        &canonical_payload,
        &ts_millis,
    ] {
        hasher.update(part.as_bytes());
        hasher.update(&[0x1f]);
    }
    if shard_id != 0 {
        hasher.update(shard_id.to_string().as_bytes());
        hasher.update(&[0x1f]);
    }

    Ok(hasher.finalize_hex())
}

/// Verifies cryptographic continuity of an ordered slice of audit entries (supporting sharded chains).
pub fn verify_audit_chain(entries: &[AuditLogEntry]) -> Result<(), DomainError> {
    verify_audit_chain_with_key(entries, None)
}

/// Verifies cryptographic continuity of an ordered slice of audit entries using an optional HMAC key.
pub fn verify_audit_chain_with_key(
    entries: &[AuditLogEntry],
    hmac_key: Option<&SecretString>,
) -> Result<(), DomainError> {
    let mut expected_prev_by_shard: HashMap<i16, String> = HashMap::new();
    verify_audit_batch_sharded(entries, &mut expected_prev_by_shard, hmac_key)
}

/// Verifies cryptographic continuity of a contiguous single-chain slice starting from `initial_prev_hash`.
pub fn verify_audit_chain_from(
    entries: &[AuditLogEntry],
    initial_prev_hash: &str,
) -> Result<(), DomainError> {
    verify_audit_chain_from_with_key(entries, initial_prev_hash, None)
}

/// Verifies cryptographic continuity of a contiguous single-chain slice using an optional HMAC key.
pub fn verify_audit_chain_from_with_key(
    entries: &[AuditLogEntry],
    initial_prev_hash: &str,
    hmac_key: Option<&SecretString>,
) -> Result<(), DomainError> {
    let mut expected_prev = initial_prev_hash;
    for entry in entries {
        verify_single_entry(entry, expected_prev, hmac_key)?;
        expected_prev = &entry.entry_hash;
    }
    Ok(())
}

fn verify_audit_batch_sharded(
    entries: &[AuditLogEntry],
    expected_prev_by_shard: &mut HashMap<i16, String>,
    hmac_key: Option<&SecretString>,
) -> Result<(), DomainError> {
    for entry in entries {
        let expected_prev = expected_prev_by_shard
            .get(&entry.shard_id)
            .map_or(GENESIS_HASH, String::as_str);
        verify_single_entry(entry, expected_prev, hmac_key)?;
        expected_prev_by_shard.insert(entry.shard_id, entry.entry_hash.clone());
    }
    Ok(())
}

fn verify_single_entry(
    entry: &AuditLogEntry,
    expected_prev: &str,
    hmac_key: Option<&SecretString>,
) -> Result<(), DomainError> {
    if entry.prev_hash != expected_prev {
        return Err(DomainError::TamperDetected {
            audit_id: entry.id,
            reason: format!(
                "prev_hash mismatch on shard {}: expected {expected_prev}, got {}",
                entry.shard_id, entry.prev_hash
            ),
        });
    }

    let recomputed = compute_entry_hash_for_shard_with_key(
        &AuditHashInput {
            prev_hash: &entry.prev_hash,
            trace_id: &entry.trace_id,
            workflow_id: entry.workflow_id.as_deref(),
            entity_type: &entry.entity_type,
            entity_id: &entry.entity_id,
            actor_type: entry.actor_type,
            actor_id: &entry.actor_id,
            action: &entry.action,
            payload_json: &entry.payload_json,
            created_at: entry.created_at,
        },
        entry.shard_id,
        hmac_key,
    )?;

    if !bool::from(entry.entry_hash.as_bytes().ct_eq(recomputed.as_bytes())) {
        return Err(DomainError::TamperDetected {
            audit_id: entry.id,
            reason: "entry_hash mismatch: payload or metadata tampered".to_owned(),
        });
    }
    Ok(())
}

/// Verifies cryptographic continuity of an entire audit log repository in cursor-paginated batches.
pub async fn verify_audit_log_stream(
    repo: &dyn AuditLogRepository,
    batch_size: u64,
) -> Result<usize, DomainError> {
    verify_audit_log_stream_with_key(repo, batch_size, None).await
}

/// Per-shard incremental verification anchor preserving strict commit-order continuity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShardVerifyState {
    pub last_id: i64,
    pub last_hash: String,
}

impl Default for ShardVerifyState {
    fn default() -> Self {
        Self {
            last_id: 0,
            last_hash: GENESIS_HASH.to_owned(),
        }
    }
}

/// Incrementally verifies every active shard independently using per-shard `(last_id, last_hash)`
/// cursors so cross-shard out-of-order `BIGSERIAL` commits can never skip entries or cause false alarms.
pub async fn verify_audit_shards_incremental<S: std::hash::BuildHasher + Send>(
    repo: &dyn AuditLogRepository,
    shard_states: &mut HashMap<i16, ShardVerifyState, S>,
    max_entries: u64,
    batch_size: u64,
    hmac_key: Option<&SecretString>,
) -> Result<AuditVerifyReport, DomainError> {
    let cap = max_entries.max(1);
    let page_size = batch_size.max(1);
    let shard_ids = repo.distinct_shard_ids().await?;

    let mut total_checked = 0usize;
    let mut has_more = false;

    for shard_id in shard_ids {
        let mut state = shard_states.get(&shard_id).cloned().unwrap_or_default();
        loop {
            let checked_u64 = u64::try_from(total_checked).unwrap_or(u64::MAX);
            let remaining = cap.saturating_sub(checked_u64);
            if remaining == 0 {
                if !repo
                    .list_shard_after_id(shard_id, state.last_id, 1)
                    .await?
                    .is_empty()
                {
                    has_more = true;
                }
                break;
            }
            let fetch_limit = remaining.min(page_size);
            let batch = repo
                .list_shard_after_id(shard_id, state.last_id, fetch_limit)
                .await?;
            if batch.is_empty() {
                break;
            }
            verify_audit_chain_from_with_key(&batch, &state.last_hash, hmac_key)?;
            total_checked += batch.len();
            if let Some(last) = batch.last() {
                state.last_id = last.id;
                state.last_hash.clone_from(&last.entry_hash);
            }
            shard_states.insert(shard_id, state.clone());
            if (batch.len() as u64) < fetch_limit {
                break;
            }
        }
        if has_more {
            break;
        }
    }

    let last_checked_id = shard_states.values().map(|s| s.last_id).max();
    Ok(AuditVerifyReport {
        checked_entries: total_checked,
        last_checked_id: last_checked_id.filter(|&id| id > 0),
        has_more,
    })
}

/// Summary returned by windowed cryptographic audit chain verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditVerifyReport {
    pub checked_entries: usize,
    pub last_checked_id: Option<i64>,
    pub has_more: bool,
}

/// Verifies cryptographic continuity of an entire audit log repository using an optional HMAC key.
///
/// Walks every active shard independently via per-shard cursors so cross-shard out-of-order
/// `BIGSERIAL` commits cannot skip entries or trigger false tampering alarms.
pub async fn verify_audit_log_stream_with_key(
    repo: &dyn AuditLogRepository,
    batch_size: u64,
    hmac_key: Option<&SecretString>,
) -> Result<usize, DomainError> {
    let mut shard_states: HashMap<i16, ShardVerifyState> = HashMap::new();
    let report =
        verify_audit_shards_incremental(repo, &mut shard_states, u64::MAX, batch_size, hmac_key)
            .await?;
    Ok(report.checked_entries)
}

/// Verifies a bounded window of audit entries on a single `shard_id` strictly after `after_id`.
///
/// Uses per-shard cursor pagination (`list_shard_after_id`) so concurrent out-of-order commits
/// on other shards never cause skipped entries or false tampering alarms.
pub async fn verify_audit_shard_window_with_key(
    repo: &dyn AuditLogRepository,
    shard_id: i16,
    after_id: i64,
    max_entries: u64,
    batch_size: u64,
    hmac_key: Option<&SecretString>,
) -> Result<AuditVerifyReport, DomainError> {
    let cap = max_entries.max(1);
    let page_size = batch_size.max(1);
    let mut cursor = after_id.max(0);
    let mut expected_prev = if cursor > 0 {
        repo.latest_hashes_up_to(cursor)
            .await?
            .remove(&shard_id)
            .unwrap_or_else(|| GENESIS_HASH.to_owned())
    } else {
        GENESIS_HASH.to_owned()
    };
    let mut total_checked = 0usize;
    let mut last_checked_id: Option<i64> = None;
    let mut has_more = false;

    loop {
        let checked_u64 = u64::try_from(total_checked).unwrap_or(u64::MAX);
        let remaining = cap.saturating_sub(checked_u64);
        if remaining == 0 {
            has_more = !repo
                .list_shard_after_id(shard_id, cursor, 1)
                .await?
                .is_empty();
            break;
        }
        let fetch_limit = remaining.min(page_size);
        let batch = repo
            .list_shard_after_id(shard_id, cursor, fetch_limit)
            .await?;
        if batch.is_empty() {
            break;
        }
        verify_audit_chain_from_with_key(&batch, &expected_prev, hmac_key)?;
        total_checked += batch.len();
        if let Some(last) = batch.last() {
            cursor = last.id;
            last_checked_id = Some(last.id);
            expected_prev.clone_from(&last.entry_hash);
        }
        if (batch.len() as u64) < fetch_limit {
            break;
        }
    }

    Ok(AuditVerifyReport {
        checked_entries: total_checked,
        last_checked_id,
        has_more,
    })
}

/// Verifies a bounded window of audit entries starting strictly after `after_id`.
///
/// Seeds per-shard `prev_hash` expectations from `latest_hashes_up_to(after_id)` when
/// resuming mid-chain so multi-request verification never loses continuity.
pub async fn verify_audit_log_window_with_key(
    repo: &dyn AuditLogRepository,
    after_id: i64,
    max_entries: u64,
    batch_size: u64,
    hmac_key: Option<&SecretString>,
) -> Result<AuditVerifyReport, DomainError> {
    let cap = max_entries.max(1);
    let page_size = batch_size.max(1);
    let mut cursor = after_id.max(0);
    let mut expected_prev_by_shard = if cursor > 0 {
        repo.latest_hashes_up_to(cursor).await?
    } else {
        HashMap::new()
    };
    let mut total_checked = 0usize;
    let mut last_checked_id: Option<i64> = None;
    let mut has_more = false;

    loop {
        let checked_u64 = u64::try_from(total_checked).unwrap_or(u64::MAX);
        let remaining = cap.saturating_sub(checked_u64);
        if remaining == 0 {
            has_more = !repo.list_after_id(cursor, 1).await?.is_empty();
            break;
        }
        let fetch_limit = remaining.min(page_size);
        let batch = repo.list_after_id(cursor, fetch_limit).await?;
        if batch.is_empty() {
            break;
        }
        verify_audit_batch_sharded(&batch, &mut expected_prev_by_shard, hmac_key)?;
        total_checked += batch.len();
        if let Some(last) = batch.last() {
            cursor = last.id;
            last_checked_id = Some(last.id);
        }
        if (batch.len() as u64) < fetch_limit {
            break;
        }
    }

    Ok(AuditVerifyReport {
        checked_entries: total_checked,
        last_checked_id,
        has_more,
    })
}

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
        let rows = self
            .db
            .query_all_raw(Statement::from_sql_and_values(
                DbBackend::Postgres,
                "SELECT s.shard_id::smallint AS shard_id, latest.entry_hash \
                 FROM generate_series(0, 63) AS s(shard_id) \
                 CROSS JOIN LATERAL ( \
                     SELECT entry_hash \
                     FROM audit_logs \
                     WHERE shard_id = s.shard_id::smallint AND id <= $1 \
                     ORDER BY id DESC \
                     LIMIT 1 \
                 ) AS latest",
                [up_to_id.into()],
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
        let rows = self
            .db
            .query_all_raw(Statement::from_sql_and_values(
                DbBackend::Postgres,
                "SELECT s.shard_id::smallint AS shard_id \
                 FROM generate_series(0, 63) AS s(shard_id) \
                 WHERE EXISTS ( \
                     SELECT 1 FROM audit_logs WHERE shard_id = s.shard_id::smallint \
                 ) \
                 ORDER BY s.shard_id ASC",
                [],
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
            .filter(audit_logs::Column::Action.is_in(actions.iter().cloned()));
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

pub(crate) fn prepare_audit_entry(
    prev_hash: &str,
    entry: &NewAuditLog,
    shard_id: i16,
    hmac_key: Option<&SecretString>,
) -> Result<(DateTime<Utc>, Value, String), DomainError> {
    let now = Utc::now();
    // Normalize timestamp to millisecond precision so DB round-trip matches hash calculation.
    let now_millis = DateTime::from_timestamp_millis(now.timestamp_millis())
        .ok_or_else(|| DomainError::Infrastructure("invalid audit timestamp".to_owned()))?;
    let redacted = redact_pii(&entry.payload_json);
    let entry_hash = compute_entry_hash_for_shard_with_key(
        &AuditHashInput {
            prev_hash,
            trace_id: &entry.trace_id,
            workflow_id: entry.workflow_id.as_deref(),
            entity_type: &entry.entity_type,
            entity_id: &entry.entity_id,
            actor_type: entry.actor_type,
            actor_id: &entry.actor_id,
            action: &entry.action,
            payload_json: &redacted,
            created_at: now_millis,
        },
        shard_id,
        hmac_key,
    )?;
    Ok((now_millis, redacted, entry_hash))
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
