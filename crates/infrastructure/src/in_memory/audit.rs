//! In-memory hash-chained `AuditLogRepository`.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

use async_trait::async_trait;
use domain::{AuditLogEntry, AuditLogRepository, DomainError, NewAuditLog};
use secrecy::SecretString;

use crate::audit::GENESIS_HASH;

use super::lock_err;

/// In-memory hash-chained `AuditLogRepository`.
#[derive(Debug, Clone)]
pub struct InMemoryAuditLogRepository {
    entries: Arc<Mutex<Vec<AuditLogEntry>>>,
    shard_count: u16,
    hmac_key: Option<SecretString>,
}

impl Default for InMemoryAuditLogRepository {
    fn default() -> Self {
        Self::new()
    }
}

impl InMemoryAuditLogRepository {
    /// Creates an empty single-chain repository (`shard_count = 1`).
    pub fn new() -> Self {
        Self {
            entries: Arc::new(Mutex::new(Vec::new())),
            shard_count: 1,
            hmac_key: None,
        }
    }

    /// Creates an empty repository distributing entries across `shard_count` independent chains (`1..=64`).
    pub fn with_shards(shard_count: u16) -> Self {
        Self {
            entries: Arc::new(Mutex::new(Vec::new())),
            shard_count: shard_count.clamp(1, crate::audit::MAX_AUDIT_CHAIN_SHARDS),
            hmac_key: None,
        }
    }

    /// Configures an optional HMAC-SHA256 key protecting the audit hash chain.
    #[must_use]
    pub fn with_hmac_key(mut self, hmac_key: Option<SecretString>) -> Self {
        self.hmac_key = hmac_key;
        self
    }

    pub(crate) fn append_sync(&self, entry: NewAuditLog) -> Result<AuditLogEntry, DomainError> {
        let shard_id = crate::audit::compute_audit_shard_id(
            &entry.entity_type,
            &entry.entity_id,
            self.shard_count,
        );
        let mut guard = self.entries.lock().map_err(|e| lock_err(&e))?;
        let prev_hash = guard
            .iter()
            .rev()
            .find(|e| e.shard_id == shard_id)
            .map_or_else(|| GENESIS_HASH.to_owned(), |last| last.entry_hash.clone());
        let id = i64::try_from(guard.len() + 1)
            .map_err(|err| DomainError::Infrastructure(format!("audit id overflow: {err}")))?;
        let (now_millis, redacted, entry_hash) = crate::audit::prepare_audit_entry(
            &prev_hash,
            &entry,
            shard_id,
            self.hmac_key.as_ref(),
        )?;

        let record = AuditLogEntry {
            id,
            shard_id,
            trace_id: entry.trace_id,
            workflow_id: entry.workflow_id,
            entity_type: entry.entity_type,
            entity_id: entry.entity_id,
            actor_type: entry.actor_type,
            actor_id: entry.actor_id,
            action: entry.action,
            payload_json: redacted,
            prev_hash,
            entry_hash,
            created_at: now_millis,
        };
        guard.push(record.clone());
        Ok(record)
    }
}

#[async_trait]
impl AuditLogRepository for InMemoryAuditLogRepository {
    async fn append(&self, entry: NewAuditLog) -> Result<AuditLogEntry, DomainError> {
        self.append_sync(entry)
    }

    async fn list_by_entity(
        &self,
        entity_type: &str,
        entity_id: &str,
    ) -> Result<Vec<AuditLogEntry>, DomainError> {
        let guard = self.entries.lock().map_err(|e| lock_err(&e))?;
        Ok(guard
            .iter()
            .filter(|e| e.entity_type == entity_type && e.entity_id == entity_id)
            .cloned()
            .collect())
    }

    async fn list_by_entity_after_id(
        &self,
        entity_type: &str,
        entity_id: &str,
        after_id: i64,
        limit: u64,
    ) -> Result<Vec<AuditLogEntry>, DomainError> {
        let guard = self.entries.lock().map_err(|e| lock_err(&e))?;
        let max_len = usize::try_from(limit.max(1)).unwrap_or(usize::MAX);
        Ok(guard
            .iter()
            .filter(|e| e.entity_type == entity_type && e.entity_id == entity_id && e.id > after_id)
            .take(max_len)
            .cloned()
            .collect())
    }

    async fn list_all_ordered(&self, limit: u64) -> Result<Vec<AuditLogEntry>, DomainError> {
        let guard = self.entries.lock().map_err(|e| lock_err(&e))?;
        let max_len = usize::try_from(limit).unwrap_or(usize::MAX);
        Ok(guard.iter().take(max_len).cloned().collect())
    }

    async fn list_after_id(
        &self,
        after_id: i64,
        limit: u64,
    ) -> Result<Vec<AuditLogEntry>, DomainError> {
        let guard = self.entries.lock().map_err(|e| lock_err(&e))?;
        let max_len = usize::try_from(limit).unwrap_or(usize::MAX);
        Ok(guard
            .iter()
            .filter(|e| e.id > after_id)
            .take(max_len)
            .cloned()
            .collect())
    }

    async fn latest_hashes_up_to(
        &self,
        up_to_id: i64,
    ) -> Result<HashMap<i16, String>, DomainError> {
        if up_to_id <= 0 {
            return Ok(HashMap::new());
        }
        let guard = self.entries.lock().map_err(|e| lock_err(&e))?;
        let mut anchors = HashMap::new();
        for entry in guard.iter().filter(|e| e.id <= up_to_id) {
            anchors.insert(entry.shard_id, entry.entry_hash.clone());
        }
        Ok(anchors)
    }

    async fn distinct_shard_ids(&self) -> Result<Vec<i16>, DomainError> {
        let guard = self.entries.lock().map_err(|e| lock_err(&e))?;
        let shards: std::collections::BTreeSet<i16> = guard.iter().map(|e| e.shard_id).collect();
        Ok(shards.into_iter().collect())
    }

    async fn list_shard_after_id(
        &self,
        shard_id: i16,
        after_id: i64,
        limit: u64,
    ) -> Result<Vec<AuditLogEntry>, DomainError> {
        let guard = self.entries.lock().map_err(|e| lock_err(&e))?;
        let max_len = usize::try_from(limit.max(1)).unwrap_or(usize::MAX);
        Ok(guard
            .iter()
            .filter(|e| e.shard_id == shard_id && e.id > after_id)
            .take(max_len)
            .cloned()
            .collect())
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
        let guard = self.entries.lock().map_err(|e| lock_err(&e))?;
        let max_len = usize::try_from(limit.max(1)).unwrap_or(usize::MAX);
        let matches = |e: &&AuditLogEntry| {
            actions.iter().any(|a| a == &e.action)
                && (after_id <= 0 || e.id > after_id)
                && before_id.is_none_or(|b| e.id < b)
        };
        let rows = if descending {
            guard
                .iter()
                .rev()
                .filter(matches)
                .take(max_len)
                .cloned()
                .collect()
        } else {
            guard
                .iter()
                .filter(matches)
                .take(max_len)
                .cloned()
                .collect()
        };
        Ok(rows)
    }
}
