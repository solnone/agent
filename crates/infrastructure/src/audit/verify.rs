//! Cryptographic verification of audit log chains across single, windowed, and sharded streams.

use std::collections::HashMap;

use domain::{AuditLogEntry, AuditLogRepository, DomainError};
use secrecy::SecretString;
use subtle::ConstantTimeEq;

use super::crypto::{AuditHashInput, GENESIS_HASH, compute_entry_hash_for_shard_with_key};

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

/// Summary returned by windowed cryptographic audit chain verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditVerifyReport {
    pub checked_entries: usize,
    pub last_checked_id: Option<i64>,
    pub has_more: bool,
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

async fn verify_single_shard_budget(
    repo: &dyn AuditLogRepository,
    shard_id: i16,
    state: &mut ShardVerifyState,
    max_entries: u64,
    page_size: u64,
    hmac_key: Option<&SecretString>,
) -> Result<(usize, Option<i64>, bool), DomainError> {
    let mut cursor = state.last_id;
    let (checked, last_checked_id, has_more) = verify_paginated_window(
        &mut cursor,
        max_entries,
        page_size,
        |after_id, limit| repo.list_shard_after_id(shard_id, after_id, limit),
        |batch| {
            verify_audit_chain_from_with_key(batch, &state.last_hash, hmac_key)?;
            if let Some(last) = batch.last() {
                state.last_id = last.id;
                state.last_hash.clone_from(&last.entry_hash);
            }
            Ok(())
        },
    )
    .await?;
    Ok((checked, last_checked_id, has_more))
}

async fn verify_paginated_window<F, Fut>(
    cursor: &mut i64,
    max_entries: u64,
    page_size: u64,
    fetch_batch: F,
    mut verify_batch: impl FnMut(&[AuditLogEntry]) -> Result<(), DomainError>,
) -> Result<(usize, Option<i64>, bool), DomainError>
where
    F: Fn(i64, u64) -> Fut,
    Fut: std::future::Future<Output = Result<Vec<AuditLogEntry>, DomainError>>,
{
    let mut checked = 0usize;
    let mut last_checked_id: Option<i64> = None;
    let mut has_more = false;

    loop {
        let checked_u64 = u64::try_from(checked).unwrap_or(u64::MAX);
        let remaining = max_entries.saturating_sub(checked_u64);
        if remaining == 0 {
            has_more = !fetch_batch(*cursor, 1).await?.is_empty();
            break;
        }
        let fetch_limit = remaining.min(page_size);
        let batch = fetch_batch(*cursor, fetch_limit).await?;
        if batch.is_empty() {
            break;
        }
        verify_batch(&batch)?;
        checked += batch.len();
        if let Some(last) = batch.last() {
            *cursor = last.id;
            last_checked_id = Some(last.id);
        }
        if (batch.len() as u64) < fetch_limit {
            break;
        }
    }

    Ok((checked, last_checked_id, has_more))
}

/// Verifies cryptographic continuity of an entire audit log repository in cursor-paginated batches.
pub async fn verify_audit_log_stream(
    repo: &dyn AuditLogRepository,
    batch_size: u64,
) -> Result<usize, DomainError> {
    verify_audit_log_stream_with_key(repo, batch_size, None).await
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
        let checked_u64 = u64::try_from(total_checked).unwrap_or(u64::MAX);
        let remaining = cap.saturating_sub(checked_u64);
        let mut state = shard_states.get(&shard_id).cloned().unwrap_or_default();
        let (checked_in_shard, _last_id, shard_has_more) =
            verify_single_shard_budget(repo, shard_id, &mut state, remaining, page_size, hmac_key)
                .await?;
        if checked_in_shard > 0 {
            total_checked += checked_in_shard;
            shard_states.insert(shard_id, state);
        }
        if shard_has_more {
            has_more = true;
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
    let cursor = after_id.max(0);
    let expected_prev = if cursor > 0 {
        repo.latest_hashes_up_to(cursor)
            .await?
            .remove(&shard_id)
            .unwrap_or_else(|| GENESIS_HASH.to_owned())
    } else {
        GENESIS_HASH.to_owned()
    };
    let mut state = ShardVerifyState {
        last_id: cursor,
        last_hash: expected_prev,
    };
    let (checked_entries, last_checked_id, has_more) =
        verify_single_shard_budget(repo, shard_id, &mut state, cap, page_size, hmac_key).await?;

    Ok(AuditVerifyReport {
        checked_entries,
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
    let (total_checked, last_checked_id, has_more) = verify_paginated_window(
        &mut cursor,
        cap,
        page_size,
        |after_id, limit| repo.list_after_id(after_id, limit),
        |batch| verify_audit_batch_sharded(batch, &mut expected_prev_by_shard, hmac_key),
    )
    .await?;

    Ok(AuditVerifyReport {
        checked_entries: total_checked,
        last_checked_id,
        has_more,
    })
}
