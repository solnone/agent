//! Shared crate-internal helpers for hardened HTTP clients and rotated-secret validation.

use std::{collections::HashSet, time::Duration};

use chrono::{DateTime, Utc};
use domain::DomainError;
use reqwest::Client;
use sea_orm::{ConnectionTrait, DatabaseConnection, DbBackend, Statement};
use secrecy::SecretString;

const HTTP_CONNECT_TIMEOUT_SECS: u64 = 5;

/// Constructs a hardened `reqwest::Client` with bounded connect/request timeouts and redirects disabled.
pub(crate) fn build_http_client(timeout_secs: u64) -> Result<Client, reqwest::Error> {
    Client::builder()
        .connect_timeout(Duration::from_secs(HTTP_CONNECT_TIMEOUT_SECS))
        .timeout(Duration::from_secs(timeout_secs))
        .redirect(reqwest::redirect::Policy::none())
        .build()
}

/// Validates and trims `(kid, secret)` entries for key rotation without cloning secrets,
/// rejecting invalid or duplicate IDs.
pub(crate) fn validate_rotated_keys<E>(
    primary_kid: &str,
    previous_keys: &[(String, SecretString)],
    validate_entry: impl Fn(&str, &SecretString) -> Result<(), E>,
    on_duplicate: impl Fn(&str) -> E,
) -> Result<(), E> {
    let mut seen = HashSet::with_capacity(previous_keys.len() + 1);
    seen.insert(primary_kid.trim());
    for (kid, secret) in previous_keys {
        let trimmed_kid = kid.trim();
        validate_entry(trimmed_kid, secret)?;
        if !seen.insert(trimmed_kid) {
            return Err(on_duplicate(trimmed_kid));
        }
    }
    Ok(())
}

/// Validates and trims `(kid, secret)` entries for key rotation, rejecting invalid or duplicate IDs.
pub(crate) fn normalize_rotated_keys<E>(
    primary_kid: &str,
    previous_keys: impl IntoIterator<Item = (String, SecretString)>,
    validate_entry: impl Fn(&str, &SecretString) -> Result<(), E>,
    on_duplicate: impl Fn(&str) -> E,
) -> Result<(String, Vec<(String, SecretString)>), E> {
    let trimmed_primary = primary_kid.trim().to_owned();
    let iter = previous_keys.into_iter();
    let (lower, _) = iter.size_hint();
    let mut seen = HashSet::with_capacity(lower + 1);
    seen.insert(trimmed_primary.clone());

    let mut normalized = Vec::with_capacity(lower);
    for (kid, secret) in iter {
        let trimmed_kid = kid.trim();
        validate_entry(trimmed_kid, &secret)?;
        if !seen.insert(trimmed_kid.to_owned()) {
            return Err(on_duplicate(trimmed_kid));
        }
        normalized.push((trimmed_kid.to_owned(), secret));
    }
    Ok((trimmed_primary, normalized))
}

/// Executes a bounded PostgreSQL batch purge query taking `($1: cutoff, $2: limit)` and returns rows affected.
pub(crate) async fn pg_purge_batch(
    db: &DatabaseConnection,
    sql: &str,
    cutoff: DateTime<Utc>,
    batch_limit: u64,
    label: &str,
) -> Result<u64, DomainError> {
    let limit = i64::try_from(batch_limit.max(1)).unwrap_or(i64::MAX);
    let res = db
        .execute_raw(Statement::from_sql_and_values(
            DbBackend::Postgres,
            sql,
            [cutoff.fixed_offset().into(), limit.into()],
        ))
        .await
        .map_err(|err| DomainError::Infrastructure(format!("{label}: {err}")))?;
    Ok(res.rows_affected())
}

/// Removes up to `batch_limit` (at least 1) entries from `map` matching `sort_key`,
/// ordered ascending by sort key, returning the count removed.
pub(crate) fn purge_expired_map<K, V, S>(
    map: &mut std::collections::HashMap<K, V>,
    batch_limit: u64,
    mut sort_key: impl FnMut(&K, &V) -> Option<S>,
) -> u64
where
    K: Eq + std::hash::Hash + Clone,
    S: Ord,
{
    let mut expired: Vec<(S, K)> = map
        .iter()
        .filter_map(|(k, v)| sort_key(k, v).map(|sk| (sk, k.clone())))
        .collect();
    expired.sort_by(|(a, _), (b, _)| a.cmp(b));
    let max_remove = usize::try_from(batch_limit.max(1)).unwrap_or(usize::MAX);
    let mut removed = 0_u64;
    for (_, key) in expired.into_iter().take(max_remove) {
        if map.remove(&key).is_some() {
            removed += 1;
        }
    }
    removed
}
