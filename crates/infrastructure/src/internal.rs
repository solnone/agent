//! Shared crate-internal helpers for hardened HTTP clients and rotated-secret validation.

use std::{collections::HashSet, time::Duration};

use reqwest::Client;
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
