//! Audit log hashing, canonical JSON serialization, shard routing, and PII redaction.

use std::{collections::BTreeMap, fmt::Write as _};

use chrono::{DateTime, Utc};
use domain::{ActorType, DomainError, NewAuditLog};
use hmac::{Hmac, Mac};
use secrecy::{ExposeSecret, SecretString};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

/// Fixed 64-zero hex genesis hash anchoring the first entry in each audit chain shard.
pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Maximum supported number of independent hash-chain shards.
pub const MAX_AUDIT_CHAIN_SHARDS: u16 = 64;

/// Minimum required length (in bytes) for `AUDIT_HMAC_KEY` when configured.
pub const MIN_AUDIT_HMAC_KEY_LEN: usize = 32;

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
