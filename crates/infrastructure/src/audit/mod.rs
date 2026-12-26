//! Tamper-evident, PII-redacted, hash-chained audit log writer, crypto primitives, and verifier.

mod crypto;
mod pg_repo;
mod verify;

pub use crypto::{
    AuditHashInput, GENESIS_HASH, MAX_AUDIT_CHAIN_SHARDS, MIN_AUDIT_HMAC_KEY_LEN,
    canonicalize_json, compute_audit_shard_id, compute_entry_hash, compute_entry_hash_for_shard,
    compute_entry_hash_for_shard_with_key, redact_pii,
};
pub use pg_repo::PgAuditLogRepository;
pub use verify::{
    AuditVerifyReport, ShardVerifyState, verify_audit_chain, verify_audit_chain_from,
    verify_audit_chain_from_with_key, verify_audit_chain_with_key, verify_audit_log_stream,
    verify_audit_log_stream_with_key, verify_audit_log_window_with_key,
    verify_audit_shard_window_with_key, verify_audit_shards_incremental,
};

pub(crate) use crypto::prepare_audit_entry;
pub(crate) use pg_repo::append_audit_in_tx;
