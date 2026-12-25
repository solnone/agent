//! Canonical domain error definitions.

use thiserror::Error;

/// Canonical domain error type returned by value objects, state machines, policies, and ports.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum DomainError {
    /// Attempted an illegal state transition in the refund or transaction lifecycle.
    #[error("invalid state transition from {from} to {to}")]
    InvalidStateTransition { from: String, to: String },

    /// Monetary arithmetic overflow, underflow, negative amount, or currency mismatch.
    #[error("monetary operation error: {0}")]
    InvalidMoney(String),

    /// Input validation error.
    #[error("validation error: {0}")]
    Validation(String),

    /// Requested entity could not be found.
    #[error("resource not found: {0}")]
    NotFound(String),

    /// Optimistic lock version mismatch (safe to reload and retry).
    #[error("optimistic lock conflict: {0}")]
    OptimisticLockConflict(String),

    /// Optimistic lock, uniqueness, or state conflict.
    #[error("conflict: {0}")]
    Conflict(String),

    /// Missing or invalid authentication credentials.
    #[error("unauthorized: {0}")]
    Unauthorized(String),

    /// Authenticated principal lacks required permission or violates separation of duties.
    #[error("forbidden: {0}")]
    Forbidden(String),

    /// Reused an `Idempotency-Key` with a different request payload fingerprint.
    #[error("idempotency key '{key}' in scope '{scope}' was already used with a different payload")]
    IdempotencyPayloadMismatch { scope: String, key: String },

    /// Concurrent request is already executing with the same `Idempotency-Key`.
    #[error("idempotency key '{key}' in scope '{scope}' is currently in progress")]
    IdempotencyInProgress { scope: String, key: String },

    /// Hash-chain verification detected tampering or gap in `audit_logs`.
    #[error("audit log integrity check failed at entry {audit_id}: {reason}")]
    TamperDetected { audit_id: i64, reason: String },

    /// Underlying persistence or external infrastructure failure.
    #[error("infrastructure error: {0}")]
    Infrastructure(String),
}
