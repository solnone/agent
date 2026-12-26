//! Audit log entries, idempotency records, and rate-limit decisions.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Principal category recorded on audit log entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ActorType {
    Customer,
    LlmAgent,
    Workflow,
    System,
    Human,
}

impl_str_enum!(ActorType, "actor type", {
    Customer => "CUSTOMER",
    LlmAgent => "LLM_AGENT",
    Workflow => "WORKFLOW",
    System => "SYSTEM",
    Human => "HUMAN",
});

/// Persisted immutable hash-chained audit entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditLogEntry {
    pub id: i64,
    #[serde(default)]
    pub shard_id: i16,
    pub trace_id: String,
    pub workflow_id: Option<String>,
    pub entity_type: String,
    pub entity_id: String,
    pub actor_type: ActorType,
    pub actor_id: String,
    pub action: String,
    pub payload_json: serde_json::Value,
    pub prev_hash: String,
    pub entry_hash: String,
    pub created_at: DateTime<Utc>,
}

/// Input payload for appending a new audit entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewAuditLog {
    pub trace_id: String,
    pub workflow_id: Option<String>,
    pub entity_type: String,
    pub entity_id: String,
    pub actor_type: ActorType,
    pub actor_id: String,
    pub action: String,
    pub payload_json: serde_json::Value,
}

/// Execution state of an idempotency key entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum IdempotencyStatus {
    InProgress,
    Completed,
}

impl_str_enum!(IdempotencyStatus, "idempotency status", {
    InProgress => "IN_PROGRESS",
    Completed => "COMPLETED",
});

/// Stored idempotency record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdempotencyRecord {
    pub scope: String,
    pub idempotency_key: String,
    pub request_hash: String,
    pub status: IdempotencyStatus,
    pub response_status: Option<i16>,
    pub response_body: Option<serde_json::Value>,
    pub lease_token: Option<Uuid>,
    pub expires_at: DateTime<Utc>,
}

/// Outcome of checking and recording a rate-limit window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RateLimitDecision {
    Allowed,
    Limited { retry_after_secs: u64 },
}
