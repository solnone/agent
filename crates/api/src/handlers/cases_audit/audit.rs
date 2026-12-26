//! Tamper-evident audit log query and hash-chain verification endpoints.

use axum::{
    Json,
    extract::{Query, State},
};
use chrono::{DateTime, Utc};
use domain::AuditLogEntry;
use infrastructure::{verify_audit_log_window_with_key, verify_audit_shard_window_with_key};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};

use crate::{
    error::ApiError,
    handlers::common::AUDIT_READ_ROLES,
    middleware::{AuthenticatedUser, TraceId, require_role},
    state::AppState,
};

const AUDIT_VERIFY_BATCH_SIZE: u64 = 1_000;
const DEFAULT_AUDIT_VERIFY_MAX_ENTRIES: u64 = 10_000;
const MAX_AUDIT_VERIFY_ENTRIES: u64 = 20_000;
const DEFAULT_AUDIT_LIST_LIMIT: u64 = 200;
const MAX_AUDIT_LIST_LIMIT: u64 = 1_000;
const MAX_ACTION_FILTER_ITEMS: usize = 20;

/// Serialized immutable audit log entry.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AuditLogDto {
    pub id: i64,
    pub shard_id: i16,
    pub trace_id: String,
    pub workflow_id: Option<String>,
    pub entity_type: String,
    pub entity_id: String,
    pub actor_type: String,
    pub actor_id: String,
    pub action: String,
    pub payload_json: serde_json::Value,
    pub prev_hash: String,
    pub entry_hash: String,
    pub created_at: DateTime<Utc>,
}

impl From<AuditLogEntry> for AuditLogDto {
    fn from(e: AuditLogEntry) -> Self {
        Self {
            id: e.id,
            shard_id: e.shard_id,
            trace_id: e.trace_id,
            workflow_id: e.workflow_id,
            entity_type: e.entity_type,
            entity_id: e.entity_id,
            actor_type: e.actor_type.as_str().to_owned(),
            actor_id: e.actor_id,
            action: e.action,
            payload_json: e.payload_json,
            prev_hash: e.prev_hash,
            entry_hash: e.entry_hash,
            created_at: e.created_at,
        }
    }
}

/// Query parameters for filtering and paginating audit log records.
#[derive(Debug, Clone, Deserialize, IntoParams)]
pub struct AuditLogQuery {
    pub entity_type: Option<String>,
    pub entity_id: Option<String>,
    /// Comma-separated action names to return most recent first (e.g. `LINE_MESSAGE_RECEIVED,LINE_USER_FOLLOWED`).
    pub actions: Option<String>,
    pub after_id: Option<i64>,
    /// Exclusive upper cursor ID (supported with `actions` filter for descending pagination).
    pub before_id: Option<i64>,
    pub limit: Option<u64>,
    /// Optional sort direction (`asc` default; `desc` default when filtering by `actions`).
    pub order: Option<String>,
}

/// Query parameters for windowed audit hash-chain verification.
#[derive(Debug, Clone, Deserialize, IntoParams)]
pub struct AuditVerifyQuery {
    pub after_id: Option<i64>,
    pub max_entries: Option<u64>,
    pub shard_id: Option<i16>,
}

/// Verification summary returned by `GET /api/v1/audit-logs/verify`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AuditVerifyResponse {
    pub valid: bool,
    pub checked_entries: usize,
    pub last_checked_id: Option<i64>,
    pub has_more: bool,
}

/// Lists audit log entries (filtered by `entity_type` + `entity_id` or ordered globally).
#[utoipa::path(
    get,
    path = "/api/v1/audit-logs",
    params(AuditLogQuery),
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "Audit entries", body = [AuditLogDto]),
        (status = 403, description = "Forbidden role")
    )
)]
pub async fn list_audit_logs(
    State(state): State<AppState>,
    AuthenticatedUser(user): AuthenticatedUser,
    TraceId(trace_id): TraceId,
    Query(query): Query<AuditLogQuery>,
) -> Result<Json<Vec<AuditLogDto>>, ApiError> {
    require_role(&user, AUDIT_READ_ROLES, &trace_id)?;

    let after_id = parse_non_negative_after_id(query.after_id, &trace_id)?;
    let before_id = parse_positive_before_id(query.before_id, &trace_id)?;
    let limit = query
        .limit
        .unwrap_or(DEFAULT_AUDIT_LIST_LIMIT)
        .clamp(1, MAX_AUDIT_LIST_LIMIT);

    let entries = if let Some(raw_actions) = query.actions.as_deref() {
        let actions = parse_action_filter(raw_actions, &trace_id)?;
        let descending = parse_audit_sort_descending(query.order.as_deref(), true, &trace_id)?;
        state
            .audit_logs
            .list_by_actions(&actions, after_id, before_id, descending, limit)
            .await
    } else {
        let descending = parse_audit_sort_descending(query.order.as_deref(), false, &trace_id)?;
        if descending {
            return Err(ApiError::bad_request(
                "order=desc is only supported when filtering by actions",
            )
            .with_trace_id(&trace_id));
        }
        if before_id.is_some() {
            return Err(ApiError::bad_request(
                "before_id is only supported when filtering by actions",
            )
            .with_trace_id(&trace_id));
        }
        match (query.entity_type.as_deref(), query.entity_id.as_deref()) {
            (Some(etype), Some(eid)) => {
                let etype = etype.trim();
                let eid = eid.trim();
                if etype.is_empty() || eid.is_empty() {
                    return Err(ApiError::bad_request(
                        "entity_type and entity_id must not be empty when filtering",
                    )
                    .with_trace_id(&trace_id));
                }
                state
                    .audit_logs
                    .list_by_entity_after_id(etype, eid, after_id, limit)
                    .await
            }
            (Some(_), None) | (None, Some(_)) => {
                return Err(ApiError::bad_request(
                    "entity_type and entity_id must both be provided when filtering",
                )
                .with_trace_id(&trace_id));
            }
            (None, None) => state.audit_logs.list_after_id(after_id, limit).await,
        }
    }
    .map_err(|err| ApiError::from(err).with_trace_id(&trace_id))?;

    Ok(Json(entries.into_iter().map(AuditLogDto::from).collect()))
}

/// Verifies cryptographic hash-chain continuity across a bounded window of persisted audit logs.
#[utoipa::path(
    get,
    path = "/api/v1/audit-logs/verify",
    params(AuditVerifyQuery),
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "Audit chain window valid", body = AuditVerifyResponse),
        (status = 400, description = "Invalid cursor"),
        (status = 403, description = "Forbidden role"),
        (status = 500, description = "Audit tampering detected")
    )
)]
pub async fn verify_audit_logs(
    State(state): State<AppState>,
    AuthenticatedUser(user): AuthenticatedUser,
    TraceId(trace_id): TraceId,
    Query(query): Query<AuditVerifyQuery>,
) -> Result<Json<AuditVerifyResponse>, ApiError> {
    require_role(&user, AUDIT_READ_ROLES, &trace_id)?;

    let after_id = parse_non_negative_after_id(query.after_id, &trace_id)?;
    let max_entries = query
        .max_entries
        .unwrap_or(DEFAULT_AUDIT_VERIFY_MAX_ENTRIES)
        .clamp(1, MAX_AUDIT_VERIFY_ENTRIES);

    let report = match query.shard_id {
        Some(shard_id) if shard_id < 0 => {
            return Err(
                ApiError::bad_request("shard_id must be greater than or equal to 0")
                    .with_trace_id(&trace_id),
            );
        }
        Some(shard_id) => verify_audit_shard_window_with_key(
            state.audit_logs.as_ref(),
            shard_id,
            after_id,
            max_entries,
            AUDIT_VERIFY_BATCH_SIZE,
            state.audit_hmac_key.as_ref(),
        )
        .await
        .map_err(|err| ApiError::from(err).with_trace_id(&trace_id))?,
        None => verify_audit_log_window_with_key(
            state.audit_logs.as_ref(),
            after_id,
            max_entries,
            AUDIT_VERIFY_BATCH_SIZE,
            state.audit_hmac_key.as_ref(),
        )
        .await
        .map_err(|err| ApiError::from(err).with_trace_id(&trace_id))?,
    };

    Ok(Json(AuditVerifyResponse {
        valid: true,
        checked_entries: report.checked_entries,
        last_checked_id: report.last_checked_id,
        has_more: report.has_more,
    }))
}

fn parse_non_negative_after_id(raw: Option<i64>, trace_id: &str) -> Result<i64, ApiError> {
    let after_id = raw.unwrap_or(0);
    if after_id < 0 {
        return Err(
            ApiError::bad_request("after_id must be greater than or equal to 0")
                .with_trace_id(trace_id),
        );
    }
    Ok(after_id)
}

fn parse_positive_before_id(raw: Option<i64>, trace_id: &str) -> Result<Option<i64>, ApiError> {
    match raw {
        Some(v) if v <= 0 => {
            Err(ApiError::bad_request("before_id must be greater than 0").with_trace_id(trace_id))
        }
        other => Ok(other),
    }
}

fn parse_audit_sort_descending(
    raw: Option<&str>,
    default_desc: bool,
    trace_id: &str,
) -> Result<bool, ApiError> {
    let Some(trimmed) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(default_desc);
    };
    if trimmed.eq_ignore_ascii_case("desc") {
        Ok(true)
    } else if trimmed.eq_ignore_ascii_case("asc") {
        Ok(false)
    } else {
        Err(ApiError::bad_request("order must be either 'asc' or 'desc'").with_trace_id(trace_id))
    }
}

fn parse_action_filter(raw: &str, trace_id: &str) -> Result<Vec<String>, ApiError> {
    let actions: Vec<String> = raw
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();
    if actions.is_empty() {
        return Err(ApiError::bad_request(
            "actions must include at least one non-empty action name",
        )
        .with_trace_id(trace_id));
    }
    if actions.len() > MAX_ACTION_FILTER_ITEMS {
        return Err(ApiError::bad_request(format!(
            "actions must not include more than {MAX_ACTION_FILTER_ITEMS} items"
        ))
        .with_trace_id(trace_id));
    }
    Ok(actions)
}
