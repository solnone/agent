//! Refund case lookup and tamper-evident audit log inspection/verification endpoints.

use axum::{
    Json,
    extract::{Path, Query, State},
};
use chrono::{DateTime, Utc};
use domain::{AuditLogEntry, RefundCase, UserRole};
use infrastructure::verify_audit_chain;
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use crate::{
    error::ApiError,
    middleware::{AuthenticatedUser, TraceId, require_role},
    state::AppState,
};

/// Serialized refund case returned by `GET /api/v1/cases/{case_id}`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct RefundCaseDto {
    pub id: Uuid,
    pub case_no: String,
    pub order_id: Option<Uuid>,
    pub workflow_id: String,
    pub customer_line_id: String,
    pub requested_minor: Option<i64>,
    pub currency: Option<String>,
    pub reason: Option<String>,
    pub status: String,
    pub risk_level: String,
    pub version: i32,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl From<RefundCase> for RefundCaseDto {
    fn from(c: RefundCase) -> Self {
        Self {
            id: c.id,
            case_no: c.case_no,
            order_id: c.order_id,
            workflow_id: c.workflow_id,
            customer_line_id: c.customer_line_id,
            requested_minor: c.requested_amount.map(domain::Money::minor),
            currency: c.requested_amount.map(|m| m.currency().as_str().to_owned()),
            reason: c.reason,
            status: c.status.as_str().to_owned(),
            risk_level: c.risk_level.as_str().to_owned(),
            version: c.version,
            created_at: c.created_at,
            updated_at: c.updated_at,
        }
    }
}

/// Serialized immutable audit log entry.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AuditLogDto {
    pub id: i64,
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

/// Query parameters for filtering audit log records.
#[derive(Debug, Clone, Deserialize, IntoParams)]
pub struct AuditLogQuery {
    pub entity_type: Option<String>,
    pub entity_id: Option<String>,
    pub limit: Option<u64>,
}

/// Verification summary returned by `GET /api/v1/audit-logs/verify`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct AuditVerifyResponse {
    pub valid: bool,
    pub checked_entries: usize,
}

/// Fetches a refund case by ID.
#[utoipa::path(
    get,
    path = "/api/v1/cases/{case_id}",
    params(("case_id" = Uuid, Path, description = "Refund case ID")),
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "Refund case found", body = RefundCaseDto),
        (status = 404, description = "Case not found")
    )
)]
pub async fn get_case(
    State(state): State<AppState>,
    AuthenticatedUser(_user): AuthenticatedUser,
    TraceId(trace_id): TraceId,
    Path(case_id): Path<Uuid>,
) -> Result<Json<RefundCaseDto>, ApiError> {
    let case = state
        .cases
        .find_by_id(case_id)
        .await
        .map_err(|err| ApiError::from(err).with_trace_id(&trace_id))?
        .ok_or_else(|| {
            ApiError::not_found(format!("refund case {case_id} not found")).with_trace_id(&trace_id)
        })?;

    Ok(Json(RefundCaseDto::from(case)))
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
    require_role(
        &user,
        &[
            UserRole::Auditor,
            UserRole::FinanceApprover,
            UserRole::Admin,
        ],
        &trace_id,
    )?;

    let entries = if let (Some(etype), Some(eid)) =
        (query.entity_type.as_deref(), query.entity_id.as_deref())
    {
        state.audit_logs.list_by_entity(etype, eid).await
    } else {
        let limit = query.limit.unwrap_or(200).min(1000);
        state.audit_logs.list_all_ordered(limit).await
    }
    .map_err(|err| ApiError::from(err).with_trace_id(&trace_id))?;

    Ok(Json(entries.into_iter().map(AuditLogDto::from).collect()))
}

/// Verifies cryptographic hash-chain continuity across persisted audit logs.
#[utoipa::path(
    get,
    path = "/api/v1/audit-logs/verify",
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "Audit chain valid", body = AuditVerifyResponse),
        (status = 403, description = "Forbidden role"),
        (status = 500, description = "Audit tampering detected")
    )
)]
pub async fn verify_audit_logs(
    State(state): State<AppState>,
    AuthenticatedUser(user): AuthenticatedUser,
    TraceId(trace_id): TraceId,
) -> Result<Json<AuditVerifyResponse>, ApiError> {
    require_role(
        &user,
        &[
            UserRole::Auditor,
            UserRole::FinanceApprover,
            UserRole::Admin,
        ],
        &trace_id,
    )?;

    let entries = state
        .audit_logs
        .list_all_ordered(10_000)
        .await
        .map_err(|err| ApiError::from(err).with_trace_id(&trace_id))?;

    verify_audit_chain(&entries).map_err(|err| ApiError::from(err).with_trace_id(&trace_id))?;

    Ok(Json(AuditVerifyResponse {
        valid: true,
        checked_entries: entries.len(),
    }))
}
