//! Refund case lookup and tamper-evident audit log inspection/verification endpoints.

use axum::{
    Json,
    extract::{Path, Query, State},
};
use chrono::{DateTime, Utc};
use domain::{AuditLogEntry, RefundCase};
use infrastructure::verify_audit_chain;
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;
use workflows::WorkflowStatusSnapshot;

use crate::{
    error::ApiError,
    handlers::common::{APPROVAL_QUEUE_ROLES, AUDIT_READ_ROLES, ORDER_READ_ROLES, load_case},
    middleware::{AuthenticatedUser, TraceId, require_role},
    state::AppState,
};

const MAX_AUDIT_VERIFY_ENTRIES: u64 = 10_000;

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

/// Live `Temporal` workflow state returned by `GET /api/v1/workflows/{workflow_id}/status`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct WorkflowStatusResponse {
    pub workflow_id: String,
    pub customer_line_id: String,
    pub phase: String,
    pub case_id: Option<Uuid>,
    pub approval_task_id: Option<Uuid>,
    pub order_no: Option<String>,
    pub requested_amount_minor: Option<i64>,
    pub currency: Option<String>,
    pub sla_escalated: bool,
    pub clarification_turns: u32,
    pub reconcile_attempts: u32,
    pub last_message: Option<String>,
}

impl From<WorkflowStatusSnapshot> for WorkflowStatusResponse {
    fn from(s: WorkflowStatusSnapshot) -> Self {
        Self {
            workflow_id: s.workflow_id,
            customer_line_id: s.customer_line_id,
            phase: s.phase.as_str().to_owned(),
            case_id: s.case_id,
            approval_task_id: s.approval_task_id,
            order_no: s.order_no,
            requested_amount_minor: s.requested_amount_minor,
            currency: s.currency.map(|c| c.as_str().to_owned()),
            sla_escalated: s.sla_escalated,
            clarification_turns: s.clarification_turns,
            reconcile_attempts: s.reconcile_attempts,
            last_message: s.last_message,
        }
    }
}

/// Queries live `Temporal` workflow execution status.
#[utoipa::path(
    get,
    path = "/api/v1/workflows/{workflow_id}/status",
    params(("workflow_id" = String, Path, description = "Deterministic Temporal workflow ID")),
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "Live workflow status snapshot", body = WorkflowStatusResponse),
        (status = 403, description = "Forbidden role"),
        (status = 404, description = "Workflow not found or Temporal disabled")
    )
)]
pub async fn get_workflow_status(
    State(state): State<AppState>,
    AuthenticatedUser(user): AuthenticatedUser,
    TraceId(trace_id): TraceId,
    Path(workflow_id): Path<String>,
) -> Result<Json<WorkflowStatusResponse>, ApiError> {
    require_role(&user, APPROVAL_QUEUE_ROLES, &trace_id)?;

    let snapshot = state
        .workflow_dispatcher
        .query_status(&workflow_id)
        .await
        .map_err(|err| ApiError::from(err).with_trace_id(&trace_id))?
        .ok_or_else(|| {
            ApiError::not_found(format!("workflow '{workflow_id}' not found"))
                .with_trace_id(&trace_id)
        })?;

    Ok(Json(WorkflowStatusResponse::from(snapshot)))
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
    AuthenticatedUser(user): AuthenticatedUser,
    TraceId(trace_id): TraceId,
    Path(case_id): Path<Uuid>,
) -> Result<Json<RefundCaseDto>, ApiError> {
    require_role(&user, ORDER_READ_ROLES, &trace_id)?;

    let case = load_case(&state, case_id, &trace_id).await?;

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
    require_role(&user, AUDIT_READ_ROLES, &trace_id)?;

    let entries = match (query.entity_type.as_deref(), query.entity_id.as_deref()) {
        (Some(etype), Some(eid)) => {
            let etype = etype.trim();
            let eid = eid.trim();
            if etype.is_empty() || eid.is_empty() {
                return Err(ApiError::bad_request(
                    "entity_type and entity_id must not be empty when filtering",
                )
                .with_trace_id(&trace_id));
            }
            state.audit_logs.list_by_entity(etype, eid).await
        }
        (Some(_), None) | (None, Some(_)) => {
            return Err(ApiError::bad_request(
                "entity_type and entity_id must both be provided when filtering",
            )
            .with_trace_id(&trace_id));
        }
        (None, None) => {
            let limit = query.limit.unwrap_or(200).min(1000);
            state.audit_logs.list_all_ordered(limit).await
        }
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
    require_role(&user, AUDIT_READ_ROLES, &trace_id)?;

    let entries = state
        .audit_logs
        .list_all_ordered(MAX_AUDIT_VERIFY_ENTRIES + 1)
        .await
        .map_err(|err| ApiError::from(err).with_trace_id(&trace_id))?;

    if u64::try_from(entries.len()).unwrap_or(u64::MAX) > MAX_AUDIT_VERIFY_ENTRIES {
        return Err(ApiError::new(
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            "AUDIT_VERIFY_LIMIT_EXCEEDED",
            format!("audit log exceeds single-pass verification limit of {MAX_AUDIT_VERIFY_ENTRIES} entries"),
        )
        .with_trace_id(&trace_id));
    }

    verify_audit_chain(&entries).map_err(|err| ApiError::from(err).with_trace_id(&trace_id))?;

    Ok(Json(AuditVerifyResponse {
        valid: true,
        checked_entries: entries.len(),
    }))
}
