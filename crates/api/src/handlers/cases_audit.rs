//! Refund case lookup and tamper-evident audit log inspection/verification endpoints.

use std::{collections::HashSet, str::FromStr};

use axum::{
    Json,
    extract::{Path, Query, State},
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use chrono::{DateTime, Utc};
use domain::{
    AuditLogEntry, CaseAttachment, CaseListFilter, RefundCase, RefundCaseStatus, RefundTransaction,
};
use infrastructure::{verify_audit_log_window_with_key, verify_audit_shard_window_with_key};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;
use workflows::WorkflowStatusSnapshot;

use crate::{
    error::{ApiError, ErrorEnvelope},
    handlers::common::{APPROVAL_QUEUE_ROLES, AUDIT_READ_ROLES, ORDER_READ_ROLES, load_case},
    middleware::{AuthenticatedUser, TraceId, require_role},
    state::AppState,
};

const AUDIT_VERIFY_BATCH_SIZE: u64 = 1_000;
const DEFAULT_AUDIT_VERIFY_MAX_ENTRIES: u64 = 10_000;
const MAX_AUDIT_VERIFY_ENTRIES: u64 = 20_000;
const DEFAULT_AUDIT_LIST_LIMIT: u64 = 200;
const MAX_AUDIT_LIST_LIMIT: u64 = 1_000;
const DEFAULT_CASE_LIST_LIMIT: u64 = 100;
const MAX_CASE_LIST_LIMIT: u64 = 500;

/// Filter and pagination parameters for `GET /api/v1/cases`.
#[derive(Debug, Clone, Deserialize, IntoParams)]
pub struct CaseListQuery {
    pub status: Option<String>,
    pub customer_line_id: Option<String>,
    pub limit: Option<u64>,
    pub offset: Option<u64>,
}

/// Serialized payment gateway refund transaction returned by `GET /api/v1/cases/{case_id}/transactions`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct RefundTransactionDto {
    pub id: Uuid,
    pub case_id: Uuid,
    pub provider_idempotency_key: String,
    pub amount_minor: i64,
    pub currency: String,
    pub status: String,
    pub provider_tx_id: Option<String>,
    pub failure_reason: Option<String>,
    pub attempt_count: i32,
    pub last_reconciled_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl From<RefundTransaction> for RefundTransactionDto {
    fn from(tx: RefundTransaction) -> Self {
        Self {
            id: tx.id,
            case_id: tx.case_id,
            provider_idempotency_key: tx.provider_idempotency_key,
            amount_minor: tx.amount.minor(),
            currency: tx.amount.currency().as_str().to_owned(),
            status: tx.status.as_str().to_owned(),
            provider_tx_id: tx.provider_tx_id,
            failure_reason: tx.failure_reason,
            attempt_count: tx.attempt_count,
            last_reconciled_at: tx.last_reconciled_at,
            created_at: tx.created_at,
            updated_at: tx.updated_at,
        }
    }
}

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
    pub pending_message_count: usize,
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
            pending_message_count: s.pending_message_count,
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

/// Lists refund cases matching optional status and customer filters with pagination.
#[utoipa::path(
    get,
    path = "/api/v1/cases",
    params(CaseListQuery),
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "Filtered refund cases", body = [RefundCaseDto]),
        (status = 400, description = "Invalid status filter"),
        (status = 403, description = "Forbidden role")
    )
)]
pub async fn list_cases(
    State(state): State<AppState>,
    AuthenticatedUser(user): AuthenticatedUser,
    TraceId(trace_id): TraceId,
    Query(query): Query<CaseListQuery>,
) -> Result<Json<Vec<RefundCaseDto>>, ApiError> {
    require_role(&user, APPROVAL_QUEUE_ROLES, &trace_id)?;

    let status = query
        .status
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(RefundCaseStatus::from_str)
        .transpose()
        .map_err(|err| ApiError::from(err).with_trace_id(&trace_id))?;

    let limit = query
        .limit
        .unwrap_or(DEFAULT_CASE_LIST_LIMIT)
        .clamp(1, MAX_CASE_LIST_LIMIT);
    let offset = query.offset.unwrap_or(0);

    let cases = state
        .cases
        .list_filtered(CaseListFilter {
            status,
            customer_line_id: query.customer_line_id,
            limit,
            offset,
        })
        .await
        .map_err(|err| ApiError::from(err).with_trace_id(&trace_id))?;

    Ok(Json(cases.into_iter().map(RefundCaseDto::from).collect()))
}

/// Lists payment gateway refund transactions associated with a refund case.
#[utoipa::path(
    get,
    path = "/api/v1/cases/{case_id}/transactions",
    params(("case_id" = Uuid, Path, description = "Refund case ID")),
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "Case refund transactions", body = [RefundTransactionDto]),
        (status = 403, description = "Forbidden role"),
        (status = 404, description = "Case not found")
    )
)]
pub async fn list_case_transactions(
    State(state): State<AppState>,
    AuthenticatedUser(user): AuthenticatedUser,
    TraceId(trace_id): TraceId,
    Path(case_id): Path<Uuid>,
) -> Result<Json<Vec<RefundTransactionDto>>, ApiError> {
    require_role(&user, ORDER_READ_ROLES, &trace_id)?;
    let _case = load_case(&state, case_id, &trace_id).await?;

    let txs = state
        .refund_txs
        .list_by_case(case_id)
        .await
        .map_err(|err| ApiError::from(err).with_trace_id(&trace_id))?;

    Ok(Json(
        txs.into_iter().map(RefundTransactionDto::from).collect(),
    ))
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
    Ok(actions)
}

/// Serialized metadata for a customer-uploaded evidence attachment.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct CaseAttachmentDto {
    pub id: Uuid,
    pub case_id: Option<Uuid>,
    pub workflow_id: String,
    pub customer_line_id: String,
    pub line_message_id: String,
    pub content_type: String,
    pub size_bytes: i64,
    pub sha256: String,
    pub created_at: DateTime<Utc>,
}

impl From<CaseAttachment> for CaseAttachmentDto {
    fn from(a: CaseAttachment) -> Self {
        Self {
            id: a.id,
            case_id: a.case_id,
            workflow_id: a.workflow_id,
            customer_line_id: a.customer_line_id,
            line_message_id: a.line_message_id,
            content_type: a.content_type,
            size_bytes: a.size_bytes,
            sha256: a.sha256,
            created_at: a.created_at,
        }
    }
}

pub(crate) async fn collect_case_attachments(
    state: &AppState,
    case: &RefundCase,
    trace_id: &str,
) -> Result<Vec<CaseAttachment>, ApiError> {
    let mut combined = state
        .attachments
        .list_by_case(case.id)
        .await
        .map_err(|err| ApiError::from(err).with_trace_id(trace_id))?;
    let wf_attachments = state
        .attachments
        .list_by_workflow(&case.workflow_id)
        .await
        .map_err(|err| ApiError::from(err).with_trace_id(trace_id))?;

    let mut seen: HashSet<Uuid> = combined.iter().map(|a| a.id).collect();
    let include_unlinked = !case.status.is_terminal();
    for att in wf_attachments {
        // Include unlinked workflow attachments only while the case is active so closed
        // cases sharing a reused workflow_id do not inherit later unlinked uploads.
        let matches_case =
            att.case_id == Some(case.id) || (include_unlinked && att.case_id.is_none());
        if matches_case && seen.insert(att.id) {
            combined.push(att);
        }
    }
    combined.sort_by_key(|a| (a.created_at, a.id));
    Ok(combined)
}

/// Lists evidence attachments linked to a refund case or its originating workflow.
#[utoipa::path(
    get,
    path = "/api/v1/cases/{case_id}/attachments",
    params(("case_id" = Uuid, Path, description = "Refund case ID")),
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "Case attachments", body = [CaseAttachmentDto]),
        (status = 403, description = "Forbidden role"),
        (status = 404, description = "Case not found")
    )
)]
pub async fn list_case_attachments(
    State(state): State<AppState>,
    AuthenticatedUser(user): AuthenticatedUser,
    TraceId(trace_id): TraceId,
    Path(case_id): Path<Uuid>,
) -> Result<Json<Vec<CaseAttachmentDto>>, ApiError> {
    require_role(&user, ORDER_READ_ROLES, &trace_id)?;
    let case = load_case(&state, case_id, &trace_id).await?;
    let combined = collect_case_attachments(&state, &case, &trace_id).await?;

    Ok(Json(
        combined.into_iter().map(CaseAttachmentDto::from).collect(),
    ))
}

/// Streams raw bytes for a validated case evidence attachment (`ORDER_READ_ROLES` only).
#[utoipa::path(
    get,
    path = "/api/v1/attachments/{attachment_id}/content",
    params(("attachment_id" = Uuid, Path, description = "Attachment ID")),
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "Attachment binary content (image/jpeg, image/png, image/webp, image/gif)", content_type = "image/*"),
        (status = 401, description = "Unauthorized", body = ErrorEnvelope),
        (status = 403, description = "Forbidden role", body = ErrorEnvelope),
        (status = 404, description = "Attachment not found", body = ErrorEnvelope)
    )
)]
pub async fn get_attachment_content(
    State(state): State<AppState>,
    AuthenticatedUser(user): AuthenticatedUser,
    TraceId(trace_id): TraceId,
    Path(attachment_id): Path<Uuid>,
) -> Result<Response, ApiError> {
    require_role(&user, ORDER_READ_ROLES, &trace_id)?;

    let attachment = state
        .attachments
        .find_by_id(attachment_id)
        .await
        .map_err(|err| ApiError::from(err).with_trace_id(&trace_id))?
        .ok_or_else(|| {
            ApiError::not_found(format!("attachment {attachment_id} not found"))
                .with_trace_id(&trace_id)
        })?;

    let bytes = state
        .attachment_storage
        .get(&attachment.storage_key)
        .await
        .map_err(|err| ApiError::from(err).with_trace_id(&trace_id))?
        .ok_or_else(|| {
            ApiError::not_found(format!("attachment {attachment_id} content missing"))
                .with_trace_id(&trace_id)
        })?;

    let content_type = HeaderValue::from_str(&attachment.content_type)
        .unwrap_or_else(|_| HeaderValue::from_static("application/octet-stream"));

    Ok((
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, content_type),
            (
                header::CONTENT_DISPOSITION,
                HeaderValue::from_static("inline"),
            ),
            (
                header::X_CONTENT_TYPE_OPTIONS,
                HeaderValue::from_static("nosniff"),
            ),
            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
        ],
        bytes,
    )
        .into_response())
}
