//! Refund case, transaction, and live workflow status lookup endpoints.

use std::str::FromStr;

use axum::{
    Json,
    extract::{Path, Query, State},
};
use chrono::{DateTime, Utc};
use domain::{CaseListFilter, RefundCase, RefundCaseStatus, RefundTransaction};
use serde::{Deserialize, Serialize};
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;
use workflows::WorkflowStatusSnapshot;

use crate::{
    error::ApiError,
    handlers::common::{APPROVAL_QUEUE_ROLES, ORDER_READ_ROLES, load_case, paginate_params},
    middleware::{AuthenticatedUser, TraceId, require_role},
    state::AppState,
};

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

    let (limit, offset) = paginate_params(
        query.limit,
        query.offset,
        DEFAULT_CASE_LIST_LIMIT,
        MAX_CASE_LIST_LIMIT,
    );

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
