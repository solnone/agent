//! Role 4 endpoints: Human-in-the-Loop approval queue and decision submission.

use axum::{
    Json,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use chrono::{DateTime, Utc};
use domain::{
    ActorType, ApprovalDecisionKind, ApprovalTask, IdempotencyBeginResult, NewAuditLog, UserRole,
    validate_human_decision,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::{
    error::ApiError,
    idempotency_guard::{
        canonical_request_hash, extract_optional_idempotency_key, replay_response,
    },
    middleware::{AuthenticatedUser, TraceId, require_role},
    state::AppState,
};

const APPROVAL_DECISION_SCOPE: &str = "api:approval:decision";
const IDEMPOTENCY_TTL_SECS: i64 = 86_400;

/// Serialized HITL approval task returned by approval APIs.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ApprovalTaskDto {
    pub id: Uuid,
    pub case_id: Uuid,
    pub required_role: String,
    pub status: String,
    pub decided_by: Option<Uuid>,
    pub decision: Option<String>,
    pub decision_note: Option<String>,
    pub decided_at: Option<DateTime<Utc>>,
    pub sla_due_at: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
}

impl From<ApprovalTask> for ApprovalTaskDto {
    fn from(t: ApprovalTask) -> Self {
        Self {
            id: t.id,
            case_id: t.case_id,
            required_role: t.required_role.as_str().to_owned(),
            status: t.status.as_str().to_owned(),
            decided_by: t.decided_by,
            decision: t.decision.map(|d| d.as_str().to_owned()),
            decision_note: t.decision_note,
            decided_at: t.decided_at,
            sla_due_at: t.sla_due_at,
            created_at: t.created_at,
        }
    }
}

/// Request payload for submitting a human reviewer decision.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ApprovalDecisionRequest {
    #[schema(value_type = String, example = "APPROVE")]
    pub decision: ApprovalDecisionKind,
    pub note: Option<String>,
}

/// Lists pending and escalated human approval tasks ordered by SLA deadline.
#[utoipa::path(
    get,
    path = "/api/v1/approvals",
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "Pending approval tasks", body = [ApprovalTaskDto]),
        (status = 403, description = "Forbidden role")
    )
)]
pub async fn list_pending_approvals(
    State(state): State<AppState>,
    AuthenticatedUser(user): AuthenticatedUser,
    TraceId(trace_id): TraceId,
) -> Result<Json<Vec<ApprovalTaskDto>>, ApiError> {
    require_role(
        &user,
        &[
            UserRole::RefundReviewer,
            UserRole::FinanceApprover,
            UserRole::Auditor,
            UserRole::Admin,
        ],
        &trace_id,
    )?;

    let tasks = state
        .approvals
        .list_pending()
        .await
        .map_err(|err| ApiError::from(err).with_trace_id(&trace_id))?;

    Ok(Json(tasks.into_iter().map(ApprovalTaskDto::from).collect()))
}

/// Submits a human approval decision (`APPROVE`, `REJECT`, `REQUEST_INFO`) with RBAC, Maker-Checker, and idempotency.
#[utoipa::path(
    post,
    path = "/api/v1/approvals/{task_id}/decision",
    params(("task_id" = Uuid, Path, description = "Approval task ID")),
    request_body = ApprovalDecisionRequest,
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "Decision recorded", body = ApprovalTaskDto),
        (status = 403, description = "Insufficient role or Maker-Checker violation"),
        (status = 404, description = "Task not found"),
        (status = 409, description = "Task already decided or idempotency conflict")
    )
)]
pub async fn submit_approval_decision(
    State(state): State<AppState>,
    AuthenticatedUser(user): AuthenticatedUser,
    TraceId(trace_id): TraceId,
    headers: HeaderMap,
    Path(task_id): Path<Uuid>,
    Json(req): Json<ApprovalDecisionRequest>,
) -> Result<Response, ApiError> {
    require_role(
        &user,
        &[
            UserRole::RefundReviewer,
            UserRole::FinanceApprover,
            UserRole::Admin,
        ],
        &trace_id,
    )?;

    let optional_idem_key =
        extract_optional_idempotency_key(&headers).map(|k| format!("{task_id}:{k}"));

    if let Some(ref idem_key) = optional_idem_key {
        let req_hash = canonical_request_hash(&req, &trace_id)?;
        if let IdempotencyBeginResult::Replay {
            response_status,
            response_body,
        } = state
            .idempotency
            .begin(
                APPROVAL_DECISION_SCOPE,
                idem_key,
                &req_hash,
                IDEMPOTENCY_TTL_SECS,
            )
            .await
            .map_err(|err| ApiError::from(err).with_trace_id(&trace_id))?
        {
            return Ok(replay_response(response_status, response_body));
        }
    }

    let outcome = process_approval_decision(&state, &user, &trace_id, task_id, req).await;
    match outcome {
        Ok(dto) => {
            if let Some(ref idem_key) = optional_idem_key {
                let body = serde_json::to_value(&dto).unwrap_or(serde_json::Value::Null);
                let _ = state
                    .idempotency
                    .complete(APPROVAL_DECISION_SCOPE, idem_key, 200, body)
                    .await;
            }
            Ok((StatusCode::OK, Json(dto)).into_response())
        }
        Err(err) => {
            if let Some(ref idem_key) = optional_idem_key {
                let _ = state
                    .idempotency
                    .release(APPROVAL_DECISION_SCOPE, idem_key)
                    .await;
            }
            Err(err)
        }
    }
}

async fn process_approval_decision(
    state: &AppState,
    user: &infrastructure::AuthClaims,
    trace_id: &str,
    task_id: Uuid,
    req: ApprovalDecisionRequest,
) -> Result<ApprovalTaskDto, ApiError> {
    let task = state
        .approvals
        .find_by_id(task_id)
        .await
        .map_err(|err| ApiError::from(err).with_trace_id(trace_id))?
        .ok_or_else(|| {
            ApiError::not_found(format!("approval task {task_id} not found"))
                .with_trace_id(trace_id)
        })?;

    let case = state
        .cases
        .find_by_id(task.case_id)
        .await
        .map_err(|err| ApiError::from(err).with_trace_id(trace_id))?
        .ok_or_else(|| {
            ApiError::not_found(format!("refund case {} not found", task.case_id))
                .with_trace_id(trace_id)
        })?;

    validate_human_decision(&task, user.sub, user.role, case.initiator_user_id)
        .map_err(|err| ApiError::from(err).with_trace_id(trace_id))?;

    // Dispatch to Temporal BEFORE mutating approval_tasks so validation rejection or
    // Temporal outage leaves the task Pending and retryable instead of split-brained.
    state
        .workflow_dispatcher
        .dispatch_human_decision(
            &case.workflow_id,
            task.id,
            user.sub,
            req.decision,
            req.note.as_deref(),
        )
        .await
        .map_err(|err| ApiError::from(err).with_trace_id(trace_id))?;

    let updated = match state
        .approvals
        .record_decision(task.id, user.sub, req.decision, req.note.clone())
        .await
    {
        Ok(saved) => saved,
        Err(domain::DomainError::Conflict(msg)) => {
            // Worker activity `apply_human_decision` may race ahead after Temporal accepts
            // the update; treat matching actor + decision as idempotent success.
            let latest = state
                .approvals
                .find_by_id(task.id)
                .await
                .map_err(|err| ApiError::from(err).with_trace_id(trace_id))?;
            match latest {
                Some(existing)
                    if existing.decided_by == Some(user.sub)
                        && existing.decision == Some(req.decision) =>
                {
                    existing
                }
                _ => {
                    return Err(
                        ApiError::from(domain::DomainError::Conflict(msg)).with_trace_id(trace_id)
                    );
                }
            }
        }
        Err(err) => return Err(ApiError::from(err).with_trace_id(trace_id)),
    };

    let _ = state
        .audit_logs
        .append(NewAuditLog {
            trace_id: trace_id.to_owned(),
            workflow_id: Some(case.workflow_id),
            entity_type: "approval_task".to_owned(),
            entity_id: task.id.to_string(),
            actor_type: ActorType::Human,
            actor_id: user.sub.to_string(),
            action: "HUMAN_APPROVAL_DECIDED".to_owned(),
            payload_json: json!({
                "case_id": case.id,
                "decision": req.decision.as_str(),
                "role": user.role.as_str(),
                "note": req.note,
            }),
        })
        .await;

    Ok(ApprovalTaskDto::from(updated))
}
