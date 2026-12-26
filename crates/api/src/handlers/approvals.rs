//! Role 4 endpoints: Human-in-the-Loop approval queue and decision submission.

use std::collections::{HashMap, HashSet};

use axum::{
    Json,
    extract::{Path, Query, State},
    http::HeaderMap,
    response::Response,
};
use chrono::{DateTime, Utc};
use domain::{
    ActorType, ApprovalDecisionKind, ApprovalTask, CaseAttachment, NewAuditLog, RefundCase,
    validate_human_decision,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use crate::{
    error::{ApiError, ErrorEnvelope},
    handlers::common::{
        APPROVAL_DECISION_ROLES, APPROVAL_QUEUE_ROLES, DEFAULT_LIST_LIMIT, MAX_LIST_LIMIT,
        MAX_REVIEW_NOTE_CHARS, append_audit_logged, load_case, paginate_params,
        validate_bounded_text,
    },
    idempotency_guard::{extract_optional_idempotency_key, run_idempotent},
    middleware::{AuthenticatedUser, TraceId, require_role},
    state::AppState,
};

const APPROVAL_DECISION_SCOPE: &str = "api:approval:decision";

/// Pagination parameters for `GET /api/v1/approvals`.
#[derive(Debug, Clone, Deserialize, IntoParams)]
pub struct ApprovalQueueQuery {
    pub limit: Option<u64>,
    pub offset: Option<u64>,
}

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
    #[serde(default)]
    pub case_no: Option<String>,
    #[serde(default)]
    pub customer_line_id: Option<String>,
    #[serde(default)]
    pub requested_minor: Option<i64>,
    #[serde(default)]
    pub currency: Option<String>,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub risk_level: Option<String>,
    #[serde(default)]
    pub attachment_count: usize,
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
            case_no: None,
            customer_line_id: None,
            requested_minor: None,
            currency: None,
            reason: None,
            risk_level: None,
            attachment_count: 0,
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

/// Lists pending and escalated human approval tasks ordered by SLA deadline with pagination.
#[utoipa::path(
    get,
    path = "/api/v1/approvals",
    params(ApprovalQueueQuery),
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
    Query(query): Query<ApprovalQueueQuery>,
) -> Result<Json<Vec<ApprovalTaskDto>>, ApiError> {
    require_role(&user, APPROVAL_QUEUE_ROLES, &trace_id)?;

    let (limit, offset) = paginate_params(
        query.limit,
        query.offset,
        DEFAULT_LIST_LIMIT,
        MAX_LIST_LIMIT,
    );

    let tasks = state
        .approvals
        .list_pending_paginated(limit, offset)
        .await
        .map_err(|err| ApiError::from(err).with_trace_id(&trace_id))?;

    if tasks.is_empty() {
        return Ok(Json(Vec::new()));
    }

    let mut seen_case_ids = HashSet::with_capacity(tasks.len());
    let case_ids: Vec<Uuid> = tasks
        .iter()
        .filter_map(|t| seen_case_ids.insert(t.case_id).then_some(t.case_id))
        .collect();

    let loaded_cases = state
        .cases
        .find_by_ids(&case_ids)
        .await
        .map_err(|err| ApiError::from(err).with_trace_id(&trace_id))?;
    let cases_by_id: HashMap<Uuid, RefundCase> =
        loaded_cases.into_iter().map(|c| (c.id, c)).collect();

    let loaded_case_ids: Vec<Uuid> = cases_by_id.keys().copied().collect();
    let mut seen_wf_ids = HashSet::with_capacity(cases_by_id.len());
    let workflow_ids: Vec<String> = cases_by_id
        .values()
        .filter(|c| seen_wf_ids.insert(c.workflow_id.as_str()))
        .map(|c| c.workflow_id.clone())
        .collect();

    let (case_attachments, workflow_attachments) = tokio::try_join!(
        state.attachments.list_by_case_ids(&loaded_case_ids),
        state.attachments.list_by_workflow_ids(&workflow_ids),
    )
    .map_err(|err| ApiError::from(err).with_trace_id(&trace_id))?;

    let attachment_counts =
        count_attachments_by_case(&cases_by_id, &case_attachments, &workflow_attachments);

    let dtos = tasks
        .into_iter()
        .map(|task| {
            let case = cases_by_id.get(&task.case_id);
            let count = attachment_counts.get(&task.case_id).copied().unwrap_or(0);
            enrich_approval_dto(task, case, count)
        })
        .collect();

    Ok(Json(dtos))
}

fn count_attachments_by_case(
    cases_by_id: &HashMap<Uuid, RefundCase>,
    case_attachments: &[CaseAttachment],
    workflow_attachments: &[CaseAttachment],
) -> HashMap<Uuid, usize> {
    let mut unlinked_by_workflow: HashMap<&str, Vec<Uuid>> = HashMap::new();
    for att in workflow_attachments {
        if att.case_id.is_none() {
            unlinked_by_workflow
                .entry(att.workflow_id.as_str())
                .or_default()
                .push(att.id);
        }
    }

    let mut bound_by_case: HashMap<Uuid, HashSet<Uuid>> = HashMap::new();
    for att in case_attachments {
        if let Some(cid) = att.case_id {
            bound_by_case.entry(cid).or_default().insert(att.id);
        }
    }

    let mut counts = HashMap::with_capacity(cases_by_id.len());
    for (case_id, case) in cases_by_id {
        let mut seen: HashSet<Uuid> = bound_by_case.remove(case_id).unwrap_or_default();
        // Match collect_case_attachments: only active cases include unlinked workflow attachments.
        if !case.status.is_terminal()
            && let Some(unlinked_ids) = unlinked_by_workflow.get(case.workflow_id.as_str())
        {
            seen.extend(unlinked_ids.iter().copied());
        }
        counts.insert(*case_id, seen.len());
    }
    counts
}

fn enrich_approval_dto(
    task: ApprovalTask,
    case: Option<&RefundCase>,
    attachment_count: usize,
) -> ApprovalTaskDto {
    let mut dto = ApprovalTaskDto::from(task);
    if let Some(case) = case {
        dto.case_no = Some(case.case_no.clone());
        dto.customer_line_id = Some(case.customer_line_id.clone());
        dto.requested_minor = case.requested_amount.map(domain::Money::minor);
        dto.currency = case
            .requested_amount
            .map(|m| m.currency().as_str().to_owned());
        dto.reason.clone_from(&case.reason);
        dto.risk_level = Some(case.risk_level.as_str().to_owned());
        dto.attachment_count = attachment_count;
    }
    dto
}

/// Submits a human approval decision (`APPROVE`, `REJECT`, `REQUEST_INFO`) with RBAC, Maker-Checker, and idempotency.
#[utoipa::path(
    post,
    path = "/api/v1/approvals/{task_id}/decision",
    params(
        ("task_id" = Uuid, Path, description = "Approval task ID"),
        ("Idempotency-Key" = Option<String>, Header, description = "Optional client idempotency key"),
    ),
    request_body = ApprovalDecisionRequest,
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "Decision recorded", body = ApprovalTaskDto),
        (status = 401, description = "Unauthorized", body = ErrorEnvelope),
        (status = 403, description = "Insufficient role or Maker-Checker violation", body = ErrorEnvelope),
        (status = 404, description = "Task not found", body = ErrorEnvelope),
        (status = 409, description = "Task already decided or idempotency conflict", body = ErrorEnvelope)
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
    require_role(&user, APPROVAL_DECISION_ROLES, &trace_id)?;

    let optional_idem_key =
        extract_optional_idempotency_key(&headers).map(|k| format!("{task_id}:{}:{k}", user.sub));

    run_idempotent(
        state.idempotency.as_ref(),
        APPROVAL_DECISION_SCOPE,
        optional_idem_key.as_deref(),
        &req,
        &trace_id,
        || process_approval_decision(&state, &user, &trace_id, task_id, &req),
    )
    .await
}

async fn process_approval_decision(
    state: &AppState,
    user: &infrastructure::AuthClaims,
    trace_id: &str,
    task_id: Uuid,
    req: &ApprovalDecisionRequest,
) -> Result<ApprovalTaskDto, ApiError> {
    let note = validate_bounded_text(
        req.note.as_deref(),
        "note",
        MAX_REVIEW_NOTE_CHARS,
        false,
        trace_id,
    )?;

    let task = state
        .approvals
        .find_by_id(task_id)
        .await
        .map_err(|err| ApiError::from(err).with_trace_id(trace_id))?
        .ok_or_else(|| {
            ApiError::not_found(format!("approval task {task_id} not found"))
                .with_trace_id(trace_id)
        })?;

    let case = load_case(state, task.case_id, trace_id).await?;

    validate_human_decision(&task, user.sub, user.role, case.initiator_user_id)
        .map_err(|err| ApiError::from(err).with_trace_id(trace_id))?;

    // Dispatch to Temporal BEFORE mutating approval_tasks so validation rejection or
    // Temporal outage leaves the task Pending and retryable instead of split-brained.
    state
        .workflow_dispatcher
        .dispatch_human_decision(
            &case.workflow_id,
            trace_id,
            task.id,
            user.sub,
            req.decision,
            note.as_deref(),
        )
        .await
        .map_err(|err| ApiError::from(err).with_trace_id(trace_id))?;

    let updated = match state
        .approvals
        .record_decision(task.id, user.sub, req.decision, note.clone())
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

    append_audit_logged(
        state,
        NewAuditLog {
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
                "note": note,
            }),
        },
    )
    .await;

    Ok(ApprovalTaskDto::from(updated))
}
