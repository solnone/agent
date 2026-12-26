//! Case evidence attachment metadata listing and raw content streaming endpoints.

use std::collections::HashSet;

use axum::{
    Json,
    extract::{Path, State},
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use chrono::{DateTime, Utc};
use domain::{CaseAttachment, RefundCase};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::{
    error::{ApiError, ErrorEnvelope},
    handlers::common::{ORDER_READ_ROLES, load_case},
    middleware::{AuthenticatedUser, TraceId, require_role},
    state::AppState,
};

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
