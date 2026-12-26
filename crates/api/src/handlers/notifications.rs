//! Customer notification outbox inspection and manual retry endpoints.

use std::str::FromStr;

use axum::{
    Json,
    extract::{Path, Query, State},
};
use chrono::{DateTime, Utc};
use domain::{
    ActorType, NewAuditLog, NotificationListFilter, NotificationOutboxEntry, NotificationStatus,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use crate::{
    error::ApiError,
    handlers::common::{
        APPROVAL_DECISION_ROLES, APPROVAL_QUEUE_ROLES, ORDER_READ_ROLES, append_audit_logged,
        load_case, paginate_params,
    },
    middleware::{AuthenticatedUser, TraceId, require_role},
    state::AppState,
};

const DEFAULT_NOTIFICATION_LIST_LIMIT: u64 = 100;
const MAX_NOTIFICATION_LIST_LIMIT: u64 = 500;
const MANUAL_RETRY_EXTRA_ATTEMPTS: i32 = 3;

/// Query filters and pagination for `GET /api/v1/notifications`.
#[derive(Debug, Clone, Deserialize, IntoParams)]
pub struct NotificationListQuery {
    pub status: Option<String>,
    pub case_id: Option<Uuid>,
    pub recipient_id: Option<String>,
    pub limit: Option<u64>,
    pub offset: Option<u64>,
}

/// Serialized durable notification outbox record returned by notification APIs.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct NotificationOutboxDto {
    pub id: Uuid,
    pub dedupe_key: String,
    pub case_id: Option<Uuid>,
    pub workflow_id: Option<String>,
    pub trace_id: String,
    pub channel: String,
    pub event_kind: String,
    pub recipient_id: String,
    pub message: String,
    pub status: String,
    pub attempt_count: i32,
    pub max_attempts: i32,
    pub next_attempt_at: DateTime<Utc>,
    pub locked_until: Option<DateTime<Utc>>,
    pub last_error: Option<String>,
    pub delivered_via: Option<String>,
    pub sent_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl From<NotificationOutboxEntry> for NotificationOutboxDto {
    fn from(entry: NotificationOutboxEntry) -> Self {
        Self {
            id: entry.id,
            dedupe_key: entry.dedupe_key,
            case_id: entry.case_id,
            workflow_id: entry.workflow_id,
            trace_id: entry.trace_id,
            channel: entry.channel.as_str().to_owned(),
            event_kind: entry.event_kind.as_str().to_owned(),
            recipient_id: entry.recipient_id,
            message: entry.message,
            status: entry.status.as_str().to_owned(),
            attempt_count: entry.attempt_count,
            max_attempts: entry.max_attempts,
            next_attempt_at: entry.next_attempt_at,
            locked_until: entry.locked_until,
            last_error: entry.last_error,
            delivered_via: entry.delivered_via,
            sent_at: entry.sent_at,
            created_at: entry.created_at,
            updated_at: entry.updated_at,
        }
    }
}

/// Lists notification outbox records matching optional status, case, and recipient filters.
#[utoipa::path(
    get,
    path = "/api/v1/notifications",
    params(NotificationListQuery),
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "Filtered notification outbox records", body = [NotificationOutboxDto]),
        (status = 400, description = "Invalid status filter"),
        (status = 403, description = "Forbidden role")
    )
)]
pub async fn list_notifications(
    State(state): State<AppState>,
    AuthenticatedUser(user): AuthenticatedUser,
    TraceId(trace_id): TraceId,
    Query(query): Query<NotificationListQuery>,
) -> Result<Json<Vec<NotificationOutboxDto>>, ApiError> {
    require_role(&user, APPROVAL_QUEUE_ROLES, &trace_id)?;

    let status = query
        .status
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(NotificationStatus::from_str)
        .transpose()
        .map_err(|err| ApiError::from(err).with_trace_id(&trace_id))?;

    let (limit, offset) = paginate_params(
        query.limit,
        query.offset,
        DEFAULT_NOTIFICATION_LIST_LIMIT,
        MAX_NOTIFICATION_LIST_LIMIT,
    );

    let items = state
        .notification_outbox
        .list_filtered(NotificationListFilter {
            status,
            case_id: query.case_id,
            recipient_id: query.recipient_id,
            limit,
            offset,
        })
        .await
        .map_err(|err| ApiError::from(err).with_trace_id(&trace_id))?;

    Ok(Json(
        items.into_iter().map(NotificationOutboxDto::from).collect(),
    ))
}

/// Lists all durable customer notification records associated with a refund case.
#[utoipa::path(
    get,
    path = "/api/v1/cases/{case_id}/notifications",
    params(("case_id" = Uuid, Path, description = "Refund case ID")),
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "Case customer notifications", body = [NotificationOutboxDto]),
        (status = 403, description = "Forbidden role"),
        (status = 404, description = "Case not found")
    )
)]
pub async fn list_case_notifications(
    State(state): State<AppState>,
    AuthenticatedUser(user): AuthenticatedUser,
    TraceId(trace_id): TraceId,
    Path(case_id): Path<Uuid>,
) -> Result<Json<Vec<NotificationOutboxDto>>, ApiError> {
    require_role(&user, ORDER_READ_ROLES, &trace_id)?;
    let _case = load_case(&state, case_id, &trace_id).await?;

    let items = state
        .notification_outbox
        .list_by_case(case_id)
        .await
        .map_err(|err| ApiError::from(err).with_trace_id(&trace_id))?;

    Ok(Json(
        items.into_iter().map(NotificationOutboxDto::from).collect(),
    ))
}

/// Requeues a pending or dead-lettered notification and attempts immediate delivery.
#[utoipa::path(
    post,
    path = "/api/v1/notifications/{notification_id}/retry",
    params(("notification_id" = Uuid, Path, description = "Notification outbox entry ID")),
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "Notification retry attempted", body = NotificationOutboxDto),
        (status = 403, description = "Forbidden role"),
        (status = 404, description = "Notification not found"),
        (status = 409, description = "Notification already delivered or currently leased")
    )
)]
pub async fn retry_notification(
    State(state): State<AppState>,
    AuthenticatedUser(actor): AuthenticatedUser,
    TraceId(trace_id): TraceId,
    Path(notification_id): Path<Uuid>,
) -> Result<Json<NotificationOutboxDto>, ApiError> {
    require_role(&actor, APPROVAL_DECISION_ROLES, &trace_id)?;

    let requeued = state
        .notification_outbox
        .requeue_for_retry(notification_id, Utc::now(), MANUAL_RETRY_EXTRA_ATTEMPTS)
        .await
        .map_err(|err| ApiError::from(err).with_trace_id(&trace_id))?;

    let (entity_type, entity_id) = match requeued.case_id {
        Some(cid) => ("refund_case".to_owned(), cid.to_string()),
        None => ("notification_outbox".to_owned(), requeued.id.to_string()),
    };
    append_audit_logged(
        &state,
        NewAuditLog {
            trace_id: trace_id.clone(),
            workflow_id: requeued.workflow_id.clone(),
            entity_type,
            entity_id,
            actor_type: ActorType::Human,
            actor_id: actor.sub.to_string(),
            action: "CUSTOMER_NOTIFICATION_RETRY_REQUESTED".to_owned(),
            payload_json: json!({
                "notification_id": requeued.id,
                "dedupe_key": requeued.dedupe_key,
                "event_kind": requeued.event_kind.as_str(),
                "actor_role": actor.role.as_str(),
                "max_attempts": requeued.max_attempts,
            }),
        },
    )
    .await;

    let result = state
        .notification_outbox_service("api-notification-retry")
        .deliver_now(requeued.id, None)
        .await
        .map_err(|err| ApiError::from(err).with_trace_id(&trace_id))?;

    Ok(Json(NotificationOutboxDto::from(result.into_entry())))
}
