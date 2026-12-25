//! Finance/Admin manual resolution endpoint for `FailedManualReview` refund cases.

use axum::{
    Json,
    extract::{Path, State},
    http::HeaderMap,
    response::Response,
};
use chrono::{Duration, Utc};
use domain::{
    ActorType, ManualResolutionKind, ManualResolveCaseCommand, NewAuditLog, NewNotificationOutbox,
    NotificationChannel, NotificationEventKind, RefundCase, canonical_case_notification_dedupe_key,
    notification_templates,
};
use infrastructure::DeliveryAttemptResult;
use serde::{Deserialize, Serialize};
use serde_json::json;
use tracing::warn;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::{
    error::{ApiError, ErrorEnvelope},
    handlers::{
        cases_audit::RefundCaseDto,
        common::{MANUAL_RESOLUTION_ROLES, load_case},
    },
    idempotency_guard::{extract_required_idempotency_key, run_idempotent},
    middleware::{AuthenticatedUser, TraceId, require_role},
    state::AppState,
};

const MANUAL_RESOLUTION_SCOPE: &str = "api:case:manual_resolution";
const MAX_MANUAL_REFERENCE_CHARS: usize = 128;
const MAX_MANUAL_NOTE_CHARS: usize = 500;

/// Request payload for resolving a `FailedManualReview` case manually.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ManualResolveCaseRequest {
    #[schema(value_type = String, example = "MARK_REFUNDED")]
    pub resolution: ManualResolutionKind,
    pub manual_reference: Option<String>,
    pub note: Option<String>,
    pub notify_customer: Option<bool>,
}

/// Response returned after atomically resolving a `FailedManualReview` case.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct ManualResolveCaseResponse {
    pub case: RefundCaseDto,
    pub order_status: Option<String>,
    pub order_refunded_minor: Option<i64>,
    pub customer_notified: bool,
    pub notification_id: Option<Uuid>,
    pub notification_status: Option<String>,
}

struct ValidatedManualRequest {
    manual_reference: Option<String>,
    note: Option<String>,
    notify_customer: bool,
}

fn validate_optional_bounded(
    raw: Option<&str>,
    field: &str,
    max_chars: usize,
    required: bool,
    trace_id: &str,
) -> Result<Option<String>, ApiError> {
    let trimmed = raw.map(str::trim).filter(|s| !s.is_empty());
    let Some(val) = trimmed else {
        if required {
            return Err(
                ApiError::bad_request(format!("{field} is required for this resolution"))
                    .with_trace_id(trace_id),
            );
        }
        return Ok(None);
    };
    if val.chars().count() > max_chars {
        return Err(ApiError::bad_request(format!(
            "{field} must not exceed {max_chars} characters"
        ))
        .with_trace_id(trace_id));
    }
    Ok(Some(val.to_owned()))
}

fn validate_manual_request(
    req: &ManualResolveCaseRequest,
    trace_id: &str,
) -> Result<ValidatedManualRequest, ApiError> {
    let (ref_required, note_required) = match req.resolution {
        ManualResolutionKind::MarkRefunded => (true, false),
        ManualResolutionKind::CloseRejected => (false, true),
    };
    let manual_reference = validate_optional_bounded(
        req.manual_reference.as_deref(),
        "manual_reference",
        MAX_MANUAL_REFERENCE_CHARS,
        ref_required,
        trace_id,
    )?;
    let note = validate_optional_bounded(
        req.note.as_deref(),
        "note",
        MAX_MANUAL_NOTE_CHARS,
        note_required,
        trace_id,
    )?;
    Ok(ValidatedManualRequest {
        manual_reference,
        note,
        notify_customer: req.notify_customer.unwrap_or(true),
    })
}

fn format_resolution_message(
    case: &RefundCase,
    resolution: ManualResolutionKind,
    validated: &ValidatedManualRequest,
) -> String {
    match resolution {
        ManualResolutionKind::MarkRefunded => {
            notification_templates::manual_resolution_refunded_message(
                &case.case_no,
                validated.manual_reference.as_deref(),
            )
        }
        ManualResolutionKind::CloseRejected => {
            notification_templates::manual_resolution_rejected_message(
                &case.case_no,
                validated.note.as_deref(),
            )
        }
    }
}

/// Atomically settles or rejects a `FailedManualReview` case (`FINANCE_APPROVER` / `ADMIN` only).
#[utoipa::path(
    post,
    path = "/api/v1/cases/{case_id}/manual-resolution",
    params(
        ("case_id" = Uuid, Path, description = "Refund case ID"),
        ("Idempotency-Key" = String, Header, description = "Client idempotency key"),
    ),
    request_body = ManualResolveCaseRequest,
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "Manual resolution applied", body = ManualResolveCaseResponse),
        (status = 400, description = "Missing Idempotency-Key or invalid request", body = ErrorEnvelope),
        (status = 401, description = "Unauthorized", body = ErrorEnvelope),
        (status = 403, description = "Forbidden role or Maker-Checker violation", body = ErrorEnvelope),
        (status = 404, description = "Case not found", body = ErrorEnvelope),
        (status = 409, description = "Case not in FAILED_MANUAL_REVIEW, already settled, or has an unresolved/succeeded gateway transaction", body = ErrorEnvelope)
    )
)]
pub async fn resolve_manual_review_case(
    State(state): State<AppState>,
    AuthenticatedUser(actor): AuthenticatedUser,
    TraceId(trace_id): TraceId,
    headers: HeaderMap,
    Path(case_id): Path<Uuid>,
    Json(req): Json<ManualResolveCaseRequest>,
) -> Result<Response, ApiError> {
    require_role(&actor, MANUAL_RESOLUTION_ROLES, &trace_id)?;
    let idem_key = extract_required_idempotency_key(&headers, &trace_id)?;
    let scoped_key = format!("{case_id}:{idem_key}");

    run_idempotent(
        state.idempotency.as_ref(),
        MANUAL_RESOLUTION_SCOPE,
        Some(&scoped_key),
        &req,
        &trace_id,
        || process_manual_resolution(&state, &actor, &trace_id, case_id, &req),
    )
    .await
}

async fn process_manual_resolution(
    state: &AppState,
    actor: &infrastructure::AuthClaims,
    trace_id: &str,
    case_id: Uuid,
    req: &ManualResolveCaseRequest,
) -> Result<ManualResolveCaseResponse, ApiError> {
    let validated = validate_manual_request(req, trace_id)?;
    let case = load_case(state, case_id, trace_id).await?;

    if case.initiator_user_id == Some(actor.sub) {
        return Err(ApiError::forbidden(
            "maker-checker violation: cannot resolve own initiated case",
        )
        .with_trace_id(trace_id));
    }

    case.status
        .resolve_manually(req.resolution)
        .map_err(|err| ApiError::from(err).with_trace_id(trace_id))?;

    let audit_entry = NewAuditLog {
        trace_id: trace_id.to_owned(),
        workflow_id: Some(case.workflow_id.clone()),
        entity_type: "refund_case".to_owned(),
        entity_id: case.id.to_string(),
        actor_type: ActorType::Human,
        actor_id: actor.sub.to_string(),
        action: "MANUAL_REVIEW_CASE_RESOLVED".to_owned(),
        payload_json: json!({
            "case_no": case.case_no,
            "resolution": req.resolution.as_str(),
            "manual_reference": validated.manual_reference,
            "note": validated.note,
            "amount_minor": case.requested_amount.map(domain::Money::minor),
            "currency": case.requested_amount.map(|m| m.currency().as_str()),
            "actor_role": actor.role.as_str(),
        }),
    };

    let outbox_notification = if validated.notify_customer {
        let event_kind = match req.resolution {
            ManualResolutionKind::MarkRefunded => NotificationEventKind::ManualResolutionRefunded,
            ManualResolutionKind::CloseRejected => NotificationEventKind::ManualResolutionRejected,
        };
        let message = format_resolution_message(&case, req.resolution, &validated);
        Some(NewNotificationOutbox {
            dedupe_key: canonical_case_notification_dedupe_key(case.id, event_kind),
            case_id: Some(case.id),
            workflow_id: Some(case.workflow_id.clone()),
            trace_id: trace_id.to_owned(),
            channel: NotificationChannel::Line,
            event_kind,
            recipient_id: case.customer_line_id.clone(),
            message,
            max_attempts: state.notification_outbox_config.max_attempts.max(1),
            next_attempt_at: Utc::now() + Duration::seconds(5),
        })
    } else {
        None
    };

    let outcome = state
        .settlement
        .resolve_manual_review(ManualResolveCaseCommand {
            case_id,
            resolution: req.resolution,
            audit_entry: Some(audit_entry),
            outbox_notification,
        })
        .await
        .map_err(|err| ApiError::from(err).with_trace_id(trace_id))?;

    // Settlement and outbox row are already committed atomically; attempt fast-path delivery
    // without failing the HTTP response if LINE is temporarily unavailable.
    let (customer_notified, notification_id, notification_status) =
        deliver_manual_resolution_notification(
            state,
            trace_id,
            outcome.case.id,
            outcome.outbox_notification,
        )
        .await;

    Ok(ManualResolveCaseResponse {
        case: RefundCaseDto::from(outcome.case),
        order_status: outcome.order.as_ref().map(|o| o.status.as_str().to_owned()),
        order_refunded_minor: outcome.order.as_ref().map(|o| o.refunded.minor()),
        customer_notified,
        notification_id,
        notification_status,
    })
}

async fn deliver_manual_resolution_notification(
    state: &AppState,
    trace_id: &str,
    case_id: Uuid,
    outbox_entry: Option<domain::NotificationOutboxEntry>,
) -> (bool, Option<Uuid>, Option<String>) {
    let Some(entry) = outbox_entry else {
        return (false, None, None);
    };
    let entry_id = entry.id;
    let fallback_status = entry.status.as_str().to_owned();
    match state
        .notification_outbox_service("api-manual-resolution")
        .deliver_now(entry_id, None)
        .await
    {
        Ok(DeliveryAttemptResult::Sent(e) | DeliveryAttemptResult::AlreadySent(e)) => {
            (true, Some(e.id), Some(e.status.as_str().to_owned()))
        }
        Ok(
            DeliveryAttemptResult::Deferred(e)
            | DeliveryAttemptResult::FailedRetryable { entry: e, .. }
            | DeliveryAttemptResult::DeadLettered { entry: e, .. },
        ) => {
            warn!(
                trace_id,
                %case_id,
                notification_id = %e.id,
                notification_status = %e.status,
                "manual resolution notification deferred to outbox relay"
            );
            (false, Some(e.id), Some(e.status.as_str().to_owned()))
        }
        Err(err) => {
            warn!(
                trace_id,
                %case_id,
                notification_id = %entry_id,
                error = %err,
                "failed immediate outbox delivery after manual resolution; queued for relay"
            );
            (false, Some(entry_id), Some(fallback_status))
        }
    }
}
