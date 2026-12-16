//! Order lookup and deterministic refund eligibility evaluation endpoints.

use std::str::FromStr;

use axum::{
    Json,
    extract::{Path, State},
};
use chrono::{DateTime, Duration, Utc};
use domain::{Currency, EligibilityOutcome, Money, UserRole, evaluate_refund_eligibility};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::{
    error::ApiError,
    middleware::{AuthenticatedUser, TraceId, require_role},
    state::AppState,
};

/// Serialized order view returned by `GET /api/v1/orders/{order_no}`.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct OrderDto {
    pub id: Uuid,
    pub order_no: String,
    pub customer_line_id: String,
    pub amount_minor: i64,
    pub refunded_minor: i64,
    pub remaining_refundable_minor: i64,
    pub currency: String,
    pub status: String,
    pub shipped_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

/// Request payload for deterministic refund eligibility check.
#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct EligibilityRequest {
    pub requested_minor: i64,
    pub currency: String,
}

/// Deterministic eligibility response consumed by workflows and internal tooling.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct EligibilityResponseDto {
    pub decision: String,
    pub risk_level: String,
    pub required_role: Option<String>,
    pub ineligibility_code: Option<String>,
    pub reasons: Vec<String>,
}

/// Fetches order details by `order_no`.
#[utoipa::path(
    get,
    path = "/api/v1/orders/{order_no}",
    params(("order_no" = String, Path, description = "Order number")),
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "Order found", body = OrderDto),
        (status = 404, description = "Order not found")
    )
)]
pub async fn get_order(
    State(state): State<AppState>,
    AuthenticatedUser(user): AuthenticatedUser,
    TraceId(trace_id): TraceId,
    Path(order_no): Path<String>,
) -> Result<Json<OrderDto>, ApiError> {
    require_role(
        &user,
        &[
            UserRole::CustomerSupport,
            UserRole::RefundReviewer,
            UserRole::FinanceApprover,
            UserRole::Auditor,
            UserRole::Admin,
            UserRole::ServiceAccount,
        ],
        &trace_id,
    )?;

    let order = state
        .orders
        .find_by_order_no(&order_no)
        .await
        .map_err(|err| ApiError::from(err).with_trace_id(&trace_id))?
        .ok_or_else(|| {
            ApiError::not_found(format!("order '{order_no}' not found")).with_trace_id(&trace_id)
        })?;

    let remaining = order
        .remaining_refundable()
        .map_err(|err| ApiError::from(err).with_trace_id(&trace_id))?;
    let currency = order.currency().as_str().to_owned();

    Ok(Json(OrderDto {
        id: order.id,
        order_no: order.order_no,
        customer_line_id: order.customer_line_id,
        amount_minor: order.amount.minor(),
        refunded_minor: order.refunded.minor(),
        remaining_refundable_minor: remaining.minor(),
        currency,
        status: order.status.as_str().to_owned(),
        shipped_at: order.shipped_at,
        created_at: order.created_at,
    }))
}

/// Evaluates deterministic refund eligibility and human review routing thresholds.
#[utoipa::path(
    post,
    path = "/api/v1/orders/{order_no}/eligibility",
    params(("order_no" = String, Path, description = "Order number")),
    request_body = EligibilityRequest,
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "Eligibility evaluated", body = EligibilityResponseDto),
        (status = 400, description = "Invalid currency or amount"),
        (status = 404, description = "Order not found")
    )
)]
pub async fn check_eligibility(
    State(state): State<AppState>,
    AuthenticatedUser(user): AuthenticatedUser,
    TraceId(trace_id): TraceId,
    Path(order_no): Path<String>,
    Json(req): Json<EligibilityRequest>,
) -> Result<Json<EligibilityResponseDto>, ApiError> {
    require_role(
        &user,
        &[
            UserRole::CustomerSupport,
            UserRole::RefundReviewer,
            UserRole::FinanceApprover,
            UserRole::Admin,
            UserRole::ServiceAccount,
        ],
        &trace_id,
    )?;

    let order = state
        .orders
        .find_by_order_no(&order_no)
        .await
        .map_err(|err| ApiError::from(err).with_trace_id(&trace_id))?
        .ok_or_else(|| {
            ApiError::not_found(format!("order '{order_no}' not found")).with_trace_id(&trace_id)
        })?;

    let currency = Currency::from_str(&req.currency)
        .map_err(|err| ApiError::from(err).with_trace_id(&trace_id))?;
    let requested = Money::new(req.requested_minor, currency)
        .map_err(|err| ApiError::from(err).with_trace_id(&trace_id))?;

    let now = Utc::now();
    let recent_count = state
        .cases
        .count_recent_by_customer(&order.customer_line_id, now - Duration::days(30))
        .await
        .map_err(|err| ApiError::from(err).with_trace_id(&trace_id))?;

    let outcome = evaluate_refund_eligibility(&state.policy, &order, requested, now, recent_count)
        .map_err(|err| ApiError::from(err).with_trace_id(&trace_id))?;

    let dto = match outcome {
        EligibilityOutcome::EligibleAutoApprove {
            risk_level,
            reasons,
        } => EligibilityResponseDto {
            decision: "AUTO_APPROVE".to_owned(),
            risk_level: risk_level.as_str().to_owned(),
            required_role: None,
            ineligibility_code: None,
            reasons,
        },
        EligibilityOutcome::EligibleNeedsHumanReview {
            risk_level,
            required_role,
            reasons,
        } => EligibilityResponseDto {
            decision: "NEEDS_HUMAN_REVIEW".to_owned(),
            risk_level: risk_level.as_str().to_owned(),
            required_role: Some(required_role.as_str().to_owned()),
            ineligibility_code: None,
            reasons,
        },
        EligibilityOutcome::Ineligible { code, reason } => EligibilityResponseDto {
            decision: "INELIGIBLE".to_owned(),
            risk_level: "LOW".to_owned(),
            required_role: None,
            ineligibility_code: Some(format!("{code:?}")),
            reasons: vec![reason],
        },
    };

    Ok(Json(dto))
}
