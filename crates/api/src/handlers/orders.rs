//! Order creation, lookup, listing, and deterministic refund eligibility evaluation endpoints.

use std::str::FromStr;

use axum::{
    Json,
    extract::{Path, Query, State},
    http::StatusCode,
};
use chrono::{DateTime, Duration, Utc};
use domain::{
    ActorType, Currency, EligibilityOutcome, Money, NewAuditLog, Order, OrderStatus, UserRole,
    evaluate_refund_eligibility,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use utoipa::{IntoParams, ToSchema};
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

/// Request payload for creating a new order (`POST /api/v1/orders`).
#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct CreateOrderRequest {
    pub order_no: String,
    pub customer_line_id: String,
    pub amount_minor: i64,
    pub currency: String,
    pub status: Option<String>,
    pub shipped_at: Option<DateTime<Utc>>,
}

/// Query parameters for listing orders by customer (`GET /api/v1/orders`).
#[derive(Debug, Deserialize, IntoParams)]
pub struct ListOrdersQuery {
    pub customer_line_id: String,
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

const ORDER_READ_ROLES: &[UserRole] = &[
    UserRole::CustomerSupport,
    UserRole::RefundReviewer,
    UserRole::FinanceApprover,
    UserRole::Auditor,
    UserRole::Admin,
    UserRole::ServiceAccount,
];

const ORDER_WRITE_ROLES: &[UserRole] = &[UserRole::Admin, UserRole::ServiceAccount];

struct ValidatedCreateOrder<'a> {
    order_no: &'a str,
    customer_line_id: &'a str,
    amount: Money,
    status: OrderStatus,
}

fn require_non_empty<'a>(value: &'a str, field: &str, trace_id: &str) -> Result<&'a str, ApiError> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(
            ApiError::bad_request(format!("{field} must not be empty")).with_trace_id(trace_id)
        );
    }
    Ok(trimmed)
}

fn parse_money(amount_minor: i64, currency_raw: &str, trace_id: &str) -> Result<Money, ApiError> {
    let currency = Currency::from_str(currency_raw)
        .map_err(|err| ApiError::from(err).with_trace_id(trace_id))?;
    Money::new(amount_minor, currency).map_err(|err| ApiError::from(err).with_trace_id(trace_id))
}

fn parse_initial_order_status(
    raw_status: Option<&str>,
    trace_id: &str,
) -> Result<OrderStatus, ApiError> {
    let status = match raw_status {
        Some(raw) => {
            OrderStatus::from_str(raw).map_err(|err| ApiError::from(err).with_trace_id(trace_id))?
        }
        None => OrderStatus::Paid,
    };
    if matches!(
        status,
        OrderStatus::PartiallyRefunded | OrderStatus::Refunded
    ) {
        return Err(ApiError::bad_request(format!(
            "cannot create order directly in '{}' status",
            status.as_str()
        ))
        .with_trace_id(trace_id));
    }
    Ok(status)
}

fn validate_create_order<'a>(
    req: &'a CreateOrderRequest,
    trace_id: &str,
) -> Result<ValidatedCreateOrder<'a>, ApiError> {
    let order_no = require_non_empty(&req.order_no, "order_no", trace_id)?;
    let customer_line_id = require_non_empty(&req.customer_line_id, "customer_line_id", trace_id)?;
    if req.amount_minor <= 0 {
        return Err(ApiError::bad_request("amount_minor must be positive").with_trace_id(trace_id));
    }
    let amount = parse_money(req.amount_minor, &req.currency, trace_id)?;
    let status = parse_initial_order_status(req.status.as_deref(), trace_id)?;

    Ok(ValidatedCreateOrder {
        order_no,
        customer_line_id,
        amount,
        status,
    })
}

async fn find_order_or_not_found(
    state: &AppState,
    order_no: &str,
    trace_id: &str,
) -> Result<Order, ApiError> {
    state
        .orders
        .find_by_order_no(order_no)
        .await
        .map_err(|err| ApiError::from(err).with_trace_id(trace_id))?
        .ok_or_else(|| {
            ApiError::not_found(format!("order '{order_no}' not found")).with_trace_id(trace_id)
        })
}

async fn record_order_created_audit(
    state: &AppState,
    actor_id: Uuid,
    role: UserRole,
    order: &Order,
    trace_id: &str,
) {
    let actor_type = if role == UserRole::ServiceAccount {
        ActorType::System
    } else {
        ActorType::Human
    };
    let _ = state
        .audit_logs
        .append(NewAuditLog {
            trace_id: trace_id.to_owned(),
            workflow_id: None,
            entity_type: "order".to_owned(),
            entity_id: order.id.to_string(),
            actor_type,
            actor_id: actor_id.to_string(),
            action: "ORDER_CREATED".to_owned(),
            payload_json: json!({
                "order_no": order.order_no,
                "customer_line_id": order.customer_line_id,
                "amount_minor": order.amount.minor(),
                "currency": order.currency().as_str(),
                "status": order.status.as_str(),
            }),
        })
        .await;
}

impl From<EligibilityOutcome> for EligibilityResponseDto {
    fn from(outcome: EligibilityOutcome) -> Self {
        match outcome {
            EligibilityOutcome::EligibleAutoApprove {
                risk_level,
                reasons,
            } => Self {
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
            } => Self {
                decision: "NEEDS_HUMAN_REVIEW".to_owned(),
                risk_level: risk_level.as_str().to_owned(),
                required_role: Some(required_role.as_str().to_owned()),
                ineligibility_code: None,
                reasons,
            },
            EligibilityOutcome::Ineligible { code, reason } => Self {
                decision: "INELIGIBLE".to_owned(),
                risk_level: "LOW".to_owned(),
                required_role: None,
                ineligibility_code: Some(format!("{code:?}")),
                reasons: vec![reason],
            },
        }
    }
}

fn order_to_dto(order: Order, trace_id: &str) -> Result<OrderDto, ApiError> {
    let remaining = order
        .remaining_refundable()
        .map_err(|err| ApiError::from(err).with_trace_id(trace_id))?;
    let currency = order.currency().as_str().to_owned();

    Ok(OrderDto {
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
    })
}

/// Creates a new order (`ADMIN` / `SERVICE_ACCOUNT` only).
#[utoipa::path(
    post,
    path = "/api/v1/orders",
    request_body = CreateOrderRequest,
    security(("bearer_auth" = [])),
    responses(
        (status = 201, description = "Order created", body = OrderDto),
        (status = 400, description = "Invalid order payload"),
        (status = 403, description = "Forbidden"),
        (status = 409, description = "Order number already exists")
    )
)]
pub async fn create_order(
    State(state): State<AppState>,
    AuthenticatedUser(user): AuthenticatedUser,
    TraceId(trace_id): TraceId,
    Json(req): Json<CreateOrderRequest>,
) -> Result<(StatusCode, Json<OrderDto>), ApiError> {
    require_role(&user, ORDER_WRITE_ROLES, &trace_id)?;
    let validated = validate_create_order(&req, &trace_id)?;

    let order = state
        .orders
        .create(
            validated.order_no,
            validated.customer_line_id,
            validated.amount,
            validated.status,
            req.shipped_at,
        )
        .await
        .map_err(|err| ApiError::from(err).with_trace_id(&trace_id))?;

    record_order_created_audit(&state, user.sub, user.role, &order, &trace_id).await;

    Ok((StatusCode::CREATED, Json(order_to_dto(order, &trace_id)?)))
}

/// Lists orders belonging to a specific customer (`customer_line_id`).
#[utoipa::path(
    get,
    path = "/api/v1/orders",
    params(ListOrdersQuery),
    security(("bearer_auth" = [])),
    responses(
        (status = 200, description = "Customer orders", body = Vec<OrderDto>),
        (status = 400, description = "Invalid query parameter"),
        (status = 403, description = "Forbidden")
    )
)]
pub async fn list_orders(
    State(state): State<AppState>,
    AuthenticatedUser(user): AuthenticatedUser,
    TraceId(trace_id): TraceId,
    Query(query): Query<ListOrdersQuery>,
) -> Result<Json<Vec<OrderDto>>, ApiError> {
    require_role(&user, ORDER_READ_ROLES, &trace_id)?;

    let customer_line_id =
        require_non_empty(&query.customer_line_id, "customer_line_id", &trace_id)?;

    let orders = state
        .orders
        .list_by_customer(customer_line_id)
        .await
        .map_err(|err| ApiError::from(err).with_trace_id(&trace_id))?;

    let dtos = orders
        .into_iter()
        .map(|order| order_to_dto(order, &trace_id))
        .collect::<Result<Vec<_>, _>>()?;

    Ok(Json(dtos))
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
    require_role(&user, ORDER_READ_ROLES, &trace_id)?;

    let order = find_order_or_not_found(&state, &order_no, &trace_id).await?;
    Ok(Json(order_to_dto(order, &trace_id)?))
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

    let order = find_order_or_not_found(&state, &order_no, &trace_id).await?;
    let requested = parse_money(req.requested_minor, &req.currency, &trace_id)?;

    let now = Utc::now();
    let recent_count = state
        .cases
        .count_recent_by_customer(&order.customer_line_id, now - Duration::days(30))
        .await
        .map_err(|err| ApiError::from(err).with_trace_id(&trace_id))?;

    let outcome = evaluate_refund_eligibility(&state.policy, &order, requested, now, recent_count)
        .map_err(|err| ApiError::from(err).with_trace_id(&trace_id))?;

    Ok(Json(EligibilityResponseDto::from(outcome)))
}
