//! Shared handler helpers for repository lookups, RBAC role sets, and audit logging.

use std::str::FromStr;

use domain::{ActorType, Currency, DomainError, Money, NewAuditLog, Order, RefundCase, UserRole};
use infrastructure::PasswordService;
use secrecy::SecretString;
use uuid::Uuid;

use crate::{error::ApiError, state::AppState};

pub const ADMIN_ONLY_ROLES: &[UserRole] = &[UserRole::Admin];

pub const MANUAL_RESOLUTION_ROLES: &[UserRole] = &[UserRole::FinanceApprover, UserRole::Admin];

pub const ORDER_READ_ROLES: &[UserRole] = &[
    UserRole::CustomerSupport,
    UserRole::RefundReviewer,
    UserRole::FinanceApprover,
    UserRole::Auditor,
    UserRole::Admin,
    UserRole::ServiceAccount,
];

pub const ORDER_WRITE_ROLES: &[UserRole] = &[UserRole::Admin, UserRole::ServiceAccount];

pub const ORDER_ELIGIBILITY_ROLES: &[UserRole] = &[
    UserRole::CustomerSupport,
    UserRole::RefundReviewer,
    UserRole::FinanceApprover,
    UserRole::Admin,
    UserRole::ServiceAccount,
];

pub const APPROVAL_QUEUE_ROLES: &[UserRole] = &[
    UserRole::RefundReviewer,
    UserRole::FinanceApprover,
    UserRole::Auditor,
    UserRole::Admin,
];

pub const APPROVAL_DECISION_ROLES: &[UserRole] = &[
    UserRole::RefundReviewer,
    UserRole::FinanceApprover,
    UserRole::Admin,
];

pub const AUDIT_READ_ROLES: &[UserRole] = &[
    UserRole::Auditor,
    UserRole::FinanceApprover,
    UserRole::Admin,
];

pub const REFUND_INTERNAL_ROLES: &[UserRole] = &[UserRole::ServiceAccount, UserRole::Admin];

pub const REFUND_RECONCILE_ROLES: &[UserRole] = &[
    UserRole::FinanceApprover,
    UserRole::Admin,
    UserRole::ServiceAccount,
];

pub const fn actor_type_for_role(role: UserRole) -> ActorType {
    match role {
        UserRole::ServiceAccount => ActorType::System,
        _ => ActorType::Human,
    }
}

pub fn parse_money(
    amount_minor: i64,
    currency_raw: &str,
    trace_id: &str,
) -> Result<Money, ApiError> {
    let currency = Currency::from_str(currency_raw)
        .map_err(|err| ApiError::from(err).with_trace_id(trace_id))?;
    Money::new(amount_minor, currency).map_err(|err| ApiError::from(err).with_trace_id(trace_id))
}

pub async fn load_order(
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

pub async fn load_case(
    state: &AppState,
    case_id: Uuid,
    trace_id: &str,
) -> Result<RefundCase, ApiError> {
    state
        .cases
        .find_by_id(case_id)
        .await
        .map_err(|err| ApiError::from(err).with_trace_id(trace_id))?
        .ok_or_else(|| {
            ApiError::not_found(format!("refund case {case_id} not found")).with_trace_id(trace_id)
        })
}

pub async fn append_audit_logged(state: &AppState, entry: NewAuditLog) {
    let action = entry.action.clone();
    let trace_id = entry.trace_id.clone();
    if let Err(err) = state.audit_logs.append(entry).await {
        tracing::warn!(%action, %trace_id, error = %err, "failed to append audit log entry");
    }
}

pub const MAX_LIST_OFFSET: u64 = 100_000;

pub const MAX_REVIEW_NOTE_CHARS: usize = 500;

/// Normalizes `(limit, offset)` query parameters with a consistent upper bound on `offset`
/// to prevent PostgreSQL `BIGINT` overflow and unbounded offset scans.
pub fn paginate_params(
    limit: Option<u64>,
    offset: Option<u64>,
    default_limit: u64,
    max_limit: u64,
) -> (u64, u64) {
    let clamped_limit = limit.unwrap_or(default_limit).clamp(1, max_limit.max(1));
    let clamped_offset = offset.unwrap_or(0).min(MAX_LIST_OFFSET);
    (clamped_limit, clamped_offset)
}

/// Trims an optional text field, enforcing presence when `required` and a Unicode character cap.
pub fn validate_bounded_text(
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
                ApiError::bad_request(format!("{field} is required")).with_trace_id(trace_id)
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

pub async fn hash_password_blocking(password: SecretString) -> Result<String, DomainError> {
    tokio::task::spawn_blocking(move || PasswordService::hash_password(&password))
        .await
        .map_err(|err| {
            DomainError::Infrastructure(format!("password hashing task failed: {err}"))
        })?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paginate_params_clamps_limit_and_bounds_offset() {
        assert_eq!(paginate_params(None, None, 100, 500), (100, 0));
        assert_eq!(
            paginate_params(Some(0), Some(u64::MAX), 100, 500),
            (1, MAX_LIST_OFFSET)
        );
        assert_eq!(paginate_params(Some(999), Some(25), 100, 500), (500, 25));
    }

    #[test]
    fn validate_bounded_text_trims_and_enforces_required_and_max_chars() {
        assert_eq!(
            validate_bounded_text(Some("   "), "note", 5, false, "t1").unwrap(),
            None
        );
        assert!(validate_bounded_text(Some("   "), "note", 5, true, "t1").is_err());
        assert_eq!(
            validate_bounded_text(Some("  ok  "), "note", 5, true, "t1").unwrap(),
            Some("ok".to_owned())
        );
        assert!(validate_bounded_text(Some("123456"), "note", 5, false, "t1").is_err());
    }
}
