//! Shared handler helpers for repository lookups, RBAC role sets, and audit logging.

use std::str::FromStr;

use domain::{
    ActorType, CaseAttachment, Currency, DomainError, Money, NewAuditLog, Order, RefundCase, User,
    UserRole,
};
use infrastructure::{MAX_USER_PASSWORD_LEN, PasswordService, verify_totp_code};
use secrecy::SecretString;
use uuid::Uuid;

use crate::{
    error::{ApiError, ResultExt as _},
    state::AppState,
};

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
    let currency = Currency::from_str(currency_raw).map_api_err(trace_id)?;
    Money::new(amount_minor, currency).map_api_err(trace_id)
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
        .map_api_err(trace_id)?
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
        .map_api_err(trace_id)?
        .ok_or_else(|| {
            ApiError::not_found(format!("refund case {case_id} not found")).with_trace_id(trace_id)
        })
}

/// Enforces Maker-Checker separation of duties between case initiator and reviewer/executor.
pub fn ensure_not_self_approval(
    case: &RefundCase,
    actor_id: Uuid,
    message: &str,
    trace_id: &str,
) -> Result<(), ApiError> {
    if case.initiator_user_id == Some(actor_id) {
        return Err(ApiError::forbidden(message).with_trace_id(trace_id));
    }
    Ok(())
}

/// Shared rule determining whether a case should display/count an attachment.
/// Unlinked workflow attachments (`case_id IS NULL`) only match active (non-terminal) cases
/// so closed cases sharing a reused `workflow_id` do not inherit later uploads.
pub fn case_accepts_attachment(case: &RefundCase, attachment: &CaseAttachment) -> bool {
    attachment.case_id == Some(case.id)
        || (!case.status.is_terminal() && attachment.case_id.is_none())
}

pub async fn append_audit_logged(state: &AppState, entry: NewAuditLog) {
    let action = entry.action.clone();
    let trace_id = entry.trace_id.clone();
    if let Err(err) = state.audit_logs.append(entry).await {
        tracing::warn!(%action, %trace_id, error = %err, "failed to append audit log entry");
    }
}

pub async fn audit_user_event(
    state: &AppState,
    trace_id: &str,
    user_id: Uuid,
    role: UserRole,
    action: &'static str,
    payload_json: serde_json::Value,
) {
    audit_user_event_as(
        state,
        trace_id,
        user_id,
        user_id,
        role,
        action,
        payload_json,
    )
    .await;
}

pub async fn audit_user_event_as(
    state: &AppState,
    trace_id: &str,
    target_user_id: Uuid,
    actor_id: Uuid,
    actor_role: UserRole,
    action: &'static str,
    payload_json: serde_json::Value,
) {
    append_audit_logged(
        state,
        NewAuditLog {
            trace_id: trace_id.to_owned(),
            workflow_id: None,
            entity_type: "user".to_owned(),
            entity_id: target_user_id.to_string(),
            actor_type: actor_type_for_role(actor_role),
            actor_id: actor_id.to_string(),
            action: action.to_owned(),
            payload_json,
        },
    )
    .await;
}

pub fn validate_password_max_len(password: &str, trace_id: &str) -> Result<(), ApiError> {
    if password.chars().count() > MAX_USER_PASSWORD_LEN {
        return Err(ApiError::bad_request(format!(
            "password must not exceed {MAX_USER_PASSWORD_LEN} characters"
        ))
        .with_trace_id(trace_id));
    }
    Ok(())
}

pub fn decrypt_and_verify_user_totp(
    state: &AppState,
    user: &User,
    code: &str,
    trace_id: &str,
) -> Result<Option<i64>, ApiError> {
    let Some(encrypted) = user.mfa_totp_secret_enc.as_deref() else {
        return Err(ApiError::from(DomainError::Infrastructure(
            "MFA is enabled for this account but encrypted secret is missing".to_owned(),
        ))
        .with_trace_id(trace_id));
    };
    let secret = state.mfa_cipher.decrypt(encrypted).map_api_err(trace_id)?;
    verify_totp_code(&secret, code, chrono::Utc::now().timestamp()).map_api_err(trace_id)
}

pub async fn verify_and_consume_user_totp(
    state: &AppState,
    user: &User,
    code: &str,
    trace_id: &str,
) -> Result<bool, ApiError> {
    let Some(step) = decrypt_and_verify_user_totp(state, user, code, trace_id)? else {
        return Ok(false);
    };
    state
        .users
        .consume_mfa_step(user.id, step)
        .await
        .map_api_err(trace_id)
}

const DEFAULT_LIST_LIMIT: u64 = 100;
const MAX_LIST_LIMIT: u64 = 500;
const MAX_LIST_OFFSET: u64 = 100_000;

/// Shared offset pagination query parameters for list endpoints.
#[derive(Debug, Clone, serde::Deserialize, utoipa::IntoParams)]
pub struct ListPaginationQuery {
    pub limit: Option<u64>,
    pub offset: Option<u64>,
}

pub const MAX_REVIEW_NOTE_CHARS: usize = 500;

pub fn trim_non_empty(raw: Option<&str>) -> Option<&str> {
    raw.map(str::trim).filter(|s| !s.is_empty())
}

pub fn require_non_empty<'a>(
    raw: &'a str,
    field: &str,
    trace_id: &str,
) -> Result<&'a str, ApiError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(
            ApiError::bad_request(format!("{field} must not be empty")).with_trace_id(trace_id)
        );
    }
    Ok(trimmed)
}

pub fn parse_optional_from_str<T>(
    raw: Option<&str>,
    label: &str,
    trace_id: &str,
) -> Result<Option<T>, ApiError>
where
    T: FromStr,
    T::Err: std::fmt::Display,
{
    trim_non_empty(raw)
        .map(|s| {
            T::from_str(s).map_err(|err| {
                ApiError::bad_request(format!("invalid {label} '{s}': {err}"))
                    .with_trace_id(trace_id)
            })
        })
        .transpose()
}

/// Normalizes `(limit, offset)` query parameters with a consistent upper bound on `offset`
/// to prevent PostgreSQL `BIGINT` overflow and unbounded offset scans.
pub fn paginate_params(limit: Option<u64>, offset: Option<u64>) -> (u64, u64) {
    let clamped_limit = limit.unwrap_or(DEFAULT_LIST_LIMIT).clamp(1, MAX_LIST_LIMIT);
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
    let trimmed = trim_non_empty(raw);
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
        assert_eq!(paginate_params(None, None), (DEFAULT_LIST_LIMIT, 0));
        assert_eq!(
            paginate_params(Some(0), Some(u64::MAX)),
            (1, MAX_LIST_OFFSET)
        );
        assert_eq!(paginate_params(Some(999), Some(25)), (MAX_LIST_LIMIT, 25));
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
