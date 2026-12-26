//! Deterministic refund eligibility rules, human review thresholds, and Maker-Checker checks.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    error::DomainError,
    model::{ApprovalStatus, ApprovalTask, Order, OrderStatus, RiskLevel, UserRole},
    money::Money,
};

/// Rolling lookback window (in days) used to count recent customer refunds for risk review.
pub const FREQUENT_REFUND_LOOKBACK_DAYS: i64 = 30;

const fn default_escalated_approval_timeout_secs() -> u64 {
    86_400
}

const fn default_max_request_info_rounds() -> u32 {
    5
}

/// Configurable durable workflow timers and retry bounds shared across API, Worker, and Workflows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefundWorkflowTimings {
    /// How long to wait for customer follow-up clarification before expiring.
    pub clarification_timeout_secs: u64,
    /// SLA window before a pending human approval task is escalated.
    pub approval_sla_secs: u64,
    /// Final timeout window after SLA escalation before moving to manual review.
    #[serde(default = "default_escalated_approval_timeout_secs")]
    pub escalated_approval_timeout_secs: u64,
    /// Backoff before querying payment gateway reconciliation after a timeout.
    pub reconcile_backoff_secs: u64,
    /// Maximum conversational clarification turns before expiring.
    pub max_clarification_turns: u32,
    /// Maximum times a human reviewer may send a case back for `REQUEST_INFO`.
    #[serde(default = "default_max_request_info_rounds")]
    pub max_request_info_rounds: u32,
    /// Maximum payment execution / reconciliation cycles before escalating to manual review.
    pub max_payment_attempts: u32,
}

impl Default for RefundWorkflowTimings {
    fn default() -> Self {
        Self {
            clarification_timeout_secs: 86_400,
            approval_sla_secs: 14_400,
            escalated_approval_timeout_secs: default_escalated_approval_timeout_secs(),
            reconcile_backoff_secs: 5,
            max_clarification_turns: 5,
            max_request_info_rounds: default_max_request_info_rounds(),
            max_payment_attempts: 3,
        }
    }
}

impl RefundWorkflowTimings {
    /// Short timer durations suitable for fast integration and end-to-end tests.
    #[must_use]
    pub const fn fast_for_test() -> Self {
        Self {
            clarification_timeout_secs: 15,
            approval_sla_secs: 2,
            escalated_approval_timeout_secs: 30,
            reconcile_backoff_secs: 1,
            max_clarification_turns: 5,
            max_request_info_rounds: default_max_request_info_rounds(),
            max_payment_attempts: 3,
        }
    }
}

/// Configurable business thresholds for refund eligibility and human review routing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefundPolicyConfig {
    /// Maximum number of days since order creation within which refunds are allowed.
    pub refund_window_days: i64,
    /// TWD refund amount (in minor units) at or above which human reviewer approval is required.
    pub human_review_threshold_minor: i64,
    /// TWD refund amount (in minor units) at or above which finance approver sign-off is required.
    pub finance_approval_threshold_minor: i64,
    /// USD refund amount (in cents) at or above which human reviewer approval is required.
    pub usd_human_review_threshold_minor: i64,
    /// USD refund amount (in cents) at or above which finance approver sign-off is required.
    pub usd_finance_approval_threshold_minor: i64,
    /// Customer refund count threshold that triggers manual review.
    pub frequent_refund_threshold: u32,
}

impl Default for RefundPolicyConfig {
    fn default() -> Self {
        Self {
            refund_window_days: 14,
            human_review_threshold_minor: 3_000,
            finance_approval_threshold_minor: 20_000,
            usd_human_review_threshold_minor: 10_000,
            usd_finance_approval_threshold_minor: 60_000,
            frequent_refund_threshold: 3,
        }
    }
}

impl RefundPolicyConfig {
    /// Returns `(human_review_threshold_minor, finance_approval_threshold_minor)` for `currency`.
    pub const fn review_thresholds(&self, currency: crate::money::Currency) -> (i64, i64) {
        match currency {
            crate::money::Currency::Twd => (
                self.human_review_threshold_minor,
                self.finance_approval_threshold_minor,
            ),
            crate::money::Currency::Usd => (
                self.usd_human_review_threshold_minor,
                self.usd_finance_approval_threshold_minor,
            ),
        }
    }
}

/// Machine-readable reason code when a refund request is ineligible.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum IneligibilityCode {
    InvalidAmount,
    CurrencyMismatch,
    OrderStatusNotRefundable,
    ExceedsRefundableBalance,
    RefundWindowExpired,
}

impl IneligibilityCode {
    /// Canonical uppercase string representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidAmount => "INVALID_AMOUNT",
            Self::CurrencyMismatch => "CURRENCY_MISMATCH",
            Self::OrderStatusNotRefundable => "ORDER_STATUS_NOT_REFUNDABLE",
            Self::ExceedsRefundableBalance => "EXCEEDS_REFUNDABLE_BALANCE",
            Self::RefundWindowExpired => "REFUND_WINDOW_EXPIRED",
        }
    }
}

/// Deterministic outcome of evaluating refund eligibility and risk rules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum EligibilityOutcome {
    /// Low-risk request eligible for automated refund execution.
    EligibleAutoApprove {
        risk_level: RiskLevel,
        reasons: Vec<String>,
    },
    /// Request is eligible in principle, but must pause for human review.
    EligibleNeedsHumanReview {
        risk_level: RiskLevel,
        required_role: UserRole,
        reasons: Vec<String>,
    },
    /// Request fails business eligibility rules and is rejected.
    Ineligible {
        code: IneligibilityCode,
        reason: String,
    },
}

/// Evaluates deterministic refund eligibility and human-approval routing rules.
pub fn evaluate_refund_eligibility(
    config: &RefundPolicyConfig,
    order: &Order,
    requested_amount: Money,
    now: DateTime<Utc>,
    customer_recent_refund_count: u32,
) -> Result<EligibilityOutcome, DomainError> {
    if let Some(ineligible) = check_hard_eligibility(config, order, requested_amount, now)? {
        return Ok(ineligible);
    }

    Ok(evaluate_risk_triggers(
        config,
        order,
        requested_amount,
        customer_recent_refund_count,
    ))
}

fn check_hard_eligibility(
    config: &RefundPolicyConfig,
    order: &Order,
    requested_amount: Money,
    now: DateTime<Utc>,
) -> Result<Option<EligibilityOutcome>, DomainError> {
    if requested_amount.is_zero() {
        return Ok(Some(EligibilityOutcome::Ineligible {
            code: IneligibilityCode::InvalidAmount,
            reason: "requested refund amount must be greater than zero".to_owned(),
        }));
    }

    if requested_amount.currency() != order.currency() {
        return Ok(Some(EligibilityOutcome::Ineligible {
            code: IneligibilityCode::CurrencyMismatch,
            reason: format!(
                "requested currency {} does not match order currency {}",
                requested_amount.currency(),
                order.currency()
            ),
        }));
    }

    if !order.status.is_refundable() {
        return Ok(Some(EligibilityOutcome::Ineligible {
            code: IneligibilityCode::OrderStatusNotRefundable,
            reason: format!("order status '{}' is not eligible for refund", order.status),
        }));
    }

    let remaining = order.remaining_refundable()?;
    if requested_amount.minor() > remaining.minor() {
        return Ok(Some(EligibilityOutcome::Ineligible {
            code: IneligibilityCode::ExceedsRefundableBalance,
            reason: format!(
                "requested {requested_amount} exceeds remaining refundable balance {remaining}"
            ),
        }));
    }

    let age = now - order.created_at;
    if age > chrono::Duration::days(config.refund_window_days) {
        let age_days = age.num_days();
        return Ok(Some(EligibilityOutcome::Ineligible {
            code: IneligibilityCode::RefundWindowExpired,
            reason: format!(
                "order age of {age_days} days exceeds {}-day refund window",
                config.refund_window_days
            ),
        }));
    }

    Ok(None)
}

fn evaluate_risk_triggers(
    config: &RefundPolicyConfig,
    order: &Order,
    requested_amount: Money,
    customer_recent_refund_count: u32,
) -> EligibilityOutcome {
    let mut triggers = Vec::new();
    let mut risk_level = RiskLevel::Low;
    let mut required_role: Option<UserRole> = None;
    let (human_threshold, finance_threshold) = config.review_thresholds(order.currency());

    if requested_amount.minor() >= finance_threshold {
        triggers.push(format!(
            "amount {requested_amount} meets high-value finance threshold ({finance_threshold})"
        ));
        risk_level = RiskLevel::Critical;
        required_role = Some(UserRole::FinanceApprover);
    } else if requested_amount.minor() >= human_threshold {
        triggers.push(format!(
            "amount {requested_amount} meets manual review threshold ({human_threshold})"
        ));
        risk_level = RiskLevel::High;
        required_role = Some(UserRole::RefundReviewer);
    }

    if matches!(order.status, OrderStatus::Shipping | OrderStatus::Shipped) {
        triggers.push(format!(
            "order is already in fulfillment state '{}' and requires shipment-interception check",
            order.status
        ));
        risk_level = risk_level.max(RiskLevel::High);
        required_role.get_or_insert(UserRole::RefundReviewer);
    }

    if customer_recent_refund_count >= config.frequent_refund_threshold {
        triggers.push(format!(
            "customer has {customer_recent_refund_count} recent refunds (threshold {})",
            config.frequent_refund_threshold
        ));
        risk_level = risk_level.max(RiskLevel::Medium);
        required_role.get_or_insert(UserRole::RefundReviewer);
    }

    if let Some(role) = required_role {
        EligibilityOutcome::EligibleNeedsHumanReview {
            risk_level,
            required_role: role,
            reasons: triggers,
        }
    } else {
        EligibilityOutcome::EligibleAutoApprove {
            risk_level: RiskLevel::Low,
            reasons: vec!["low-risk order within auto-approve policy".to_owned()],
        }
    }
}

/// Validates authorization, task state, and Maker-Checker separation of duties for human approval.
pub fn validate_human_decision(
    task: &ApprovalTask,
    actor_id: Uuid,
    actor_role: UserRole,
    initiator_user_id: Option<Uuid>,
) -> Result<(), DomainError> {
    if !matches!(
        task.status,
        ApprovalStatus::Pending | ApprovalStatus::Escalated
    ) {
        return Err(DomainError::Conflict(format!(
            "approval task {} is already finalized with status {}",
            task.id, task.status
        )));
    }

    if !actor_role.can_approve(task.required_role) {
        return Err(DomainError::Forbidden(format!(
            "role {} cannot approve task requiring {}",
            actor_role, task.required_role
        )));
    }

    if initiator_user_id == Some(actor_id) {
        return Err(DomainError::Forbidden(
            "maker-checker violation: cannot approve own initiated request".to_owned(),
        ));
    }

    Ok(())
}
