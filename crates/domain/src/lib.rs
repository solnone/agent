//! Pure domain layer for the LINE AI Refund System.
//!
//! Contains integer minor-unit monetary value objects, deterministic state machines,
//! eligibility & risk-threshold policies, and port traits with zero I/O or framework coupling.

pub mod error;
pub mod model;
pub mod money;
pub mod policy;
pub mod ports;
pub mod state_machine;

pub use error::DomainError;
pub use model::{
    ActorType, ApprovalDecisionKind, ApprovalStatus, ApprovalTask, AuditLogEntry,
    IdempotencyRecord, IdempotencyStatus, NewAuditLog, Order, OrderStatus, RefundCase,
    RefundCaseStatus, RefundTransaction, RefundTxStatus, RiskLevel, SystemRole, User, UserRole,
};
pub use money::{Currency, Money};
pub use policy::{
    EligibilityOutcome, IneligibilityCode, RefundPolicyConfig, evaluate_refund_eligibility,
    validate_human_decision,
};
pub use ports::{
    ApprovalTaskRepository, AuditLogRepository, CreateRefundCase, GatewayError, GatewayQueryResult,
    GatewayRefundRequest, GatewayRefundResponse, IdempotencyBeginResult, IdempotencyStore,
    LineNotifier, OrderRepository, PaymentGateway, RefundCaseRepository,
    RefundTransactionRepository, UserRepository,
};

#[cfg(test)]
mod tests {
    use chrono::{Duration, Utc};
    use uuid::Uuid;

    use super::*;

    fn sample_order(status: OrderStatus, amount_minor: i64, age_days: i64) -> Order {
        let now = Utc::now();
        Order {
            id: Uuid::new_v4(),
            order_no: "ORD-2026-001".to_owned(),
            customer_line_id: "U123456".to_owned(),
            amount: Money::new(amount_minor, Currency::Twd).unwrap(),
            refunded: Money::zero(Currency::Twd),
            status,
            shipped_at: matches!(status, OrderStatus::Shipping | OrderStatus::Shipped)
                .then_some(now),
            created_at: now - Duration::days(age_days),
            updated_at: now,
        }
    }

    #[test]
    fn money_rejects_negative_and_overflow_and_currency_mismatch() {
        assert!(matches!(
            Money::new(-1, Currency::Twd),
            Err(DomainError::InvalidMoney(_))
        ));

        let a = Money::new(500, Currency::Twd).unwrap();
        let b = Money::new(300, Currency::Twd).unwrap();
        let usd = Money::new(100, Currency::Usd).unwrap();

        assert_eq!(a.checked_add(b).unwrap().minor(), 800);
        assert_eq!(a.checked_sub(b).unwrap().minor(), 200);
        assert!(matches!(
            b.checked_sub(a),
            Err(DomainError::InvalidMoney(_))
        ));
        assert!(matches!(
            a.checked_add(usd),
            Err(DomainError::InvalidMoney(_))
        ));

        let max = Money::new(i64::MAX, Currency::Twd).unwrap();
        assert!(matches!(
            max.checked_add(Money::new(1, Currency::Twd).unwrap()),
            Err(DomainError::InvalidMoney(_))
        ));
    }

    #[test]
    fn state_machine_enforces_valid_and_rejects_illegal_transitions() {
        assert_eq!(
            RefundCaseStatus::Analyzing
                .transition_to(RefundCaseStatus::WaitingCustomerInfo)
                .unwrap(),
            RefundCaseStatus::WaitingCustomerInfo
        );
        assert_eq!(
            RefundCaseStatus::Reconciling
                .transition_to(RefundCaseStatus::Refunded)
                .unwrap(),
            RefundCaseStatus::Refunded
        );

        let illegal = RefundCaseStatus::Analyzing.transition_to(RefundCaseStatus::Refunded);
        assert!(matches!(
            illegal,
            Err(DomainError::InvalidStateTransition { .. })
        ));

        let terminal_to_any =
            RefundCaseStatus::Refunded.transition_to(RefundCaseStatus::Reconciling);
        assert!(matches!(
            terminal_to_any,
            Err(DomainError::InvalidStateTransition { .. })
        ));

        assert_eq!(
            RefundTxStatus::Pending
                .transition_to(RefundTxStatus::UnknownTimeout)
                .unwrap(),
            RefundTxStatus::UnknownTimeout
        );
        assert!(matches!(
            RefundTxStatus::Succeeded.transition_to(RefundTxStatus::Failed),
            Err(DomainError::InvalidStateTransition { .. })
        ));
    }

    #[test]
    fn policy_auto_approves_low_risk_paid_order() {
        let cfg = RefundPolicyConfig::default();
        let order = sample_order(OrderStatus::Paid, 1_500, 2);
        let outcome = evaluate_refund_eligibility(
            &cfg,
            &order,
            Money::new(1_500, Currency::Twd).unwrap(),
            Utc::now(),
            0,
        )
        .unwrap();

        assert!(matches!(
            outcome,
            EligibilityOutcome::EligibleAutoApprove {
                risk_level: RiskLevel::Low,
                ..
            }
        ));
    }

    #[test]
    fn policy_requires_human_review_for_shipping_order_even_below_amount_threshold() {
        let cfg = RefundPolicyConfig::default();
        let order = sample_order(OrderStatus::Shipping, 1_200, 1);
        let outcome = evaluate_refund_eligibility(
            &cfg,
            &order,
            Money::new(1_200, Currency::Twd).unwrap(),
            Utc::now(),
            0,
        )
        .unwrap();

        assert!(matches!(
            outcome,
            EligibilityOutcome::EligibleNeedsHumanReview {
                risk_level: RiskLevel::High,
                required_role: UserRole::RefundReviewer,
                ..
            }
        ));
    }

    #[test]
    fn policy_escalates_high_value_refund_to_finance_approver() {
        let cfg = RefundPolicyConfig::default();
        let order = sample_order(OrderStatus::Delivered, 25_000, 3);
        let outcome = evaluate_refund_eligibility(
            &cfg,
            &order,
            Money::new(25_000, Currency::Twd).unwrap(),
            Utc::now(),
            0,
        )
        .unwrap();

        assert!(matches!(
            outcome,
            EligibilityOutcome::EligibleNeedsHumanReview {
                risk_level: RiskLevel::Critical,
                required_role: UserRole::FinanceApprover,
                ..
            }
        ));
    }

    #[test]
    fn policy_rejects_expired_or_excess_or_non_refundable_orders() {
        let cfg = RefundPolicyConfig::default();
        let expired_order = sample_order(OrderStatus::Delivered, 1_000, 20);
        let out_expired = evaluate_refund_eligibility(
            &cfg,
            &expired_order,
            Money::new(500, Currency::Twd).unwrap(),
            Utc::now(),
            0,
        )
        .unwrap();
        assert!(matches!(
            out_expired,
            EligibilityOutcome::Ineligible {
                code: IneligibilityCode::RefundWindowExpired,
                ..
            }
        ));

        let paid_order = sample_order(OrderStatus::Paid, 1_000, 1);
        let out_excess = evaluate_refund_eligibility(
            &cfg,
            &paid_order,
            Money::new(1_500, Currency::Twd).unwrap(),
            Utc::now(),
            0,
        )
        .unwrap();
        assert!(matches!(
            out_excess,
            EligibilityOutcome::Ineligible {
                code: IneligibilityCode::ExceedsRefundableBalance,
                ..
            }
        ));

        let refunded_order = sample_order(OrderStatus::Refunded, 1_000, 1);
        let out_status = evaluate_refund_eligibility(
            &cfg,
            &refunded_order,
            Money::new(500, Currency::Twd).unwrap(),
            Utc::now(),
            0,
        )
        .unwrap();
        assert!(matches!(
            out_status,
            EligibilityOutcome::Ineligible {
                code: IneligibilityCode::OrderStatusNotRefundable,
                ..
            }
        ));
    }

    #[test]
    fn human_decision_enforces_rbac_and_maker_checker() {
        let initiator = Uuid::new_v4();
        let reviewer = Uuid::new_v4();
        let task = ApprovalTask {
            id: Uuid::new_v4(),
            case_id: Uuid::new_v4(),
            required_role: UserRole::FinanceApprover,
            status: ApprovalStatus::Pending,
            decided_by: None,
            decision: None,
            decision_note: None,
            decided_at: None,
            sla_due_at: Utc::now() + Duration::hours(4),
            created_at: Utc::now(),
        };

        // Lower role rejected
        assert!(matches!(
            validate_human_decision(&task, reviewer, UserRole::RefundReviewer, Some(initiator)),
            Err(DomainError::Forbidden(_))
        ));

        // Maker-checker self-approval rejected even for Admin
        assert!(matches!(
            validate_human_decision(&task, initiator, UserRole::Admin, Some(initiator)),
            Err(DomainError::Forbidden(_))
        ));

        // Authorized different user succeeds
        assert!(
            validate_human_decision(&task, reviewer, UserRole::FinanceApprover, Some(initiator))
                .is_ok()
        );
    }

    #[test]
    fn order_apply_refund_enforces_status_amount_and_balance() {
        let mut order = sample_order(OrderStatus::Paid, 1_000, 1);

        // Zero refund rejected
        assert!(matches!(
            order.apply_refund(Money::zero(Currency::Twd)),
            Err(DomainError::InvalidMoney(_))
        ));

        // Partial refund -> PartiallyRefunded
        let (new_refunded, next_status) = order
            .apply_refund(Money::new(400, Currency::Twd).unwrap())
            .unwrap();
        assert_eq!(new_refunded.minor(), 400);
        assert_eq!(next_status, OrderStatus::PartiallyRefunded);

        // Remaining -> Refunded
        order.refunded = new_refunded;
        order.status = next_status;
        let (full_refunded, final_status) = order
            .apply_refund(Money::new(600, Currency::Twd).unwrap())
            .unwrap();
        assert_eq!(full_refunded.minor(), 1_000);
        assert_eq!(final_status, OrderStatus::Refunded);

        // Cancelled / Refunded / PendingPayment rejected
        for status in [
            OrderStatus::PendingPayment,
            OrderStatus::Cancelled,
            OrderStatus::Refunded,
        ] {
            let blocked = sample_order(status, 1_000, 1);
            assert!(matches!(
                blocked.apply_refund(Money::new(100, Currency::Twd).unwrap()),
                Err(DomainError::Conflict(_))
            ));
        }

        // ApprovalDecisionKind maps cleanly to ApprovalStatus
        assert_eq!(
            ApprovalDecisionKind::Approve.resulting_status(),
            ApprovalStatus::Approved
        );
        assert_eq!(
            ApprovalDecisionKind::Reject.resulting_status(),
            ApprovalStatus::Rejected
        );
        assert_eq!(
            ApprovalDecisionKind::RequestInfo.resulting_status(),
            ApprovalStatus::InfoRequested
        );
    }
}
