//! Integration tests for pure domain models, money arithmetic, policies, and state machines.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::str::FromStr as _;

use chrono::{Duration, Utc};
use uuid::Uuid;

use domain::*;

fn twd(minor: i64) -> Money {
    Money::new(minor, Currency::Twd).unwrap()
}

fn sample_order(status: OrderStatus, amount_minor: i64, age_days: i64) -> Order {
    let now = Utc::now();
    Order {
        id: Uuid::new_v4(),
        order_no: "ORD-2026-001".to_owned(),
        customer_line_id: "U123456".to_owned(),
        amount: twd(amount_minor),
        refunded: Money::zero(Currency::Twd),
        status,
        shipped_at: matches!(status, OrderStatus::Shipping | OrderStatus::Shipped).then_some(now),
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

    let a = twd(500);
    let b = twd(300);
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

    let max = twd(i64::MAX);
    assert!(matches!(
        max.checked_add(twd(1)),
        Err(DomainError::InvalidMoney(_))
    ));

    let neg_json: Result<Money, _> = serde_json::from_str(r#"{"minor":-500,"currency":"TWD"}"#);
    assert!(neg_json.is_err());
}

#[test]
fn order_ensure_refund_capacity_rejects_negative_reserved_minor() {
    let order = sample_order(OrderStatus::Paid, 1_000, 1);
    assert!(matches!(
        order.ensure_refund_capacity(twd(100), -1),
        Err(DomainError::InvalidMoney(_))
    ));
}

#[test]
fn approval_status_expired_parses_and_is_not_open() {
    assert_eq!(ApprovalStatus::Expired.as_str(), "EXPIRED");
    assert_eq!(
        ApprovalStatus::from_str("expired").unwrap(),
        ApprovalStatus::Expired
    );
    assert!(!ApprovalStatus::Expired.is_open());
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

    let terminal_to_any = RefundCaseStatus::Refunded.transition_to(RefundCaseStatus::Reconciling);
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
fn can_edit_request_details_allows_only_pre_execution_states() {
    for status in [
        RefundCaseStatus::Analyzing,
        RefundCaseStatus::WaitingCustomerInfo,
        RefundCaseStatus::EvaluatingEligibility,
        RefundCaseStatus::PendingHumanApproval,
        RefundCaseStatus::EscalatedApproval,
    ] {
        assert!(
            status.can_edit_request_details(),
            "{status} should be editable"
        );
        assert!(
            status.can_change_order(),
            "{status} should allow order change"
        );
    }

    for status in [
        RefundCaseStatus::RefundExecuting,
        RefundCaseStatus::Reconciling,
        RefundCaseStatus::FailedManualReview,
        RefundCaseStatus::Refunded,
        RefundCaseStatus::AutoRejected,
        RefundCaseStatus::HumanRejected,
        RefundCaseStatus::Expired,
    ] {
        assert!(
            !status.can_edit_request_details(),
            "{status} must not be editable"
        );
        assert!(
            !status.can_change_order(),
            "{status} must not allow order change"
        );
    }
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
    let (new_refunded, next_status) = order.apply_refund(twd(400)).unwrap();
    assert_eq!(new_refunded.minor(), 400);
    assert_eq!(next_status, OrderStatus::PartiallyRefunded);

    // Remaining -> Refunded
    order.refunded = new_refunded;
    order.status = next_status;
    let (full_refunded, final_status) = order.apply_refund(twd(600)).unwrap();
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
            blocked.apply_refund(twd(100)),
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

#[test]
fn policy_handles_zero_amount_currency_mismatch_and_window_boundary() {
    let cfg = RefundPolicyConfig::default();
    let now = Utc::now();
    let paid_order = sample_order(OrderStatus::Paid, 30_000, 1);

    let zero_out =
        evaluate_refund_eligibility(&cfg, &paid_order, Money::zero(Currency::Twd), now, 0).unwrap();
    assert!(matches!(
        zero_out,
        EligibilityOutcome::Ineligible {
            code: IneligibilityCode::InvalidAmount,
            ..
        }
    ));

    let usd_out = evaluate_refund_eligibility(
        &cfg,
        &paid_order,
        Money::new(100, Currency::Usd).unwrap(),
        now,
        0,
    )
    .unwrap();
    assert!(matches!(
        usd_out,
        EligibilityOutcome::Ineligible {
            code: IneligibilityCode::CurrencyMismatch,
            ..
        }
    ));

    let exact_window = Order {
        created_at: now - Duration::days(14),
        ..sample_order(OrderStatus::Paid, 1_000, 14)
    };
    assert!(matches!(
        evaluate_refund_eligibility(&cfg, &exact_window, twd(500), now, 0).unwrap(),
        EligibilityOutcome::EligibleAutoApprove { .. }
    ));

    let past_window_by_one_sec = Order {
        created_at: now - Duration::days(14) - Duration::seconds(1),
        ..sample_order(OrderStatus::Paid, 1_000, 14)
    };
    assert!(matches!(
        evaluate_refund_eligibility(&cfg, &past_window_by_one_sec, twd(500), now, 0).unwrap(),
        EligibilityOutcome::Ineligible {
            code: IneligibilityCode::RefundWindowExpired,
            ..
        }
    ));

    let past_window = Order {
        created_at: now - Duration::days(15),
        ..sample_order(OrderStatus::Paid, 1_000, 15)
    };
    assert!(matches!(
        evaluate_refund_eligibility(&cfg, &past_window, twd(500), now, 0).unwrap(),
        EligibilityOutcome::Ineligible {
            code: IneligibilityCode::RefundWindowExpired,
            ..
        }
    ));
}

#[test]
fn policy_enforces_exact_amount_and_frequent_refund_thresholds() {
    let cfg = RefundPolicyConfig::default();
    let now = Utc::now();
    let paid_order = sample_order(OrderStatus::Paid, 30_000, 1);

    assert!(matches!(
        evaluate_refund_eligibility(&cfg, &paid_order, twd(2_999), now, 0).unwrap(),
        EligibilityOutcome::EligibleAutoApprove {
            risk_level: RiskLevel::Low,
            ..
        }
    ));
    assert!(matches!(
        evaluate_refund_eligibility(&cfg, &paid_order, twd(3_000), now, 0).unwrap(),
        EligibilityOutcome::EligibleNeedsHumanReview {
            risk_level: RiskLevel::High,
            required_role: UserRole::RefundReviewer,
            ..
        }
    ));
    assert!(matches!(
        evaluate_refund_eligibility(&cfg, &paid_order, twd(19_999), now, 0).unwrap(),
        EligibilityOutcome::EligibleNeedsHumanReview {
            risk_level: RiskLevel::High,
            required_role: UserRole::RefundReviewer,
            ..
        }
    ));
    assert!(matches!(
        evaluate_refund_eligibility(&cfg, &paid_order, twd(20_000), now, 0).unwrap(),
        EligibilityOutcome::EligibleNeedsHumanReview {
            risk_level: RiskLevel::Critical,
            required_role: UserRole::FinanceApprover,
            ..
        }
    ));
    assert!(matches!(
        evaluate_refund_eligibility(&cfg, &paid_order, twd(500), now, 2).unwrap(),
        EligibilityOutcome::EligibleAutoApprove { .. }
    ));
    assert!(matches!(
        evaluate_refund_eligibility(&cfg, &paid_order, twd(500), now, 3).unwrap(),
        EligibilityOutcome::EligibleNeedsHumanReview {
            risk_level: RiskLevel::Medium,
            required_role: UserRole::RefundReviewer,
            ..
        }
    ));
}

#[test]
fn policy_uses_currency_specific_thresholds_for_usd() {
    let cfg = RefundPolicyConfig::default();
    let now = Utc::now();
    let usd_order = Order {
        id: Uuid::new_v4(),
        order_no: "ORD-USD-1".to_owned(),
        customer_line_id: "U-USD".to_owned(),
        amount: Money::new(100_000, Currency::Usd).unwrap(),
        refunded: Money::zero(Currency::Usd),
        status: OrderStatus::Paid,
        shipped_at: None,
        created_at: now - Duration::days(1),
        updated_at: now,
    };

    // $50.00 (5000 cents) -> AutoApprove under USD $100 threshold (even though >= 3000 TWD)
    assert!(matches!(
        evaluate_refund_eligibility(
            &cfg,
            &usd_order,
            Money::new(5_000, Currency::Usd).unwrap(),
            now,
            0
        )
        .unwrap(),
        EligibilityOutcome::EligibleAutoApprove { .. }
    ));

    // $100.00 (10_000 cents) -> RefundReviewer
    assert!(matches!(
        evaluate_refund_eligibility(
            &cfg,
            &usd_order,
            Money::new(10_000, Currency::Usd).unwrap(),
            now,
            0
        )
        .unwrap(),
        EligibilityOutcome::EligibleNeedsHumanReview {
            risk_level: RiskLevel::High,
            required_role: UserRole::RefundReviewer,
            ..
        }
    ));

    // $600.00 (60_000 cents) -> FinanceApprover
    assert!(matches!(
        evaluate_refund_eligibility(
            &cfg,
            &usd_order,
            Money::new(60_000, Currency::Usd).unwrap(),
            now,
            0
        )
        .unwrap(),
        EligibilityOutcome::EligibleNeedsHumanReview {
            risk_level: RiskLevel::Critical,
            required_role: UserRole::FinanceApprover,
            ..
        }
    ));
}

#[test]
fn policy_combines_triggers_and_handles_shipped_and_partial_orders() {
    let cfg = RefundPolicyConfig::default();
    let now = Utc::now();
    let shipping_order = sample_order(OrderStatus::Shipping, 30_000, 1);
    let combined = evaluate_refund_eligibility(&cfg, &shipping_order, twd(20_000), now, 5).unwrap();
    match combined {
        EligibilityOutcome::EligibleNeedsHumanReview {
            risk_level,
            required_role,
            reasons,
        } => {
            assert_eq!(risk_level, RiskLevel::Critical);
            assert_eq!(required_role, UserRole::FinanceApprover);
            assert_eq!(reasons.len(), 3);
        }
        other => panic!("expected EligibleNeedsHumanReview, got {other:?}"),
    }

    let shipped = sample_order(OrderStatus::Shipped, 1_000, 1);
    assert!(matches!(
        evaluate_refund_eligibility(&cfg, &shipped, twd(500), now, 0).unwrap(),
        EligibilityOutcome::EligibleNeedsHumanReview {
            risk_level: RiskLevel::High,
            required_role: UserRole::RefundReviewer,
            ..
        }
    ));

    let mut partial = sample_order(OrderStatus::PartiallyRefunded, 1_000, 1);
    partial.refunded = twd(700);
    assert!(matches!(
        evaluate_refund_eligibility(&cfg, &partial, twd(300), now, 0).unwrap(),
        EligibilityOutcome::EligibleAutoApprove { .. }
    ));
    assert!(matches!(
        evaluate_refund_eligibility(&cfg, &partial, twd(301), now, 0).unwrap(),
        EligibilityOutcome::Ineligible {
            code: IneligibilityCode::ExceedsRefundableBalance,
            ..
        }
    ));
}

#[test]
fn validate_human_decision_and_rbac_matrix() {
    let initiator = Uuid::new_v4();
    let reviewer = Uuid::new_v4();
    let base_task = ApprovalTask {
        id: Uuid::new_v4(),
        case_id: Uuid::new_v4(),
        required_role: UserRole::RefundReviewer,
        status: ApprovalStatus::Pending,
        decided_by: None,
        decision: None,
        decision_note: None,
        decided_at: None,
        sla_due_at: Utc::now() + Duration::hours(4),
        created_at: Utc::now(),
    };

    // Already finalized tasks reject with Conflict
    for finalized in [
        ApprovalStatus::Approved,
        ApprovalStatus::Rejected,
        ApprovalStatus::InfoRequested,
    ] {
        let task = ApprovalTask {
            status: finalized,
            ..base_task.clone()
        };
        assert!(matches!(
            validate_human_decision(&task, reviewer, UserRole::Admin, None),
            Err(DomainError::Conflict(_))
        ));
    }

    // Escalated task succeeds for authorized different actor
    let escalated = ApprovalTask {
        status: ApprovalStatus::Escalated,
        ..base_task.clone()
    };
    assert!(
        validate_human_decision(
            &escalated,
            reviewer,
            UserRole::RefundReviewer,
            Some(initiator)
        )
        .is_ok()
    );

    // Customer-initiated (initiator_user_id: None) succeeds
    assert!(validate_human_decision(&base_task, reviewer, UserRole::RefundReviewer, None).is_ok());

    // Full RBAC matrix
    let all_roles = [
        UserRole::CustomerSupport,
        UserRole::RefundReviewer,
        UserRole::FinanceApprover,
        UserRole::Auditor,
        UserRole::Admin,
        UserRole::ServiceAccount,
    ];
    for target in all_roles {
        assert!(UserRole::Admin.can_approve(target));
        assert_eq!(
            UserRole::FinanceApprover.can_approve(target),
            matches!(target, UserRole::FinanceApprover | UserRole::RefundReviewer)
        );
        assert_eq!(
            UserRole::RefundReviewer.can_approve(target),
            target == UserRole::RefundReviewer
        );
        assert!(!UserRole::CustomerSupport.can_approve(target));
        assert!(!UserRole::Auditor.can_approve(target));
        assert!(!UserRole::ServiceAccount.can_approve(target));
    }
}

#[test]
fn state_machine_exhaustive_terminal_and_tx_invariants() {
    let all_case_statuses = [
        RefundCaseStatus::Analyzing,
        RefundCaseStatus::WaitingCustomerInfo,
        RefundCaseStatus::EvaluatingEligibility,
        RefundCaseStatus::AutoRejected,
        RefundCaseStatus::PendingHumanApproval,
        RefundCaseStatus::EscalatedApproval,
        RefundCaseStatus::HumanRejected,
        RefundCaseStatus::RefundExecuting,
        RefundCaseStatus::Reconciling,
        RefundCaseStatus::Refunded,
        RefundCaseStatus::FailedManualReview,
        RefundCaseStatus::Expired,
    ];

    for from in all_case_statuses {
        let has_outgoing = all_case_statuses
            .iter()
            .any(|&to| from.can_transition_to(to));
        if from.is_terminal() {
            assert!(
                !has_outgoing,
                "terminal status {from} must not allow outgoing transitions"
            );
            for to in all_case_statuses {
                assert!(matches!(
                    from.transition_to(to),
                    Err(DomainError::InvalidStateTransition { .. })
                ));
            }
        } else {
            assert!(
                has_outgoing,
                "non-terminal status {from} must have at least one outgoing transition"
            );
        }
    }

    // Explicit key transitions
    assert!(
        RefundCaseStatus::PendingHumanApproval
            .transition_to(RefundCaseStatus::EscalatedApproval)
            .is_ok()
    );
    for target in [
        RefundCaseStatus::RefundExecuting,
        RefundCaseStatus::HumanRejected,
        RefundCaseStatus::WaitingCustomerInfo,
        RefundCaseStatus::FailedManualReview,
    ] {
        assert!(
            RefundCaseStatus::EscalatedApproval
                .transition_to(target)
                .is_ok()
        );
    }
    assert!(
        RefundCaseStatus::WaitingCustomerInfo
            .transition_to(RefundCaseStatus::Expired)
            .is_ok()
    );
    assert!(
        RefundCaseStatus::Reconciling
            .transition_to(RefundCaseStatus::RefundExecuting)
            .is_ok()
    );
    assert!(
        RefundCaseStatus::Reconciling
            .transition_to(RefundCaseStatus::FailedManualReview)
            .is_ok()
    );
    assert!(
        RefundCaseStatus::FailedManualReview
            .resolve_gateway_settlement(false)
            .is_err()
    );
    assert_eq!(
        RefundCaseStatus::FailedManualReview.resolve_gateway_settlement(true),
        Ok(RefundCaseStatus::Refunded)
    );
    assert_eq!(
        RefundCaseStatus::Reconciling.resolve_gateway_settlement(false),
        Ok(RefundCaseStatus::Refunded)
    );

    // RefundTxStatus transitions
    let all_tx_statuses = [
        RefundTxStatus::Pending,
        RefundTxStatus::UnknownTimeout,
        RefundTxStatus::Succeeded,
        RefundTxStatus::Failed,
    ];
    for from in [RefundTxStatus::Succeeded, RefundTxStatus::Failed] {
        for to in all_tx_statuses {
            assert!(!from.can_transition_to(to));
        }
    }
    assert!(!RefundTxStatus::Pending.can_transition_to(RefundTxStatus::Pending));
    for to in [
        RefundTxStatus::Pending,
        RefundTxStatus::Succeeded,
        RefundTxStatus::Failed,
    ] {
        assert!(RefundTxStatus::UnknownTimeout.transition_to(to).is_ok());
    }
}

#[test]
fn manual_resolution_requires_all_gateway_transactions_failed() {
    assert!(
        RefundTxStatus::Failed
            .ensure_manual_resolution_allowed()
            .is_ok()
    );
    for status in [
        RefundTxStatus::Pending,
        RefundTxStatus::UnknownTimeout,
        RefundTxStatus::Succeeded,
    ] {
        assert!(matches!(
            status.ensure_manual_resolution_allowed(),
            Err(DomainError::Conflict(_))
        ));
    }
}

#[test]
fn state_machine_manual_resolution_only_allows_failed_manual_review() {
    let all_case_statuses = [
        RefundCaseStatus::Analyzing,
        RefundCaseStatus::WaitingCustomerInfo,
        RefundCaseStatus::EvaluatingEligibility,
        RefundCaseStatus::AutoRejected,
        RefundCaseStatus::PendingHumanApproval,
        RefundCaseStatus::EscalatedApproval,
        RefundCaseStatus::HumanRejected,
        RefundCaseStatus::RefundExecuting,
        RefundCaseStatus::Reconciling,
        RefundCaseStatus::Refunded,
        RefundCaseStatus::FailedManualReview,
        RefundCaseStatus::Expired,
    ];
    for from in all_case_statuses {
        for kind in [
            ManualResolutionKind::MarkRefunded,
            ManualResolutionKind::CloseRejected,
        ] {
            if from == RefundCaseStatus::FailedManualReview {
                assert_eq!(from.resolve_manually(kind), Ok(kind.target_status()));
            } else {
                assert!(matches!(
                    from.resolve_manually(kind),
                    Err(DomainError::InvalidStateTransition { .. })
                ));
            }
        }
    }
}

#[test]
fn money_formatting_and_order_refund_errors() {
    assert_eq!(twd(1500).to_string(), "TWD 1500");
    assert_eq!(
        Money::new(1205, Currency::Usd).unwrap().to_string(),
        "USD 12.05"
    );
    assert_eq!(Money::zero(Currency::Usd).to_string(), "USD 0.00");

    assert_eq!(Currency::from_str(" twd ").unwrap(), Currency::Twd);
    assert_eq!(Currency::from_str("usd").unwrap(), Currency::Usd);
    assert!(matches!(
        Currency::from_str("EUR"),
        Err(DomainError::InvalidMoney(_))
    ));

    let order = sample_order(OrderStatus::Paid, 1_000, 1);
    assert!(matches!(
        order.apply_refund(Money::new(100, Currency::Usd).unwrap()),
        Err(DomainError::InvalidMoney(_))
    ));
    assert!(matches!(
        order.apply_refund(twd(1_001)),
        Err(DomainError::Conflict(_))
    ));
}

#[test]
fn domain_enums_roundtrip_as_str_and_from_str() {
    macro_rules! check_enum {
        ($ty:ty, [$($val:expr),+ $(,)?]) => {
            for v in [$($val),+] {
                assert_eq!(<$ty>::from_str(v.as_str()).unwrap(), v);
            }
            assert!(matches!(<$ty>::from_str("NOPE"), Err(DomainError::Validation(_))));
        };
    }

    check_enum!(
        UserRole,
        [
            UserRole::CustomerSupport,
            UserRole::RefundReviewer,
            UserRole::FinanceApprover,
            UserRole::Auditor,
            UserRole::Admin,
            UserRole::ServiceAccount,
        ]
    );
    check_enum!(
        OrderStatus,
        [
            OrderStatus::PendingPayment,
            OrderStatus::Paid,
            OrderStatus::Shipping,
            OrderStatus::Shipped,
            OrderStatus::Delivered,
            OrderStatus::PartiallyRefunded,
            OrderStatus::Refunded,
            OrderStatus::Cancelled,
        ]
    );
    check_enum!(
        RefundCaseStatus,
        [
            RefundCaseStatus::Analyzing,
            RefundCaseStatus::WaitingCustomerInfo,
            RefundCaseStatus::EvaluatingEligibility,
            RefundCaseStatus::AutoRejected,
            RefundCaseStatus::PendingHumanApproval,
            RefundCaseStatus::EscalatedApproval,
            RefundCaseStatus::HumanRejected,
            RefundCaseStatus::RefundExecuting,
            RefundCaseStatus::Reconciling,
            RefundCaseStatus::Refunded,
            RefundCaseStatus::FailedManualReview,
            RefundCaseStatus::Expired,
        ]
    );
    check_enum!(
        RiskLevel,
        [
            RiskLevel::Low,
            RiskLevel::Medium,
            RiskLevel::High,
            RiskLevel::Critical,
        ]
    );
    check_enum!(
        ApprovalDecisionKind,
        [
            ApprovalDecisionKind::Approve,
            ApprovalDecisionKind::Reject,
            ApprovalDecisionKind::RequestInfo,
        ]
    );
    check_enum!(
        ApprovalStatus,
        [
            ApprovalStatus::Pending,
            ApprovalStatus::Approved,
            ApprovalStatus::Rejected,
            ApprovalStatus::InfoRequested,
            ApprovalStatus::Escalated,
        ]
    );
    check_enum!(
        RefundTxStatus,
        [
            RefundTxStatus::Pending,
            RefundTxStatus::UnknownTimeout,
            RefundTxStatus::Succeeded,
            RefundTxStatus::Failed,
        ]
    );
    check_enum!(
        ActorType,
        [
            ActorType::Customer,
            ActorType::LlmAgent,
            ActorType::Workflow,
            ActorType::System,
            ActorType::Human,
        ]
    );
    check_enum!(
        IdempotencyStatus,
        [IdempotencyStatus::InProgress, IdempotencyStatus::Completed]
    );
}

#[test]
fn user_debug_redacts_password_hash_and_ineligibility_code_is_screaming_snake_case() {
    let now = Utc::now();
    let user = User {
        id: Uuid::new_v4(),
        email: "reviewer@example.com".to_owned(),
        password_hash: "super-secret-argon2-hash".to_owned(),
        role: UserRole::RefundReviewer,
        is_active: true,
        token_version: 1,
        mfa_enabled: false,
        mfa_totp_secret_enc: None,
        mfa_last_used_step: None,
        created_at: now,
        updated_at: now,
    };
    let dbg = format!("{user:?}");
    assert!(!dbg.contains("super-secret-argon2-hash"));
    assert!(dbg.contains("[REDACTED]"));

    assert_eq!(IneligibilityCode::InvalidAmount.as_str(), "INVALID_AMOUNT");
    assert_eq!(
        IneligibilityCode::CurrencyMismatch.as_str(),
        "CURRENCY_MISMATCH"
    );
    assert_eq!(
        IneligibilityCode::OrderStatusNotRefundable.as_str(),
        "ORDER_STATUS_NOT_REFUNDABLE"
    );
    assert_eq!(
        IneligibilityCode::ExceedsRefundableBalance.as_str(),
        "EXCEEDS_REFUNDABLE_BALANCE"
    );
    assert_eq!(
        IneligibilityCode::RefundWindowExpired.as_str(),
        "REFUND_WINDOW_EXPIRED"
    );
}

#[test]
fn extract_order_no_normalizes_case_and_rejects_short_tokens() {
    assert_eq!(
        extract_order_no("請幫我退貨 ord-2026-001"),
        Some("ORD-2026-001".to_owned())
    );
    assert_eq!(
        extract_order_no("訂單ORD-2026-002瑕疵"),
        Some("ORD-2026-002".to_owned())
    );
    assert_eq!(extract_order_no("ORD-12"), None);
    assert_eq!(extract_order_no("沒有訂單編號"), None);
    assert_eq!(extract_order_no("RECORD-2026-001"), None);
    assert_eq!(extract_order_no("PASSWORD-123456"), None);
    assert_eq!(
        extract_order_no("RECORD-2026-999 ORD-12 請退 ord-2026-003---"),
        Some("ORD-2026-003".to_owned())
    );
    assert_eq!(extract_order_no(&format!("ORD-{}", "1".repeat(80))), None);
    assert_eq!(extract_order_no("ORD-ABCDEFGH"), None);

    assert!(RefundCaseStatus::Analyzing.is_awaiting_customer_input());
    assert!(RefundCaseStatus::WaitingCustomerInfo.is_awaiting_customer_input());
    assert!(!RefundCaseStatus::PendingHumanApproval.is_awaiting_customer_input());
    assert!(!RefundCaseStatus::Refunded.is_awaiting_customer_input());
}

#[test]
fn validate_image_attachment_enforces_magic_bytes_mime_and_size() {
    let png = b"\x89PNG\r\n\x1A\n\x00\x00\x00\rIHDR";
    assert_eq!(
        validate_image_attachment("image/png; charset=binary", png).unwrap(),
        ("image/png", "png")
    );
    assert_eq!(
        validate_image_attachment("application/octet-stream", png).unwrap(),
        ("image/png", "png")
    );

    let jpeg = [0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10];
    assert_eq!(
        validate_image_attachment("image/jpg", &jpeg).unwrap(),
        ("image/jpeg", "jpg")
    );

    let gif = b"GIF89a\x01\x00\x01\x00";
    assert_eq!(
        validate_image_attachment("image/gif", gif).unwrap(),
        ("image/gif", "gif")
    );

    let webp = b"RIFF\x24\x00\x00\x00WEBPVP8 ";
    assert_eq!(
        validate_image_attachment("image/webp", webp).unwrap(),
        ("image/webp", "webp")
    );

    assert!(matches!(
        validate_image_attachment("image/png", b""),
        Err(DomainError::Validation(_))
    ));
    assert!(matches!(
        validate_image_attachment("image/png", b"<html><script>alert(1)</script></html>"),
        Err(DomainError::Validation(_))
    ));
    assert!(matches!(
        validate_image_attachment("image/jpeg", png),
        Err(DomainError::Validation(_))
    ));

    let mut oversized = vec![0u8; MAX_ATTACHMENT_BYTES + 1];
    oversized[..8].copy_from_slice(b"\x89PNG\r\n\x1A\n");
    assert!(matches!(
        validate_image_attachment("image/png", &oversized),
        Err(DomainError::Validation(_))
    ));
}

#[test]
fn notification_outbox_enums_and_canonical_dedupe_key() {
    use domain::{
        NotificationChannel, NotificationEventKind, NotificationStatus,
        canonical_case_notification_dedupe_key,
    };
    use std::str::FromStr;

    assert!(!NotificationStatus::Pending.is_terminal());
    assert!(!NotificationStatus::Processing.is_terminal());
    assert!(NotificationStatus::Sent.is_terminal());
    assert!(NotificationStatus::DeadLetter.is_terminal());

    assert!(NotificationStatus::Pending.can_manual_retry());
    assert!(!NotificationStatus::Processing.can_manual_retry());
    assert!(!NotificationStatus::Sent.can_manual_retry());
    assert!(NotificationStatus::DeadLetter.can_manual_retry());

    assert_eq!(
        NotificationStatus::from_str("dead_letter").unwrap(),
        NotificationStatus::DeadLetter
    );
    assert_eq!(
        NotificationChannel::from_str("LINE").unwrap(),
        NotificationChannel::Line
    );
    assert_eq!(
        NotificationEventKind::from_str("refund_succeeded").unwrap(),
        NotificationEventKind::RefundSucceeded
    );

    let case_id = Uuid::nil();
    assert_eq!(
        canonical_case_notification_dedupe_key(case_id, NotificationEventKind::RefundSucceeded),
        format!("case:{case_id}:REFUND_SUCCEEDED")
    );
}
