//! Deterministic state transition rules for refund cases and gateway transactions.

use crate::{
    error::DomainError,
    model::{ManualResolutionKind, RefundCaseStatus, RefundTxStatus},
};

impl RefundCaseStatus {
    /// Returns whether request details (`order_id`, `requested_amount`, `reason`) may still be
    /// edited. Once payment may have started or the case has entered manual review / terminal
    /// state, mutating these fields would desynchronize the case from ledger transactions.
    pub const fn can_edit_request_details(self) -> bool {
        matches!(
            self,
            Self::Analyzing
                | Self::WaitingCustomerInfo
                | Self::EvaluatingEligibility
                | Self::PendingHumanApproval
                | Self::EscalatedApproval
        )
    }

    /// Once payment may have started, moving the case would move its reserved balance
    /// to a different order.
    pub const fn can_change_order(self) -> bool {
        self.can_edit_request_details()
    }

    /// Returns `true` if transitioning from `self` to `target` is permitted by the state machine.
    pub const fn can_transition_to(self, target: Self) -> bool {
        matches!(
            (self, target),
            (
                Self::Analyzing,
                Self::WaitingCustomerInfo
                    | Self::EvaluatingEligibility
                    | Self::AutoRejected
                    | Self::Expired
            ) | (Self::WaitingCustomerInfo, Self::Analyzing | Self::Expired)
                | (
                    Self::EvaluatingEligibility,
                    Self::AutoRejected | Self::PendingHumanApproval | Self::RefundExecuting
                )
                | (
                    Self::PendingHumanApproval,
                    Self::RefundExecuting
                        | Self::HumanRejected
                        | Self::WaitingCustomerInfo
                        | Self::EscalatedApproval
                )
                | (
                    Self::EscalatedApproval,
                    Self::RefundExecuting
                        | Self::HumanRejected
                        | Self::WaitingCustomerInfo
                        | Self::FailedManualReview
                )
                | (
                    Self::RefundExecuting,
                    Self::Refunded | Self::Reconciling | Self::FailedManualReview
                )
                | (
                    Self::Reconciling,
                    Self::Refunded | Self::RefundExecuting | Self::FailedManualReview
                )
        )
    }

    /// Attempts a validated transition from `self` to `target`.
    pub fn transition_to(self, target: Self) -> Result<Self, DomainError> {
        if self.can_transition_to(target) {
            Ok(target)
        } else {
            Err(DomainError::InvalidStateTransition {
                from: self.to_string(),
                to: target.to_string(),
            })
        }
    }

    /// Validates the case transition for a gateway-confirmed refund settlement.
    ///
    /// `FailedManualReview` is terminal for automated flow, so settling it requires an explicit
    /// reconciliation-confirmed override (`allow_failed_manual_review`) to prevent duplicate refunds.
    pub fn resolve_gateway_settlement(
        self,
        allow_failed_manual_review: bool,
    ) -> Result<Self, DomainError> {
        if self == Self::Refunded {
            return Ok(self);
        }
        if self == Self::FailedManualReview {
            if allow_failed_manual_review {
                return Ok(Self::Refunded);
            }
            return Err(DomainError::InvalidStateTransition {
                from: self.to_string(),
                to: Self::Refunded.to_string(),
            });
        }
        self.transition_to(Self::Refunded)
    }

    /// Validates an explicit manual finance/admin resolution out of `FailedManualReview`.
    pub fn resolve_manually(self, resolution: ManualResolutionKind) -> Result<Self, DomainError> {
        let target = resolution.target_status();
        if self != Self::FailedManualReview {
            return Err(DomainError::InvalidStateTransition {
                from: self.to_string(),
                to: target.to_string(),
            });
        }
        Ok(target)
    }
}

impl RefundTxStatus {
    /// Returns whether the amount must still be held against the order balance.
    pub const fn holds_refund_balance(self) -> bool {
        matches!(self, Self::Pending | Self::UnknownTimeout)
    }

    /// Returns whether transitioning into `self` with `failure_reason: None` clears any previous
    /// transient failure message (both on settlement and on retry back to `Pending`).
    pub const fn clears_failure_reason(self) -> bool {
        matches!(self, Self::Succeeded | Self::Pending)
    }

    /// Returns `true` if transitioning from `self` to `target` is permitted.
    pub const fn can_transition_to(self, target: Self) -> bool {
        matches!(
            (self, target),
            (
                Self::Pending,
                Self::Succeeded | Self::UnknownTimeout | Self::Failed
            ) | (
                Self::UnknownTimeout,
                Self::Succeeded | Self::Failed | Self::Pending
            )
        )
    }

    /// Verifies that a gateway refund transaction no longer blocks manual resolution.
    ///
    /// Only `Failed` transactions are safe to resolve manually: `Succeeded` would duplicate
    /// an already-completed refund, while `Pending` / `UnknownTimeout` may still settle at the
    /// gateway and must be reconciled first.
    pub fn ensure_manual_resolution_allowed(self) -> Result<(), DomainError> {
        match self {
            Self::Failed => Ok(()),
            Self::Succeeded => Err(DomainError::Conflict(
                "case already has a succeeded gateway refund transaction".to_owned(),
            )),
            Self::Pending | Self::UnknownTimeout => Err(DomainError::Conflict(format!(
                "case has an unresolved gateway refund transaction in {} state; reconcile it before manual resolution",
                self.as_str()
            ))),
        }
    }

    /// Attempts a validated transition from `self` to `target`.
    pub fn transition_to(self, target: Self) -> Result<Self, DomainError> {
        if self.can_transition_to(target) {
            Ok(target)
        } else {
            Err(DomainError::InvalidStateTransition {
                from: self.to_string(),
                to: target.to_string(),
            })
        }
    }
}
