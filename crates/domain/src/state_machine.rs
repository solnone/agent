//! Deterministic state transition rules for refund cases and gateway transactions.

use crate::{
    error::DomainError,
    model::{ManualResolutionKind, RefundCaseStatus, RefundTxStatus},
};

impl RefundCaseStatus {
    /// Returns `true` if transitioning from `self` to `target` is permitted by the state machine.
    pub const fn can_transition_to(self, target: Self) -> bool {
        matches!(
            (self, target),
            (
                Self::Analyzing,
                Self::WaitingCustomerInfo | Self::EvaluatingEligibility | Self::AutoRejected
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
