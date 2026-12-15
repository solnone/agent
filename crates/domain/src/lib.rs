//! Pure domain layer for the LINE AI Refund System.
//!
//! Contains core value objects, deterministic state machines, eligibility &
//! risk-threshold policies, and port traits with zero I/O or framework coupling.

use thiserror::Error;

/// Canonical domain error type returned by value objects, state machines, and policies.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum DomainError {
    /// Attempted an illegal state transition in the refund lifecycle.
    #[error("invalid state transition from {from} to {to}")]
    InvalidStateTransition { from: String, to: String },

    /// Monetary arithmetic overflow, underflow, or currency mismatch.
    #[error("monetary operation error: {0}")]
    InvalidMoney(String),
}

/// Identifies the four architectural roles in the refund processing system.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SystemRole {
    /// Role 1: LLM intent understanding, clarification, and read-only tool selection.
    LlmAgent,
    /// Role 2: Durable workflow orchestration, pause/resume, timers, and retries.
    WorkflowEngine,
    /// Role 3: Deterministic business rules, idempotency, and payment execution.
    BusinessApi,
    /// Role 4: Human-in-the-loop approval for high-risk or escalated refunds.
    HumanReviewer,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domain_roles_are_distinct() {
        assert_ne!(SystemRole::LlmAgent, SystemRole::BusinessApi);
        assert_ne!(SystemRole::WorkflowEngine, SystemRole::HumanReviewer);
    }
}
