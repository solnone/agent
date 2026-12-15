//! Role 2: Durable Workflow Engine powered by Temporal Rust SDK.
//!
//! Orchestrates refund lifecycle states, customer clarification signals,
//! human-in-the-loop approval updates, SLA timers, and timeout reconciliation.

/// Default Temporal task queue name for refund workflows and activities.
pub const REFUND_TASK_QUEUE: &str = "refund-workflow-queue";

/// Builds the deterministic Temporal workflow ID for a customer refund session.
#[must_use]
pub fn deterministic_refund_workflow_id(customer_line_id: &str, session_key: &str) -> String {
    format!("refund-{customer_line_id}-{session_key}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn workflow_id_is_deterministic() {
        let a = deterministic_refund_workflow_id("U123", "20261215");
        let b = deterministic_refund_workflow_id("U123", "20261215");
        assert_eq!(a, b);
        assert_eq!(a, "refund-U123-20261215");
    }
}
