//! Role 2: Durable Workflow Engine powered by `Temporal` Rust SDK.
//!
//! Orchestrates refund lifecycle states, customer clarification signals,
//! human-in-the-loop approval updates, SLA timers, and timeout reconciliation.

pub mod activities;
pub mod client;
pub mod refund_workflow;
pub mod types;

pub use activities::RefundActivities;
pub use client::{
    DEFAULT_TEMPORAL_READINESS_TIMEOUT, TemporalReadinessProbe, check_temporal_health,
    connect_temporal_client,
};
pub use refund_workflow::RefundWorkflow;
pub use types::{
    CustomerMessageSignal, HumanDecisionAck, HumanDecisionUpdate, IngestLineImageInput,
    IngestLineImageOutput, NotifyOutboxMeta, RefundWorkflowInput, RefundWorkflowOutput,
    RefundWorkflowTimings, WorkflowStatusSnapshot,
};

/// Default `Temporal` task queue name for refund workflows and activities.
pub const REFUND_TASK_QUEUE: &str = "refund-workflow-queue";

/// Default session key for unassigned customer refund intake workflows.
pub const DEFAULT_REFUND_SESSION_KEY: &str = "active";

/// Builds the deterministic `Temporal` workflow ID for a customer refund session.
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
