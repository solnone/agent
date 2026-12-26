//! Workflow engine dispatch port decoupling HTTP ingress from `Temporal` implementation.

mod recording;
mod temporal;

use async_trait::async_trait;
use domain::{ApprovalDecisionKind, DomainError};
use uuid::Uuid;
use workflows::WorkflowStatusSnapshot;

pub use recording::{DispatchedHumanDecision, DispatchedLineMessage, RecordingWorkflowDispatcher};
pub use temporal::TemporalWorkflowDispatcher;

/// Port used by HTTP handlers to start/signal/query workflows and submit human decisions.
#[async_trait]
pub trait WorkflowDispatcher: Send + Sync {
    /// Returns `true` when this dispatcher delegates LINE image downloads to a durable worker activity.
    fn supports_async_image_ingestion(&self) -> bool {
        false
    }

    /// Starts (or signals) the target customer refund workflow with an incoming LINE message.
    async fn dispatch_line_message(
        &self,
        workflow_id: &str,
        event_id: &str,
        customer_line_id: &str,
        text: &str,
        reply_token: Option<&str>,
    ) -> Result<String, DomainError>;

    /// Starts (or signals) the target workflow to download and persist a LINE image asynchronously.
    async fn dispatch_line_image_message(
        &self,
        workflow_id: &str,
        event_id: &str,
        customer_line_id: &str,
        message_id: &str,
        reply_token: Option<&str>,
    ) -> Result<String, DomainError> {
        let fallback_text = format!("[顧客已上傳佐證圖片] line_message_id={message_id}");
        self.dispatch_line_message(
            workflow_id,
            event_id,
            customer_line_id,
            &fallback_text,
            reply_token,
        )
        .await
    }

    /// Submits a validated human-in-the-loop approval decision to a waiting workflow.
    async fn dispatch_human_decision(
        &self,
        workflow_id: &str,
        trace_id: &str,
        task_id: Uuid,
        actor_id: Uuid,
        decision: ApprovalDecisionKind,
        note: Option<&str>,
    ) -> Result<(), DomainError>;

    /// Queries the live state of a workflow by `workflow_id`, or returns `Ok(None)` if unavailable.
    async fn query_status(
        &self,
        workflow_id: &str,
    ) -> Result<Option<WorkflowStatusSnapshot>, DomainError>;

    /// Verifies that the backing workflow engine is reachable and ready to accept requests.
    async fn check_health(&self) -> Result<(), DomainError>;
}
