//! Live `Temporal` implementation of [`WorkflowDispatcher`].

use std::time::Duration;

use async_trait::async_trait;
use domain::{ApprovalDecisionKind, DomainError};
use temporalio_client::{
    Client, WorkflowExecuteUpdateOptions, WorkflowIdReusePolicy, WorkflowQueryOptions,
    WorkflowStartOptions,
    errors::{WorkflowQueryError, WorkflowUpdateError},
};
use uuid::Uuid;
use workflows::{
    CustomerMessageSignal, DEFAULT_TEMPORAL_READINESS_TIMEOUT, HumanDecisionUpdate, RefundWorkflow,
    RefundWorkflowInput, RefundWorkflowTimings, WorkflowStatusSnapshot, check_temporal_health,
};

use super::WorkflowDispatcher;

const TEMPORAL_RPC_TIMEOUT_SECS: u64 = 5;

/// Live `Temporal` implementation of [`WorkflowDispatcher`].
#[derive(Clone)]
pub struct TemporalWorkflowDispatcher {
    client: Client,
    task_queue: String,
    timings: RefundWorkflowTimings,
}

impl TemporalWorkflowDispatcher {
    /// Creates a dispatcher targeting `task_queue` using default production workflow timings.
    pub fn new(client: Client, task_queue: impl Into<String>) -> Self {
        Self {
            client,
            task_queue: task_queue.into(),
            timings: RefundWorkflowTimings::default(),
        }
    }

    /// Overrides the durable [`RefundWorkflowTimings`] applied to newly started workflows.
    #[must_use]
    pub const fn with_timings(mut self, timings: RefundWorkflowTimings) -> Self {
        self.timings = timings;
        self
    }

    async fn signal_with_start_customer(
        &self,
        workflow_id: &str,
        event_id: &str,
        customer_line_id: &str,
        mut signal_input: CustomerMessageSignal,
    ) -> Result<String, DomainError> {
        let start_opts = WorkflowStartOptions::new(self.task_queue.clone(), workflow_id.to_owned())
            .id_reuse_policy(WorkflowIdReusePolicy::AllowDuplicate)
            .build();

        let traceparent = infrastructure::current_traceparent();
        signal_input.traceparent.clone_from(&traceparent);
        let workflow_input = RefundWorkflowInput {
            customer_line_id: customer_line_id.to_owned(),
            trace_id: format!("line-{event_id}"),
            timings: self.timings.clone(),
            traceparent,
        };

        tokio::time::timeout(
            Duration::from_secs(TEMPORAL_RPC_TIMEOUT_SECS),
            self.client.signal_with_start_workflow(
                RefundWorkflow::run,
                workflow_input,
                RefundWorkflow::customer_message,
                signal_input,
                start_opts,
            ),
        )
        .await
        .map_err(|_| {
            DomainError::Infrastructure(format!(
                "timed out signaling Temporal workflow {workflow_id}"
            ))
        })?
        .map_err(|err| {
            DomainError::Infrastructure(format!(
                "failed to signal_with_start Temporal workflow {workflow_id}: {err}"
            ))
        })?;

        Ok(workflow_id.to_owned())
    }
}

#[async_trait]
impl WorkflowDispatcher for TemporalWorkflowDispatcher {
    fn supports_async_image_ingestion(&self) -> bool {
        true
    }

    async fn dispatch_line_message(
        &self,
        workflow_id: &str,
        event_id: &str,
        customer_line_id: &str,
        text: &str,
        reply_token: Option<&str>,
    ) -> Result<String, DomainError> {
        self.signal_with_start_customer(
            workflow_id,
            event_id,
            customer_line_id,
            CustomerMessageSignal {
                event_id: event_id.to_owned(),
                text: text.to_owned(),
                reply_token: reply_token.map(str::to_owned),
                image_message_id: None,
                traceparent: None,
            },
        )
        .await
    }

    async fn dispatch_line_image_message(
        &self,
        workflow_id: &str,
        event_id: &str,
        customer_line_id: &str,
        message_id: &str,
        reply_token: Option<&str>,
    ) -> Result<String, DomainError> {
        self.signal_with_start_customer(
            workflow_id,
            event_id,
            customer_line_id,
            CustomerMessageSignal {
                event_id: event_id.to_owned(),
                text: String::new(),
                reply_token: reply_token.map(str::to_owned),
                image_message_id: Some(message_id.to_owned()),
                traceparent: None,
            },
        )
        .await
    }

    async fn dispatch_human_decision(
        &self,
        workflow_id: &str,
        trace_id: &str,
        task_id: Uuid,
        actor_id: Uuid,
        decision: ApprovalDecisionKind,
        note: Option<&str>,
    ) -> Result<(), DomainError> {
        let handle = self
            .client
            .get_workflow_handle::<RefundWorkflow>(workflow_id);
        let opts = WorkflowExecuteUpdateOptions::builder()
            .update_id(format!(
                "human-decision-{task_id}-{actor_id}-{}",
                decision.as_str()
            ))
            .build();

        let update = HumanDecisionUpdate {
            task_id,
            actor_id,
            decision,
            note: note.map(str::to_owned),
            trace_id: Some(trace_id.to_owned()),
            traceparent: infrastructure::current_traceparent(),
        };

        tokio::time::timeout(
            Duration::from_secs(TEMPORAL_RPC_TIMEOUT_SECS),
            handle.execute_update(RefundWorkflow::submit_human_decision, update, opts),
        )
        .await
        .map_err(|_| {
            DomainError::Infrastructure(format!(
                "timed out executing Temporal approval update on {workflow_id}"
            ))
        })?
        .map_err(|err| match err {
            WorkflowUpdateError::Failed(failure) => DomainError::Conflict(format!(
                "workflow rejected human decision update: {}",
                failure.message
            )),
            WorkflowUpdateError::NotFound(_) => {
                DomainError::NotFound(format!("workflow '{workflow_id}' not found"))
            }
            other => DomainError::Infrastructure(format!(
                "failed to execute Temporal approval update on {workflow_id}: {other}"
            )),
        })?;

        Ok(())
    }

    async fn query_status(
        &self,
        workflow_id: &str,
    ) -> Result<Option<WorkflowStatusSnapshot>, DomainError> {
        let handle = self
            .client
            .get_workflow_handle::<RefundWorkflow>(workflow_id);

        match tokio::time::timeout(
            Duration::from_secs(TEMPORAL_RPC_TIMEOUT_SECS),
            handle.query(
                RefundWorkflow::get_status,
                (),
                WorkflowQueryOptions::default(),
            ),
        )
        .await
        {
            Err(_) => Err(DomainError::Infrastructure(format!(
                "timed out querying Temporal workflow {workflow_id}"
            ))),
            Ok(Ok(snapshot)) => Ok(Some(snapshot)),
            Ok(Err(WorkflowQueryError::NotFound(_))) => Ok(None),
            Ok(Err(err)) => Err(DomainError::Infrastructure(format!(
                "failed to query Temporal workflow {workflow_id}: {err}"
            ))),
        }
    }

    async fn check_health(&self) -> Result<(), DomainError> {
        check_temporal_health(&self.client, DEFAULT_TEMPORAL_READINESS_TIMEOUT)
            .await
            .map_err(DomainError::Infrastructure)
    }
}
