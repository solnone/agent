//! Workflow engine dispatch port decoupling HTTP ingress from `Temporal` implementation.

use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use async_trait::async_trait;
use domain::{ApprovalDecisionKind, DomainError};
use temporalio_client::{
    Client, WorkflowCountOptions, WorkflowExecuteUpdateOptions, WorkflowIdReusePolicy,
    WorkflowQueryOptions, WorkflowStartOptions,
    errors::{WorkflowQueryError, WorkflowUpdateError},
};
use uuid::Uuid;
use workflows::{
    CustomerMessageSignal, HumanDecisionUpdate, RefundWorkflow, RefundWorkflowInput,
    RefundWorkflowTimings, WorkflowStatusSnapshot,
};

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

const TEMPORAL_HEALTH_CHECK_TIMEOUT_SECS: u64 = 3;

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
            std::time::Duration::from_secs(5),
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
            std::time::Duration::from_secs(5),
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
            std::time::Duration::from_secs(5),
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
        tokio::time::timeout(
            Duration::from_secs(TEMPORAL_HEALTH_CHECK_TIMEOUT_SECS),
            self.client
                .count_workflows("", WorkflowCountOptions::default()),
        )
        .await
        .map_err(|_| {
            DomainError::Infrastructure(format!(
                "Temporal health check timed out after {TEMPORAL_HEALTH_CHECK_TIMEOUT_SECS}s"
            ))
        })?
        .map(|_| ())
        .map_err(|err| DomainError::Infrastructure(format!("Temporal health check failed: {err}")))
    }
}

/// Recorded workflow message dispatch event for tests and local non-Temporal operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DispatchedLineMessage {
    pub workflow_id: String,
    pub event_id: String,
    pub customer_line_id: String,
    pub text: String,
    pub reply_token: Option<String>,
    pub image_message_id: Option<String>,
}

/// Recorded human decision dispatch event for tests and local non-Temporal operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DispatchedHumanDecision {
    pub workflow_id: String,
    pub trace_id: String,
    pub task_id: Uuid,
    pub actor_id: Uuid,
    pub decision: ApprovalDecisionKind,
    pub note: Option<String>,
}

/// Thread-safe recording dispatcher used in Phase 2 contract tests and when `Temporal` is disabled.
#[derive(Debug, Default, Clone)]
pub struct RecordingWorkflowDispatcher {
    messages: Arc<Mutex<Vec<DispatchedLineMessage>>>,
    decisions: Arc<Mutex<Vec<DispatchedHumanDecision>>>,
    health_error: Arc<Mutex<Option<String>>>,
    status_snapshots: Arc<Mutex<HashMap<String, WorkflowStatusSnapshot>>>,
    async_image_ingestion: Arc<AtomicBool>,
}

impl RecordingWorkflowDispatcher {
    /// Creates an empty recording dispatcher.
    pub fn new() -> Self {
        Self::default()
    }

    /// Toggles whether `supports_async_image_ingestion` returns `true` (mimicking `Temporal`).
    pub fn set_async_image_ingestion(&self, enabled: bool) {
        self.async_image_ingestion.store(enabled, Ordering::Relaxed);
    }

    /// Configures a synthetic health error returned by `check_health` for readiness failure tests.
    pub fn set_health_error(&self, err: Option<String>) {
        if let Ok(mut guard) = self.health_error.lock() {
            *guard = err;
        }
    }

    /// Injects a synthetic workflow status snapshot returned by `query_status`.
    pub fn set_status_snapshot(
        &self,
        workflow_id: impl Into<String>,
        snapshot: WorkflowStatusSnapshot,
    ) {
        if let Ok(mut guard) = self.status_snapshots.lock() {
            guard.insert(workflow_id.into(), snapshot);
        }
    }

    /// Removes a previously injected workflow status snapshot.
    pub fn clear_status_snapshot(&self, workflow_id: &str) {
        if let Ok(mut guard) = self.status_snapshots.lock() {
            guard.remove(workflow_id);
        }
    }

    /// Returns all recorded LINE message dispatches.
    pub fn line_messages(&self) -> Vec<DispatchedLineMessage> {
        self.messages
            .lock()
            .map_or_else(|_| Vec::new(), |g| g.clone())
    }

    /// Returns all recorded human decision dispatches.
    pub fn human_decisions(&self) -> Vec<DispatchedHumanDecision> {
        self.decisions
            .lock()
            .map_or_else(|_| Vec::new(), |g| g.clone())
    }
}

#[async_trait]
impl WorkflowDispatcher for RecordingWorkflowDispatcher {
    fn supports_async_image_ingestion(&self) -> bool {
        self.async_image_ingestion.load(Ordering::Relaxed)
    }

    async fn dispatch_line_message(
        &self,
        workflow_id: &str,
        event_id: &str,
        customer_line_id: &str,
        text: &str,
        reply_token: Option<&str>,
    ) -> Result<String, DomainError> {
        let mut guard = self.messages.lock().map_err(|err| {
            DomainError::Infrastructure(format!("workflow dispatcher lock poisoned: {err}"))
        })?;
        guard.push(DispatchedLineMessage {
            workflow_id: workflow_id.to_owned(),
            event_id: event_id.to_owned(),
            customer_line_id: customer_line_id.to_owned(),
            text: text.to_owned(),
            reply_token: reply_token.map(str::to_owned),
            image_message_id: None,
        });
        Ok(workflow_id.to_owned())
    }

    async fn dispatch_line_image_message(
        &self,
        workflow_id: &str,
        event_id: &str,
        customer_line_id: &str,
        message_id: &str,
        reply_token: Option<&str>,
    ) -> Result<String, DomainError> {
        let mut guard = self.messages.lock().map_err(|err| {
            DomainError::Infrastructure(format!("workflow dispatcher lock poisoned: {err}"))
        })?;
        guard.push(DispatchedLineMessage {
            workflow_id: workflow_id.to_owned(),
            event_id: event_id.to_owned(),
            customer_line_id: customer_line_id.to_owned(),
            text: String::new(),
            reply_token: reply_token.map(str::to_owned),
            image_message_id: Some(message_id.to_owned()),
        });
        Ok(workflow_id.to_owned())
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
        let mut guard = self.decisions.lock().map_err(|err| {
            DomainError::Infrastructure(format!("workflow dispatcher lock poisoned: {err}"))
        })?;
        guard.push(DispatchedHumanDecision {
            workflow_id: workflow_id.to_owned(),
            trace_id: trace_id.to_owned(),
            task_id,
            actor_id,
            decision,
            note: note.map(str::to_owned),
        });
        Ok(())
    }

    async fn query_status(
        &self,
        workflow_id: &str,
    ) -> Result<Option<WorkflowStatusSnapshot>, DomainError> {
        let guard = self.status_snapshots.lock().map_err(|err| {
            DomainError::Infrastructure(format!("workflow dispatcher lock poisoned: {err}"))
        })?;
        Ok(guard.get(workflow_id).cloned())
    }

    async fn check_health(&self) -> Result<(), DomainError> {
        let guard = self.health_error.lock().map_err(|err| {
            DomainError::Infrastructure(format!("workflow dispatcher lock poisoned: {err}"))
        })?;
        match guard.as_deref() {
            Some(msg) => Err(DomainError::Infrastructure(msg.to_owned())),
            None => Ok(()),
        }
    }
}
