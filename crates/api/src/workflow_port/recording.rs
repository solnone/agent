//! Thread-safe recording [`WorkflowDispatcher`] for contract tests and non-Temporal dev mode.

use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicBool, Ordering},
    },
};

use async_trait::async_trait;
use domain::{ApprovalDecisionKind, DomainError};
use uuid::Uuid;
use workflows::WorkflowStatusSnapshot;

use super::WorkflowDispatcher;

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

fn lock_dispatcher<T>(mutex: &Mutex<T>) -> Result<MutexGuard<'_, T>, DomainError> {
    mutex.lock().map_err(|err| {
        DomainError::Infrastructure(format!("workflow dispatcher lock poisoned: {err}"))
    })
}

/// Thread-safe recording dispatcher used in contract tests and when `Temporal` is disabled.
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

    fn record_line_message(
        &self,
        workflow_id: &str,
        event_id: &str,
        customer_line_id: &str,
        text: &str,
        reply_token: Option<&str>,
        image_message_id: Option<&str>,
    ) -> Result<String, DomainError> {
        lock_dispatcher(&self.messages)?.push(DispatchedLineMessage {
            workflow_id: workflow_id.to_owned(),
            event_id: event_id.to_owned(),
            customer_line_id: customer_line_id.to_owned(),
            text: text.to_owned(),
            reply_token: reply_token.map(str::to_owned),
            image_message_id: image_message_id.map(str::to_owned),
        });
        Ok(workflow_id.to_owned())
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
        self.record_line_message(
            workflow_id,
            event_id,
            customer_line_id,
            text,
            reply_token,
            None,
        )
    }

    async fn dispatch_line_image_message(
        &self,
        workflow_id: &str,
        event_id: &str,
        customer_line_id: &str,
        message_id: &str,
        reply_token: Option<&str>,
    ) -> Result<String, DomainError> {
        self.record_line_message(
            workflow_id,
            event_id,
            customer_line_id,
            "",
            reply_token,
            Some(message_id),
        )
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
        lock_dispatcher(&self.decisions)?.push(DispatchedHumanDecision {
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
        Ok(lock_dispatcher(&self.status_snapshots)?
            .get(workflow_id)
            .cloned())
    }

    async fn check_health(&self) -> Result<(), DomainError> {
        let guard = lock_dispatcher(&self.health_error)?;
        match guard.as_deref() {
            Some(msg) => Err(DomainError::Infrastructure(msg.to_owned())),
            None => Ok(()),
        }
    }
}
