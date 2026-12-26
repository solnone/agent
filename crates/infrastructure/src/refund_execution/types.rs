//! Command, outcome, error types, and shared helpers for refund execution and reconciliation.

use std::sync::Arc;

use chrono::{DateTime, Duration, Utc};
use domain::{
    ActorType, DomainError, GatewayError, Money, NewAuditLog, NewNotificationOutbox,
    NotificationChannel, NotificationEventKind, Order, OrderRepository, RefundCase,
    RefundCaseRepository, RefundCaseStatus, RefundTransaction, RefundTxStatus,
    canonical_case_notification_dedupe_key,
};
use thiserror::Error;
use uuid::Uuid;

/// Command to execute a refund against the payment gateway.
#[derive(Debug, Clone)]
pub struct ExecuteRefundCommand {
    pub trace_id: String,
    pub case_id: Uuid,
    pub order_no: String,
    pub amount: Money,
    pub reason: String,
    pub provider_idempotency_key: Option<String>,
    pub actor_type: ActorType,
    pub actor_id: String,
}

/// Outcome of executing a refund against the payment gateway.
#[derive(Debug, Clone)]
pub enum ExecuteRefundOutcome {
    Succeeded {
        tx: RefundTransaction,
        case_id: Uuid,
        order_status: String,
        already_succeeded: bool,
        settled_at: DateTime<Utc>,
    },
    TimeoutUnknown {
        tx: RefundTransaction,
        message: String,
    },
    HardDeclined {
        tx: RefundTransaction,
        reason: String,
        already_failed: bool,
    },
}

/// Command to reconcile an uncertain/timed-out refund transaction with the gateway.
#[derive(Debug, Clone)]
pub struct ReconcileRefundCommand {
    pub trace_id: String,
    pub tx_id: Uuid,
    pub expected_case_id: Option<Uuid>,
    pub order_no: Option<String>,
    pub actor_type: ActorType,
    pub actor_id: String,
    /// When `true`, marks a `NotFound` transaction `Failed` and moves the case to `FailedManualReview`
    /// instead of leaving it `Pending` (used on the final workflow retry attempt or exhaustion).
    pub fail_on_not_found: bool,
}

/// Command to reconcile the latest open (balance-holding) refund transaction for a case.
#[derive(Debug, Clone)]
pub struct ReconcileCaseLatestCommand {
    pub trace_id: String,
    pub case_id: Uuid,
    pub order_no: Option<String>,
    pub actor_type: ActorType,
    pub actor_id: String,
    pub fail_on_not_found: bool,
}

/// Outcome of reconciling an uncertain refund transaction.
#[derive(Debug, Clone)]
pub enum ReconcileRefundOutcome {
    AlreadySucceeded {
        tx: RefundTransaction,
        case_id: Uuid,
        order_status: String,
    },
    ConfirmedSucceeded {
        tx: RefundTransaction,
        case_id: Uuid,
        order_status: String,
        provider_tx_id: String,
    },
    NotFoundSafeToRetry {
        tx: RefundTransaction,
        case_id: Uuid,
    },
    ConfirmedFailed {
        tx: RefundTransaction,
        case_id: Uuid,
        reason: String,
    },
}

/// Error emitted by [`super::RefundExecutionService`], separating domain/infra errors from gateway errors.
#[derive(Debug, Error)]
pub enum RefundExecutionError {
    #[error(transparent)]
    Domain(#[from] DomainError),

    #[error(transparent)]
    Gateway(#[from] GatewayError),
}

pub(super) struct TxCaseTransition<'a> {
    pub(super) trace_id: &'a str,
    pub(super) case: &'a RefundCase,
    pub(super) actor_type: ActorType,
    pub(super) actor_id: &'a str,
    pub(super) tx_id: Uuid,
    pub(super) next_tx_status: RefundTxStatus,
    pub(super) failure_reason: Option<String>,
    pub(super) increment_attempt: bool,
    pub(super) reconciled_at: Option<DateTime<Utc>>,
    pub(super) next_case_status: RefundCaseStatus,
    pub(super) audit_action: &'a str,
    pub(super) audit_payload: serde_json::Value,
    pub(super) outbox_notification: Option<NewNotificationOutbox>,
}

pub(super) fn order_status_label(order: Option<&Order>) -> String {
    order.map_or_else(|| "UNKNOWN".to_owned(), |o| o.status.as_str().to_owned())
}

pub(super) async fn load_case(
    cases: &Arc<dyn RefundCaseRepository>,
    case_id: Uuid,
) -> Result<RefundCase, DomainError> {
    cases
        .find_by_id(case_id)
        .await?
        .ok_or_else(|| DomainError::NotFound(format!("refund case {case_id} not found")))
}

pub(super) async fn load_order_by_no(
    orders: &Arc<dyn OrderRepository>,
    order_no: &str,
) -> Result<Order, DomainError> {
    orders
        .find_by_order_no(order_no)
        .await?
        .ok_or_else(|| DomainError::NotFound(format!("order '{order_no}' not found")))
}

pub(super) fn build_case_audit_log(
    case: &RefundCase,
    trace_id: &str,
    actor_type: ActorType,
    actor_id: &str,
    action: &str,
    payload_json: serde_json::Value,
) -> NewAuditLog {
    NewAuditLog {
        trace_id: trace_id.to_owned(),
        workflow_id: Some(case.workflow_id.clone()),
        entity_type: "refund_case".to_owned(),
        entity_id: case.id.to_string(),
        actor_type,
        actor_id: actor_id.to_owned(),
        action: action.to_owned(),
        payload_json,
    }
}

pub(super) fn build_case_outbox_notification(
    case: &RefundCase,
    trace_id: &str,
    event_kind: NotificationEventKind,
    message: String,
    actor_type: ActorType,
    max_attempts: i32,
) -> NewNotificationOutbox {
    let now = Utc::now();
    // Give workflow fast-path delivery (which may hold a fresh reply_token) a brief head start.
    let next_attempt_at = if actor_type == ActorType::Workflow {
        now + Duration::seconds(5)
    } else {
        now
    };
    NewNotificationOutbox {
        dedupe_key: canonical_case_notification_dedupe_key(case.id, event_kind),
        case_id: Some(case.id),
        workflow_id: Some(case.workflow_id.clone()),
        trace_id: trace_id.to_owned(),
        channel: NotificationChannel::Line,
        event_kind,
        recipient_id: case.customer_line_id.clone(),
        message,
        max_attempts: max_attempts.max(1),
        next_attempt_at,
    }
}
