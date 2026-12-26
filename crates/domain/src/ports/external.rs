//! External gateway, LINE messaging, and attachment storage ports.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

use crate::{error::DomainError, money::Money};

/// Request sent to an external payment gateway for executing a refund.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatewayRefundRequest {
    pub provider_idempotency_key: String,
    pub order_no: String,
    pub amount: Money,
    pub reason: String,
}

/// Confirmed response returned by a payment gateway after executing a refund.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatewayRefundResponse {
    pub provider_tx_id: String,
    pub settled_at: DateTime<Utc>,
}

/// Status returned when querying a payment gateway by `provider_idempotency_key`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum GatewayQueryResult {
    /// Gateway confirmed the refund completed under this idempotency key.
    FoundSucceeded {
        provider_tx_id: String,
        amount_minor: i64,
    },
    /// Gateway recorded a permanent failure for this idempotency key.
    FoundFailed { reason: String },
    /// Gateway has no record of this idempotency key (safe to retry).
    NotFound,
}

/// Errors emitted by payment gateway adapters, distinguishing unknown timeout outcomes.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum GatewayError {
    /// Network timeout or truncated response; gateway state is unknown and MUST be reconciled.
    #[error("gateway timeout with unknown outcome: {0}")]
    TimeoutUnknownOutcome(String),

    /// Gateway explicitly reported transient unavailability (e.g. HTTP 503).
    #[error("gateway transiently unavailable: {0}")]
    TransientUnavailable(String),

    /// Gateway permanently rejected the refund request.
    #[error("gateway permanently declined refund: {0}")]
    PermanentDecline(String),
}

/// External payment gateway port supporting both execution and timeout reconciliation.
#[async_trait]
pub trait PaymentGateway: Send + Sync {
    async fn execute_refund(
        &self,
        req: GatewayRefundRequest,
    ) -> Result<GatewayRefundResponse, GatewayError>;

    async fn query_refund_by_idempotency_key(
        &self,
        provider_idempotency_key: &str,
    ) -> Result<GatewayQueryResult, GatewayError>;
}

/// LINE Messaging API notification port.
#[async_trait]
pub trait LineNotifier: Send + Sync {
    async fn reply_text(&self, reply_token: &str, text: &str) -> Result<(), DomainError>;
    async fn push_text(&self, customer_line_id: &str, text: &str) -> Result<(), DomainError>;

    /// Pushes a text message with an optional `X-Line-Retry-Key` `UUIDv4` for idempotency.
    async fn push_text_with_retry_key(
        &self,
        customer_line_id: &str,
        text: &str,
        _retry_key: Option<&str>,
    ) -> Result<(), DomainError> {
        self.push_text(customer_line_id, text).await
    }
}

/// LINE Messaging API binary content retrieval port.
#[async_trait]
pub trait LineContentFetcher: Send + Sync {
    async fn fetch_message_content(
        &self,
        message_id: &str,
    ) -> Result<crate::model::DownloadedLineContent, DomainError>;
}

/// Persistence port for customer-uploaded case evidence attachments.
#[async_trait]
pub trait CaseAttachmentRepository: Send + Sync {
    async fn create(
        &self,
        input: crate::model::CreateCaseAttachment,
    ) -> Result<crate::model::CaseAttachment, DomainError>;
    async fn find_by_id(
        &self,
        id: Uuid,
    ) -> Result<Option<crate::model::CaseAttachment>, DomainError>;
    async fn find_by_line_message_id(
        &self,
        line_message_id: &str,
    ) -> Result<Option<crate::model::CaseAttachment>, DomainError>;
    async fn list_by_case(
        &self,
        case_id: Uuid,
    ) -> Result<Vec<crate::model::CaseAttachment>, DomainError>;
    /// Batch-loads attachments linked to any of `case_ids`.
    async fn list_by_case_ids(
        &self,
        case_ids: &[Uuid],
    ) -> Result<Vec<crate::model::CaseAttachment>, DomainError>;
    async fn list_by_workflow(
        &self,
        workflow_id: &str,
    ) -> Result<Vec<crate::model::CaseAttachment>, DomainError>;
    /// Batch-loads attachments associated with any of `workflow_ids`.
    async fn list_by_workflow_ids(
        &self,
        workflow_ids: &[String],
    ) -> Result<Vec<crate::model::CaseAttachment>, DomainError>;
    async fn link_workflow_attachments_to_case(
        &self,
        workflow_id: &str,
        case_id: Uuid,
    ) -> Result<u64, DomainError>;

    /// Lists up to `batch_limit` unlinked attachments (`case_id IS NULL`) created at or before `cutoff`.
    async fn list_orphans_older_than(
        &self,
        cutoff: DateTime<Utc>,
        batch_limit: u64,
    ) -> Result<Vec<crate::model::CaseAttachment>, DomainError>;

    /// Deletes an unlinked (`case_id IS NULL`) attachment record by ID.
    /// Returns `Ok(false)` if absent or already linked to a case.
    async fn delete_unlinked_by_id(&self, id: Uuid) -> Result<bool, DomainError>;
}

/// Pluggable binary object storage port for case evidence attachments.
#[async_trait]
pub trait AttachmentStorage: Send + Sync {
    async fn put(
        &self,
        storage_key: &str,
        content_type: &str,
        bytes: Vec<u8>,
    ) -> Result<(), DomainError>;
    async fn get(&self, storage_key: &str) -> Result<Option<Vec<u8>>, DomainError>;
    /// Deletes `storage_key` idempotently; returns `Ok(true)` if removed or `Ok(false)` if absent.
    async fn delete(&self, storage_key: &str) -> Result<bool, DomainError>;
}
