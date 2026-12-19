//! Shared LINE image evidence validation, deduplication, storage, and audit service.
//!
//! Used by both Role 3 HTTP webhooks/simulator (`api`) and Role 2 Temporal activities
//! (`workflows`) so validation, idempotent deduplication, storage keys, and audit trails match.

use std::sync::Arc;

use domain::{
    ActorType, AttachmentStorage, AuditLogRepository, CaseAttachment, CaseAttachmentRepository,
    CreateCaseAttachment, DomainError, DownloadedLineContent, NewAuditLog,
    validate_image_attachment,
};
use serde_json::json;
use tracing::warn;
use uuid::Uuid;

use crate::idempotency::sha256_hex;

/// Command to validate, persist, and audit a downloaded LINE image evidence attachment.
pub struct IngestImageCommand<'a> {
    pub trace_id: &'a str,
    pub event_id: &'a str,
    pub workflow_id: &'a str,
    pub case_id: Option<Uuid>,
    pub customer_line_id: &'a str,
    pub message_id: &'a str,
    pub downloaded: DownloadedLineContent,
}

/// Shared service coordinating image validation, storage upload, metadata persistence, and audit logging.
#[derive(Clone)]
pub struct AttachmentIngestionService {
    attachments: Arc<dyn CaseAttachmentRepository>,
    storage: Arc<dyn AttachmentStorage>,
    audit_logs: Arc<dyn AuditLogRepository>,
}

impl AttachmentIngestionService {
    /// Creates a new [`AttachmentIngestionService`].
    pub fn new(
        attachments: Arc<dyn CaseAttachmentRepository>,
        storage: Arc<dyn AttachmentStorage>,
        audit_logs: Arc<dyn AuditLogRepository>,
    ) -> Self {
        Self {
            attachments,
            storage,
            audit_logs,
        }
    }

    /// Validates, stores (or reuses if `message_id` already exists), and audits an image attachment.
    pub async fn store_or_reuse_image(
        &self,
        cmd: IngestImageCommand<'_>,
    ) -> Result<CaseAttachment, DomainError> {
        let (canonical_mime, ext) =
            validate_image_attachment(&cmd.downloaded.content_type, &cmd.downloaded.bytes)?;

        if let Some(existing) = self
            .attachments
            .find_by_line_message_id(cmd.message_id)
            .await?
        {
            return Ok(existing);
        }

        let size_bytes = i64::try_from(cmd.downloaded.bytes.len()).map_err(|_| {
            DomainError::Validation("image attachment size exceeds i64 range".to_owned())
        })?;
        let sha256 = sha256_hex(&cmd.downloaded.bytes);
        let storage_key = format!(
            "evidence/{}/{}.{ext}",
            sanitize_key_segment(cmd.customer_line_id),
            Uuid::now_v7()
        );
        self.storage
            .put(&storage_key, canonical_mime, cmd.downloaded.bytes)
            .await?;

        let attachment = match self
            .attachments
            .create(CreateCaseAttachment {
                case_id: cmd.case_id,
                workflow_id: cmd.workflow_id.to_owned(),
                customer_line_id: cmd.customer_line_id.to_owned(),
                line_message_id: cmd.message_id.to_owned(),
                content_type: canonical_mime.to_owned(),
                size_bytes,
                sha256,
                storage_key,
            })
            .await
        {
            Ok(created) => created,
            Err(DomainError::Conflict(_)) => {
                if let Some(existing) = self
                    .attachments
                    .find_by_line_message_id(cmd.message_id)
                    .await?
                {
                    return Ok(existing);
                }
                return Err(DomainError::Conflict(format!(
                    "attachment conflict for LINE message '{}'",
                    cmd.message_id
                )));
            }
            Err(err) => return Err(err),
        };

        if let Err(err) = self
            .audit_logs
            .append(NewAuditLog {
                trace_id: cmd.trace_id.to_owned(),
                workflow_id: Some(cmd.workflow_id.to_owned()),
                entity_type: "case_attachment".to_owned(),
                entity_id: attachment.id.to_string(),
                actor_type: ActorType::Customer,
                actor_id: cmd.customer_line_id.to_owned(),
                action: "LINE_IMAGE_ATTACHMENT_RECEIVED".to_owned(),
                payload_json: json!({
                    "event_id": cmd.event_id,
                    "line_message_id": cmd.message_id,
                    "case_id": attachment.case_id,
                    "content_type": attachment.content_type,
                    "size_bytes": attachment.size_bytes,
                    "sha256": attachment.sha256,
                }),
            })
            .await
        {
            warn!(
                trace_id = cmd.trace_id,
                attachment_id = %attachment.id,
                error = %err,
                "failed to append LINE image attachment audit log"
            );
        }

        Ok(attachment)
    }
}

/// Formats the normalized evidence summary forwarded to the LLM/workflow.
pub fn format_image_evidence_summary(attachment: &CaseAttachment) -> String {
    format!(
        "[顧客已上傳佐證圖片] attachment_id={} content_type={} size_bytes={}",
        attachment.id, attachment.content_type, attachment.size_bytes
    )
}

fn sanitize_key_segment(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .take(64)
        .collect();
    if cleaned.is_empty() {
        "unknown".to_owned()
    } else {
        cleaned
    }
}
