//! Shared LINE image evidence validation, deduplication, storage, and audit service.
//!
//! Used by both Role 3 HTTP webhooks/simulator (`api`) and Role 2 Temporal activities
//! (`workflows`) so validation, idempotent deduplication, storage keys, and audit trails match.

use std::sync::Arc;

use chrono::{DateTime, Utc};
use domain::{
    ActorType, AttachmentStorage, AuditLogRepository, CaseAttachment, CaseAttachmentRepository,
    CreateCaseAttachment, DomainError, DownloadedLineContent, NewAuditLog,
    validate_image_attachment,
};
use serde_json::json;
use tracing::warn;
use uuid::Uuid;

use crate::{idempotency::sha256_hex, image_sanitizer::sanitize_image_metadata};

struct ImageAuditMeta<'a> {
    trace_id: &'a str,
    event_id: &'a str,
    workflow_id: &'a str,
    customer_line_id: &'a str,
    message_id: &'a str,
    metadata_stripped: bool,
}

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
        let sanitized = sanitize_image_metadata(canonical_mime, cmd.downloaded.bytes)?;
        let audit_meta = ImageAuditMeta {
            trace_id: cmd.trace_id,
            event_id: cmd.event_id,
            workflow_id: cmd.workflow_id,
            customer_line_id: cmd.customer_line_id,
            message_id: cmd.message_id,
            metadata_stripped: sanitized.metadata_stripped,
        };

        if let Some(existing) = self
            .attachments
            .find_by_line_message_id(cmd.message_id)
            .await?
        {
            return Ok(existing);
        }

        let size_bytes = i64::try_from(sanitized.bytes.len()).map_err(|_| {
            DomainError::Validation("image attachment size exceeds i64 range".to_owned())
        })?;
        let sha256 = sha256_hex(&sanitized.bytes);
        let storage_key = format!(
            "evidence/{}/{}.{ext}",
            sanitize_key_segment(cmd.customer_line_id),
            Uuid::now_v7()
        );
        self.storage
            .put(&storage_key, canonical_mime, sanitized.bytes)
            .await?;

        let storage_key_cleanup = storage_key.clone();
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
                if let Err(del_err) = self.storage.delete(&storage_key_cleanup).await {
                    warn!(
                        storage_key = %storage_key_cleanup,
                        error = %del_err,
                        "failed to clean up unreferenced duplicate attachment blob"
                    );
                }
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
            Err(err) => {
                if let Err(del_err) = self.storage.delete(&storage_key_cleanup).await {
                    warn!(
                        storage_key = %storage_key_cleanup,
                        error = %del_err,
                        "failed to clean up attachment blob after metadata insert error"
                    );
                }
                return Err(err);
            }
        };

        self.append_image_audit(audit_meta, &attachment).await;

        Ok(attachment)
    }

    async fn append_image_audit(&self, meta: ImageAuditMeta<'_>, attachment: &CaseAttachment) {
        if let Err(err) = self
            .audit_logs
            .append(NewAuditLog {
                trace_id: meta.trace_id.to_owned(),
                workflow_id: Some(meta.workflow_id.to_owned()),
                entity_type: "case_attachment".to_owned(),
                entity_id: attachment.id.to_string(),
                actor_type: ActorType::Customer,
                actor_id: meta.customer_line_id.to_owned(),
                action: "LINE_IMAGE_ATTACHMENT_RECEIVED".to_owned(),
                payload_json: json!({
                    "event_id": meta.event_id,
                    "line_message_id": meta.message_id,
                    "case_id": attachment.case_id,
                    "content_type": attachment.content_type,
                    "size_bytes": attachment.size_bytes,
                    "sha256": attachment.sha256,
                    "metadata_stripped": meta.metadata_stripped,
                }),
            })
            .await
        {
            warn!(
                trace_id = meta.trace_id,
                attachment_id = %attachment.id,
                error = %err,
                "failed to append LINE image attachment audit log"
            );
        }
    }

    /// Removes up to `batch_limit` unlinked orphan attachments (`case_id IS NULL`) created at or
    /// before `cutoff`. Deletes the DB row before the object blob so a concurrently linked
    /// attachment can never lose its underlying file.
    pub async fn purge_expired_orphans(
        &self,
        cutoff: DateTime<Utc>,
        batch_limit: u64,
    ) -> Result<u64, DomainError> {
        let orphans = self
            .attachments
            .list_orphans_older_than(cutoff, batch_limit)
            .await?;
        let mut purged = 0_u64;
        for orphan in orphans {
            if !self.attachments.delete_unlinked_by_id(orphan.id).await? {
                continue;
            }
            if let Err(err) = self.storage.delete(&orphan.storage_key).await {
                warn!(
                    attachment_id = %orphan.id,
                    storage_key = %orphan.storage_key,
                    error = %err,
                    "deleted orphan attachment record but failed removing object blob"
                );
            }
            purged += 1;
        }
        Ok(purged)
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
