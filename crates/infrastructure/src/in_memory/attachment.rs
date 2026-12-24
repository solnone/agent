//! In-memory `CaseAttachmentRepository`.

use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, Mutex},
};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use domain::DomainError;
use uuid::Uuid;

use super::lock_err;

/// Thread-safe in-memory `CaseAttachmentRepository`.
#[derive(Debug, Default, Clone)]
pub struct InMemoryCaseAttachmentRepository {
    attachments: Arc<Mutex<HashMap<Uuid, domain::CaseAttachment>>>,
}

impl InMemoryCaseAttachmentRepository {
    /// Creates an empty in-memory attachment repository.
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl domain::CaseAttachmentRepository for InMemoryCaseAttachmentRepository {
    async fn create(
        &self,
        input: domain::CreateCaseAttachment,
    ) -> Result<domain::CaseAttachment, DomainError> {
        let mut guard = self.attachments.lock().map_err(|e| lock_err(&e))?;
        if guard
            .values()
            .any(|a| a.line_message_id == input.line_message_id)
        {
            return Err(DomainError::Conflict(format!(
                "duplicate line_message_id '{}'",
                input.line_message_id
            )));
        }
        if guard.values().any(|a| a.storage_key == input.storage_key) {
            return Err(DomainError::Conflict(format!(
                "duplicate storage_key '{}'",
                input.storage_key
            )));
        }
        let attachment = domain::CaseAttachment {
            id: Uuid::now_v7(),
            case_id: input.case_id,
            workflow_id: input.workflow_id,
            customer_line_id: input.customer_line_id,
            line_message_id: input.line_message_id,
            content_type: input.content_type,
            size_bytes: input.size_bytes,
            sha256: input.sha256,
            storage_key: input.storage_key,
            created_at: Utc::now(),
        };
        guard.insert(attachment.id, attachment.clone());
        Ok(attachment)
    }

    async fn find_by_id(&self, id: Uuid) -> Result<Option<domain::CaseAttachment>, DomainError> {
        let guard = self.attachments.lock().map_err(|e| lock_err(&e))?;
        Ok(guard.get(&id).cloned())
    }

    async fn find_by_line_message_id(
        &self,
        line_message_id: &str,
    ) -> Result<Option<domain::CaseAttachment>, DomainError> {
        let guard = self.attachments.lock().map_err(|e| lock_err(&e))?;
        Ok(guard
            .values()
            .find(|a| a.line_message_id == line_message_id)
            .cloned())
    }

    async fn list_by_case(
        &self,
        case_id: Uuid,
    ) -> Result<Vec<domain::CaseAttachment>, DomainError> {
        let guard = self.attachments.lock().map_err(|e| lock_err(&e))?;
        let mut items: Vec<domain::CaseAttachment> = guard
            .values()
            .filter(|a| a.case_id == Some(case_id))
            .cloned()
            .collect();
        items.sort_by_key(|a| (a.created_at, a.id));
        Ok(items)
    }

    async fn list_by_case_ids(
        &self,
        case_ids: &[Uuid],
    ) -> Result<Vec<domain::CaseAttachment>, DomainError> {
        if case_ids.is_empty() {
            return Ok(Vec::new());
        }
        let id_set: HashSet<Uuid> = case_ids.iter().copied().collect();
        let guard = self.attachments.lock().map_err(|e| lock_err(&e))?;
        let mut items: Vec<domain::CaseAttachment> = guard
            .values()
            .filter(|a| a.case_id.is_some_and(|cid| id_set.contains(&cid)))
            .cloned()
            .collect();
        items.sort_by_key(|a| (a.created_at, a.id));
        Ok(items)
    }

    async fn list_by_workflow(
        &self,
        workflow_id: &str,
    ) -> Result<Vec<domain::CaseAttachment>, DomainError> {
        let guard = self.attachments.lock().map_err(|e| lock_err(&e))?;
        let mut items: Vec<domain::CaseAttachment> = guard
            .values()
            .filter(|a| a.workflow_id == workflow_id)
            .cloned()
            .collect();
        items.sort_by_key(|a| (a.created_at, a.id));
        Ok(items)
    }

    async fn list_by_workflow_ids(
        &self,
        workflow_ids: &[String],
    ) -> Result<Vec<domain::CaseAttachment>, DomainError> {
        if workflow_ids.is_empty() {
            return Ok(Vec::new());
        }
        let wf_set: HashSet<&str> = workflow_ids.iter().map(String::as_str).collect();
        let guard = self.attachments.lock().map_err(|e| lock_err(&e))?;
        let mut items: Vec<domain::CaseAttachment> = guard
            .values()
            .filter(|a| wf_set.contains(a.workflow_id.as_str()))
            .cloned()
            .collect();
        items.sort_by_key(|a| (a.created_at, a.id));
        Ok(items)
    }

    async fn link_workflow_attachments_to_case(
        &self,
        workflow_id: &str,
        case_id: Uuid,
    ) -> Result<u64, DomainError> {
        let mut guard = self.attachments.lock().map_err(|e| lock_err(&e))?;
        let mut updated = 0_u64;
        for attachment in guard.values_mut() {
            if attachment.workflow_id == workflow_id && attachment.case_id.is_none() {
                attachment.case_id = Some(case_id);
                updated += 1;
            }
        }
        Ok(updated)
    }

    async fn list_orphans_older_than(
        &self,
        cutoff: DateTime<Utc>,
        batch_limit: u64,
    ) -> Result<Vec<domain::CaseAttachment>, DomainError> {
        let guard = self.attachments.lock().map_err(|e| lock_err(&e))?;
        let mut items: Vec<domain::CaseAttachment> = guard
            .values()
            .filter(|a| a.case_id.is_none() && a.created_at <= cutoff)
            .cloned()
            .collect();
        items.sort_by_key(|a| (a.created_at, a.id));
        let limit = usize::try_from(batch_limit.max(1)).unwrap_or(usize::MAX);
        items.truncate(limit);
        Ok(items)
    }

    async fn delete_unlinked_by_id(&self, id: Uuid) -> Result<bool, DomainError> {
        let mut guard = self.attachments.lock().map_err(|e| lock_err(&e))?;
        if guard.get(&id).is_some_and(|a| a.case_id.is_none()) {
            guard.remove(&id);
            return Ok(true);
        }
        Ok(false)
    }
}
