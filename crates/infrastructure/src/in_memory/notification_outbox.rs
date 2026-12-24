//! In-memory `NotificationOutboxRepository`.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use domain::{
    DomainError, NewNotificationOutbox, NotificationListFilter, NotificationOutboxEntry,
    NotificationOutboxRepository, NotificationStatus, NotificationStatusCounts,
};
use uuid::Uuid;

use super::lock_err;

/// Thread-safe in-memory [`NotificationOutboxRepository`] matching PostgreSQL semantics.
#[derive(Debug, Default, Clone)]
pub struct InMemoryNotificationOutboxRepository {
    entries: Arc<Mutex<HashMap<Uuid, NotificationOutboxEntry>>>,
}

impl InMemoryNotificationOutboxRepository {
    /// Creates an empty in-memory notification outbox repository.
    pub fn new() -> Self {
        Self::default()
    }

    pub(crate) fn find_by_dedupe_sync(
        &self,
        dedupe_key: &str,
    ) -> Result<Option<NotificationOutboxEntry>, DomainError> {
        let guard = self.entries.lock().map_err(|e| lock_err(&e))?;
        Ok(guard.values().find(|e| e.dedupe_key == dedupe_key).cloned())
    }

    pub(crate) fn enqueue_sync(
        &self,
        input: NewNotificationOutbox,
    ) -> Result<(NotificationOutboxEntry, bool), DomainError> {
        let mut guard = self.entries.lock().map_err(|e| lock_err(&e))?;
        if let Some(existing) = guard.values().find(|e| e.dedupe_key == input.dedupe_key) {
            return Ok((existing.clone(), false));
        }
        let now = Utc::now();
        let entry = NotificationOutboxEntry {
            id: Uuid::now_v7(),
            dedupe_key: input.dedupe_key,
            case_id: input.case_id,
            workflow_id: input.workflow_id,
            trace_id: input.trace_id,
            channel: input.channel,
            event_kind: input.event_kind,
            recipient_id: input.recipient_id,
            message: input.message,
            status: NotificationStatus::Pending,
            attempt_count: 0,
            max_attempts: input.max_attempts.max(1),
            next_attempt_at: input.next_attempt_at,
            locked_until: None,
            locked_by: None,
            last_error: None,
            delivered_via: None,
            sent_at: None,
            created_at: now,
            updated_at: now,
        };
        guard.insert(entry.id, entry.clone());
        Ok((entry, true))
    }
}

#[async_trait]
impl NotificationOutboxRepository for InMemoryNotificationOutboxRepository {
    async fn enqueue_idempotent(
        &self,
        input: NewNotificationOutbox,
    ) -> Result<(NotificationOutboxEntry, bool), DomainError> {
        self.enqueue_sync(input)
    }

    async fn find_by_id(&self, id: Uuid) -> Result<Option<NotificationOutboxEntry>, DomainError> {
        let guard = self.entries.lock().map_err(|e| lock_err(&e))?;
        Ok(guard.get(&id).cloned())
    }

    async fn find_by_dedupe_key(
        &self,
        dedupe_key: &str,
    ) -> Result<Option<NotificationOutboxEntry>, DomainError> {
        self.find_by_dedupe_sync(dedupe_key)
    }

    async fn list_filtered(
        &self,
        filter: NotificationListFilter,
    ) -> Result<Vec<NotificationOutboxEntry>, DomainError> {
        let guard = self.entries.lock().map_err(|e| lock_err(&e))?;
        let recipient_filter = filter
            .recipient_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let mut items: Vec<NotificationOutboxEntry> = guard
            .values()
            .filter(|e| filter.status.is_none_or(|st| e.status == st))
            .filter(|e| filter.case_id.is_none_or(|cid| e.case_id == Some(cid)))
            .filter(|e| recipient_filter.is_none_or(|r| e.recipient_id == r))
            .cloned()
            .collect();
        items.sort_by_key(|a| std::cmp::Reverse((a.created_at, a.id)));
        let offset = usize::try_from(filter.offset).unwrap_or(usize::MAX);
        let limit = usize::try_from(filter.limit.clamp(1, 500)).unwrap_or(500);
        Ok(items.into_iter().skip(offset).take(limit).collect())
    }

    async fn list_by_case(
        &self,
        case_id: Uuid,
    ) -> Result<Vec<NotificationOutboxEntry>, DomainError> {
        let guard = self.entries.lock().map_err(|e| lock_err(&e))?;
        let mut items: Vec<NotificationOutboxEntry> = guard
            .values()
            .filter(|e| e.case_id == Some(case_id))
            .cloned()
            .collect();
        items.sort_by_key(|a| std::cmp::Reverse((a.created_at, a.id)));
        Ok(items)
    }

    async fn claim_due_batch(
        &self,
        worker_id: &str,
        now: DateTime<Utc>,
        lease_secs: i64,
        batch_size: u64,
    ) -> Result<Vec<NotificationOutboxEntry>, DomainError> {
        let mut guard = self.entries.lock().map_err(|e| lock_err(&e))?;
        let mut due_ids: Vec<(DateTime<Utc>, DateTime<Utc>, Uuid)> = guard
            .values()
            .filter(|e| {
                (e.status == NotificationStatus::Pending && e.next_attempt_at <= now)
                    || (e.status == NotificationStatus::Processing
                        && e.locked_until.is_some_and(|until| until <= now))
            })
            .map(|e| (e.next_attempt_at, e.created_at, e.id))
            .collect();
        due_ids.sort();
        let limit = usize::try_from(batch_size.clamp(1, 500)).unwrap_or(500);
        let locked_until = now + chrono::Duration::seconds(lease_secs.max(1));

        let mut claimed = Vec::new();
        for (_, _, id) in due_ids.into_iter().take(limit) {
            if let Some(entry) = guard.get_mut(&id) {
                entry.status = NotificationStatus::Processing;
                entry.locked_by = Some(worker_id.to_owned());
                entry.locked_until = Some(locked_until);
                entry.updated_at = now;
                claimed.push(entry.clone());
            }
        }
        Ok(claimed)
    }

    async fn claim_by_id_for_immediate_delivery(
        &self,
        id: Uuid,
        worker_id: &str,
        now: DateTime<Utc>,
        lease_secs: i64,
        updated_message: Option<&str>,
    ) -> Result<Option<NotificationOutboxEntry>, DomainError> {
        let mut guard = self.entries.lock().map_err(|e| lock_err(&e))?;
        let Some(entry) = guard.get_mut(&id) else {
            return Ok(None);
        };
        let claimable = entry.status == NotificationStatus::Pending
            || (entry.status == NotificationStatus::Processing
                && entry.locked_until.is_some_and(|until| until <= now));
        if !claimable {
            return Ok(None);
        }
        if let Some(msg) = updated_message
            && entry.attempt_count == 0
        {
            msg.clone_into(&mut entry.message);
        }
        entry.status = NotificationStatus::Processing;
        entry.locked_by = Some(worker_id.to_owned());
        entry.locked_until = Some(now + chrono::Duration::seconds(lease_secs.max(1)));
        entry.updated_at = now;
        Ok(Some(entry.clone()))
    }

    async fn mark_sent(
        &self,
        id: Uuid,
        worker_id: &str,
        delivered_via: &str,
        sent_at: DateTime<Utc>,
    ) -> Result<NotificationOutboxEntry, DomainError> {
        let mut guard = self.entries.lock().map_err(|e| lock_err(&e))?;
        let entry = guard
            .get_mut(&id)
            .ok_or_else(|| DomainError::NotFound(format!("notification {id} not found")))?;
        if entry.status != NotificationStatus::Processing
            || entry.locked_by.as_deref() != Some(worker_id)
        {
            return Err(DomainError::Conflict(format!(
                "notification outbox {id} lease lost or not processing for worker '{worker_id}'"
            )));
        }
        entry.status = NotificationStatus::Sent;
        entry.attempt_count = entry.attempt_count.saturating_add(1);
        entry.delivered_via = Some(delivered_via.to_owned());
        entry.sent_at = Some(sent_at);
        entry.locked_until = None;
        entry.locked_by = None;
        entry.last_error = None;
        entry.updated_at = sent_at;
        Ok(entry.clone())
    }

    async fn mark_attempt_failed(
        &self,
        id: Uuid,
        worker_id: &str,
        error_message: &str,
        next_attempt_at: DateTime<Utc>,
        permanent: bool,
        failed_at: DateTime<Utc>,
    ) -> Result<NotificationOutboxEntry, DomainError> {
        let mut guard = self.entries.lock().map_err(|e| lock_err(&e))?;
        let entry = guard
            .get_mut(&id)
            .ok_or_else(|| DomainError::NotFound(format!("notification {id} not found")))?;
        if entry.status != NotificationStatus::Processing
            || entry.locked_by.as_deref() != Some(worker_id)
        {
            return Err(DomainError::Conflict(format!(
                "notification outbox {id} lease lost or not processing for worker '{worker_id}'"
            )));
        }
        entry.attempt_count = entry.attempt_count.saturating_add(1);
        entry.status = if permanent || entry.attempt_count >= entry.max_attempts {
            NotificationStatus::DeadLetter
        } else {
            NotificationStatus::Pending
        };
        entry.next_attempt_at = next_attempt_at;
        entry.last_error = Some(error_message.to_owned());
        entry.locked_until = None;
        entry.locked_by = None;
        entry.updated_at = failed_at;
        Ok(entry.clone())
    }

    async fn requeue_for_retry(
        &self,
        id: Uuid,
        now: DateTime<Utc>,
        extra_attempts: i32,
    ) -> Result<NotificationOutboxEntry, DomainError> {
        let mut guard = self.entries.lock().map_err(|e| lock_err(&e))?;
        let entry = guard
            .get_mut(&id)
            .ok_or_else(|| DomainError::NotFound(format!("notification {id} not found")))?;
        if entry.status == NotificationStatus::Sent {
            return Err(DomainError::Conflict(format!(
                "notification {id} has already been delivered"
            )));
        }
        if entry.status == NotificationStatus::Processing
            && entry.locked_until.is_some_and(|until| until > now)
        {
            return Err(DomainError::Conflict(format!(
                "notification {id} is currently being delivered by another worker"
            )));
        }
        entry.max_attempts = entry
            .max_attempts
            .max(entry.attempt_count.saturating_add(extra_attempts.max(1)));
        entry.status = NotificationStatus::Pending;
        entry.next_attempt_at = now;
        entry.locked_until = None;
        entry.locked_by = None;
        entry.last_error = None;
        entry.updated_at = now;
        Ok(entry.clone())
    }

    async fn count_by_status(&self) -> Result<NotificationStatusCounts, DomainError> {
        let guard = self.entries.lock().map_err(|e| lock_err(&e))?;
        let mut counts = NotificationStatusCounts::default();
        for entry in guard.values() {
            match entry.status {
                NotificationStatus::Pending => counts.pending += 1,
                NotificationStatus::Processing => counts.processing += 1,
                NotificationStatus::Sent => counts.sent += 1,
                NotificationStatus::DeadLetter => counts.dead_letter += 1,
            }
        }
        Ok(counts)
    }

    async fn purge_terminal_before(
        &self,
        cutoff: DateTime<Utc>,
        batch_limit: u64,
    ) -> Result<u64, DomainError> {
        let mut guard = self.entries.lock().map_err(|e| lock_err(&e))?;
        let mut candidates: Vec<(DateTime<Utc>, Uuid)> = guard
            .values()
            .filter(|e| {
                matches!(
                    e.status,
                    NotificationStatus::Sent | NotificationStatus::DeadLetter
                ) && e.updated_at <= cutoff
            })
            .map(|e| (e.updated_at, e.id))
            .collect();
        candidates.sort_by_key(|(updated_at, id)| (*updated_at, *id));
        let limit = usize::try_from(batch_limit.max(1)).unwrap_or(usize::MAX);
        let mut purged = 0_u64;
        for (_, id) in candidates.into_iter().take(limit) {
            if guard.remove(&id).is_some() {
                purged += 1;
            }
        }
        Ok(purged)
    }
}
