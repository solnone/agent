//! In-memory `ApprovalTaskRepository`.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use domain::{
    ApprovalDecisionKind, ApprovalStatus, ApprovalTask, ApprovalTaskRepository, DomainError,
    UserRole,
};
use uuid::Uuid;

use super::lock_err;

/// In-memory `ApprovalTaskRepository`.
#[derive(Debug, Default, Clone)]
pub struct InMemoryApprovalTaskRepository {
    tasks: Arc<Mutex<HashMap<Uuid, ApprovalTask>>>,
}

impl InMemoryApprovalTaskRepository {
    /// Creates an empty repository.
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl ApprovalTaskRepository for InMemoryApprovalTaskRepository {
    async fn create(
        &self,
        case_id: Uuid,
        required_role: UserRole,
        sla_due_at: DateTime<Utc>,
    ) -> Result<ApprovalTask, DomainError> {
        let mut guard = self.tasks.lock().map_err(|e| lock_err(&e))?;
        if guard
            .values()
            .any(|t| t.case_id == case_id && t.status.is_open())
        {
            return Err(DomainError::Conflict(format!(
                "an open approval task already exists for case {case_id}"
            )));
        }
        let task = ApprovalTask {
            id: Uuid::now_v7(),
            case_id,
            required_role,
            status: ApprovalStatus::Pending,
            decided_by: None,
            decision: None,
            decision_note: None,
            decided_at: None,
            sla_due_at,
            created_at: Utc::now(),
        };
        guard.insert(task.id, task.clone());
        Ok(task)
    }

    async fn find_by_id(&self, id: Uuid) -> Result<Option<ApprovalTask>, DomainError> {
        let guard = self.tasks.lock().map_err(|e| lock_err(&e))?;
        Ok(guard.get(&id).cloned())
    }

    async fn find_open_by_case_id(
        &self,
        case_id: Uuid,
    ) -> Result<Option<ApprovalTask>, DomainError> {
        let guard = self.tasks.lock().map_err(|e| lock_err(&e))?;
        Ok(guard
            .values()
            .filter(|t| t.case_id == case_id && t.status.is_open())
            .max_by_key(|t| (t.created_at, t.id))
            .cloned())
    }

    async fn list_pending(&self) -> Result<Vec<ApprovalTask>, DomainError> {
        self.list_pending_paginated(u64::MAX, 0).await
    }

    async fn list_pending_paginated(
        &self,
        limit: u64,
        offset: u64,
    ) -> Result<Vec<ApprovalTask>, DomainError> {
        let guard = self.tasks.lock().map_err(|e| lock_err(&e))?;
        let mut pending: Vec<ApprovalTask> = guard
            .values()
            .filter(|t| t.status.is_open())
            .cloned()
            .collect();
        pending.sort_by_key(|a| (a.sla_due_at, a.id));
        let skip = usize::try_from(offset).unwrap_or(usize::MAX);
        let take = usize::try_from(limit.max(1)).unwrap_or(usize::MAX);
        Ok(pending.into_iter().skip(skip).take(take).collect())
    }

    async fn mark_escalated(&self, id: Uuid) -> Result<ApprovalTask, DomainError> {
        let mut guard = self.tasks.lock().map_err(|e| lock_err(&e))?;
        let task = guard
            .get_mut(&id)
            .ok_or_else(|| DomainError::NotFound(format!("approval task {id} not found")))?;
        if task.status == ApprovalStatus::Escalated {
            return Ok(task.clone());
        }
        if task.status != ApprovalStatus::Pending {
            return Err(DomainError::Conflict(format!(
                "approval task {id} cannot be escalated from status {}",
                task.status
            )));
        }
        task.status = ApprovalStatus::Escalated;
        Ok(task.clone())
    }

    async fn record_decision(
        &self,
        id: Uuid,
        decided_by: Uuid,
        decision: ApprovalDecisionKind,
        note: Option<String>,
    ) -> Result<ApprovalTask, DomainError> {
        let mut guard = self.tasks.lock().map_err(|e| lock_err(&e))?;
        let task = guard
            .get_mut(&id)
            .ok_or_else(|| DomainError::NotFound(format!("approval task {id} not found")))?;
        if !task.status.is_open() {
            return Err(DomainError::Conflict(format!(
                "approval task {id} is already finalized with status {}",
                task.status
            )));
        }
        task.status = decision.resulting_status();
        task.decided_by = Some(decided_by);
        task.decision = Some(decision);
        task.decision_note = note;
        task.decided_at = Some(Utc::now());
        Ok(task.clone())
    }

    async fn expire_open_by_case_id(&self, case_id: Uuid) -> Result<u64, DomainError> {
        let mut guard = self.tasks.lock().map_err(|e| lock_err(&e))?;
        let mut expired = 0_u64;
        for task in guard.values_mut() {
            if task.case_id == case_id && task.status.is_open() {
                task.status = ApprovalStatus::Expired;
                expired = expired.saturating_add(1);
            }
        }
        Ok(expired)
    }
}
