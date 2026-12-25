//! `PostgreSQL` repository for human-in-the-loop approval tasks.

use std::str::FromStr;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use domain::{
    ApprovalDecisionKind, ApprovalStatus, ApprovalTask, ApprovalTaskRepository, DomainError,
    UserRole,
};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, DatabaseConnection, EntityTrait, QueryFilter, QueryOrder,
    QuerySelect, Set, TransactionTrait, sea_query::Expr,
};
use uuid::Uuid;

use crate::{entities::approval_tasks, repositories::map_insert_err};

const OPEN_APPROVAL_STATUSES: [&str; 2] = [
    ApprovalStatus::Pending.as_str(),
    ApprovalStatus::Escalated.as_str(),
];

/// `SeaORM`-backed `ApprovalTaskRepository`.
#[derive(Clone)]
pub struct PgApprovalTaskRepository {
    db: DatabaseConnection,
}

impl PgApprovalTaskRepository {
    /// Creates a new `PgApprovalTaskRepository`.
    pub const fn new(db: DatabaseConnection) -> Self {
        Self { db }
    }
}

#[async_trait]
impl ApprovalTaskRepository for PgApprovalTaskRepository {
    async fn create(
        &self,
        case_id: Uuid,
        required_role: UserRole,
        sla_due_at: DateTime<Utc>,
    ) -> Result<ApprovalTask, DomainError> {
        let now = Utc::now().fixed_offset();
        let active = approval_tasks::ActiveModel {
            id: Set(Uuid::now_v7()),
            case_id: Set(case_id),
            required_role: Set(required_role.as_str().to_owned()),
            status: Set(ApprovalStatus::Pending.as_str().to_owned()),
            decided_by: Set(None),
            decision: Set(None),
            decision_note: Set(None),
            decided_at: Set(None),
            sla_due_at: Set(sla_due_at.fixed_offset()),
            created_at: Set(now),
        };

        let inserted = active
            .insert(&self.db)
            .await
            .map_err(|err| map_insert_err("failed to create approval task", &err))?;

        model_to_domain(inserted)
    }

    async fn find_by_id(&self, id: Uuid) -> Result<Option<ApprovalTask>, DomainError> {
        let row = approval_tasks::Entity::find_by_id(id)
            .one(&self.db)
            .await
            .map_err(|err| {
                DomainError::Infrastructure(format!("approval task query failed: {err}"))
            })?;

        row.map(model_to_domain).transpose()
    }

    async fn find_open_by_case_id(
        &self,
        case_id: Uuid,
    ) -> Result<Option<ApprovalTask>, DomainError> {
        let row = approval_tasks::Entity::find()
            .filter(approval_tasks::Column::CaseId.eq(case_id))
            .filter(approval_tasks::Column::Status.is_in(OPEN_APPROVAL_STATUSES))
            .order_by_desc(approval_tasks::Column::CreatedAt)
            .order_by_desc(approval_tasks::Column::Id)
            .one(&self.db)
            .await
            .map_err(|err| {
                DomainError::Infrastructure(format!("open approval task query failed: {err}"))
            })?;

        row.map(model_to_domain).transpose()
    }

    async fn list_pending(&self) -> Result<Vec<ApprovalTask>, DomainError> {
        let rows = approval_tasks::Entity::find()
            .filter(approval_tasks::Column::Status.is_in(OPEN_APPROVAL_STATUSES))
            .order_by_asc(approval_tasks::Column::SlaDueAt)
            .order_by_asc(approval_tasks::Column::Id)
            .all(&self.db)
            .await
            .map_err(|err| {
                DomainError::Infrastructure(format!("approval task list failed: {err}"))
            })?;

        rows.into_iter().map(model_to_domain).collect()
    }

    async fn list_pending_paginated(
        &self,
        limit: u64,
        offset: u64,
    ) -> Result<Vec<ApprovalTask>, DomainError> {
        let rows = approval_tasks::Entity::find()
            .filter(approval_tasks::Column::Status.is_in(OPEN_APPROVAL_STATUSES))
            .order_by_asc(approval_tasks::Column::SlaDueAt)
            .order_by_asc(approval_tasks::Column::Id)
            .offset(offset)
            .limit(limit.max(1))
            .all(&self.db)
            .await
            .map_err(|err| {
                DomainError::Infrastructure(format!("approval task paginated list failed: {err}"))
            })?;

        rows.into_iter().map(model_to_domain).collect()
    }

    async fn mark_escalated(&self, id: Uuid) -> Result<ApprovalTask, DomainError> {
        let tx = self.db.begin().await.map_err(|err| {
            DomainError::Infrastructure(format!("approval escalate tx begin failed: {err}"))
        })?;

        let existing_model = approval_tasks::Entity::find_by_id(id)
            .lock_exclusive()
            .one(&tx)
            .await
            .map_err(|err| {
                DomainError::Infrastructure(format!("approval escalate lock query failed: {err}"))
            })?
            .ok_or_else(|| DomainError::NotFound(format!("approval task {id} not found")))?;

        let existing = model_to_domain(existing_model)?;
        if existing.status == ApprovalStatus::Escalated {
            tx.commit().await.map_err(|err| {
                DomainError::Infrastructure(format!("approval escalate commit failed: {err}"))
            })?;
            return Ok(existing);
        }
        if existing.status != ApprovalStatus::Pending {
            return Err(DomainError::Conflict(format!(
                "approval task {id} cannot be escalated from status {}",
                existing.status
            )));
        }

        let active = approval_tasks::ActiveModel {
            id: Set(id),
            status: Set(ApprovalStatus::Escalated.as_str().to_owned()),
            ..Default::default()
        };
        let updated = active.update(&tx).await.map_err(|err| {
            DomainError::Infrastructure(format!("approval escalate update failed: {err}"))
        })?;

        tx.commit().await.map_err(|err| {
            DomainError::Infrastructure(format!("approval escalate commit failed: {err}"))
        })?;

        model_to_domain(updated)
    }

    async fn record_decision(
        &self,
        id: Uuid,
        decided_by: Uuid,
        decision: ApprovalDecisionKind,
        note: Option<String>,
    ) -> Result<ApprovalTask, DomainError> {
        let tx = self.db.begin().await.map_err(|err| {
            DomainError::Infrastructure(format!("approval tx begin failed: {err}"))
        })?;

        let existing_model = approval_tasks::Entity::find_by_id(id)
            .lock_exclusive()
            .one(&tx)
            .await
            .map_err(|err| {
                DomainError::Infrastructure(format!("approval task lock query failed: {err}"))
            })?
            .ok_or_else(|| DomainError::NotFound(format!("approval task {id} not found")))?;

        let existing = model_to_domain(existing_model)?;
        if !existing.status.is_open() {
            return Err(DomainError::Conflict(format!(
                "approval task {id} is already finalized with status {}",
                existing.status
            )));
        }

        let next_status = decision.resulting_status();
        let active = approval_tasks::ActiveModel {
            id: Set(id),
            status: Set(next_status.as_str().to_owned()),
            decided_by: Set(Some(decided_by)),
            decision: Set(Some(decision.as_str().to_owned())),
            decision_note: Set(note),
            decided_at: Set(Some(Utc::now().fixed_offset())),
            ..Default::default()
        };

        let updated = active.update(&tx).await.map_err(|err| {
            DomainError::Infrastructure(format!("approval decision update failed: {err}"))
        })?;

        tx.commit().await.map_err(|err| {
            DomainError::Infrastructure(format!("approval tx commit failed: {err}"))
        })?;

        model_to_domain(updated)
    }

    async fn expire_open_by_case_id(&self, case_id: Uuid) -> Result<u64, DomainError> {
        let res = approval_tasks::Entity::update_many()
            .col_expr(
                approval_tasks::Column::Status,
                Expr::value(ApprovalStatus::Expired.as_str()),
            )
            .filter(approval_tasks::Column::CaseId.eq(case_id))
            .filter(approval_tasks::Column::Status.is_in(OPEN_APPROVAL_STATUSES))
            .exec(&self.db)
            .await
            .map_err(|err| {
                DomainError::Infrastructure(format!("approval task expire failed: {err}"))
            })?;
        Ok(res.rows_affected)
    }
}

fn model_to_domain(m: approval_tasks::Model) -> Result<ApprovalTask, DomainError> {
    Ok(ApprovalTask {
        id: m.id,
        case_id: m.case_id,
        required_role: UserRole::from_str(&m.required_role)?,
        status: ApprovalStatus::from_str(&m.status)?,
        decided_by: m.decided_by,
        decision: m
            .decision
            .as_deref()
            .map(ApprovalDecisionKind::from_str)
            .transpose()?,
        decision_note: m.decision_note,
        decided_at: m.decided_at.map(|dt| dt.with_timezone(&Utc)),
        sla_due_at: m.sla_due_at.with_timezone(&Utc),
        created_at: m.created_at.with_timezone(&Utc),
    })
}
