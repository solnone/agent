//! `PostgreSQL` repository for customer-uploaded case evidence attachments.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use domain::{CaseAttachment, CaseAttachmentRepository, CreateCaseAttachment, DomainError};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, DatabaseConnection, EntityTrait, QueryFilter, QueryOrder,
    QuerySelect, Set, sea_query::Expr,
};
use uuid::Uuid;

use crate::{entities::case_attachments, repositories::map_insert_err};

/// `SeaORM`-backed [`CaseAttachmentRepository`].
#[derive(Clone)]
pub struct PgCaseAttachmentRepository {
    db: DatabaseConnection,
}

impl PgCaseAttachmentRepository {
    /// Creates a new `PgCaseAttachmentRepository`.
    pub const fn new(db: DatabaseConnection) -> Self {
        Self { db }
    }
}

#[async_trait]
impl CaseAttachmentRepository for PgCaseAttachmentRepository {
    async fn create(&self, input: CreateCaseAttachment) -> Result<CaseAttachment, DomainError> {
        let active = case_attachments::ActiveModel {
            id: Set(Uuid::now_v7()),
            case_id: Set(input.case_id),
            workflow_id: Set(input.workflow_id),
            customer_line_id: Set(input.customer_line_id),
            line_message_id: Set(input.line_message_id),
            content_type: Set(input.content_type),
            size_bytes: Set(input.size_bytes),
            sha256: Set(input.sha256),
            storage_key: Set(input.storage_key),
            created_at: Set(Utc::now().fixed_offset()),
        };

        let inserted = active
            .insert(&self.db)
            .await
            .map_err(|err| map_insert_err("failed to create case attachment", &err))?;

        Ok(model_to_domain(inserted))
    }

    async fn find_by_id(&self, id: Uuid) -> Result<Option<CaseAttachment>, DomainError> {
        let row = case_attachments::Entity::find_by_id(id)
            .one(&self.db)
            .await
            .map_err(|err| {
                DomainError::Infrastructure(format!("case attachment query failed: {err}"))
            })?;

        Ok(row.map(model_to_domain))
    }

    async fn find_by_line_message_id(
        &self,
        line_message_id: &str,
    ) -> Result<Option<CaseAttachment>, DomainError> {
        let row = case_attachments::Entity::find()
            .filter(case_attachments::Column::LineMessageId.eq(line_message_id))
            .one(&self.db)
            .await
            .map_err(|err| {
                DomainError::Infrastructure(format!("case attachment lookup failed: {err}"))
            })?;

        Ok(row.map(model_to_domain))
    }

    async fn list_by_case(&self, case_id: Uuid) -> Result<Vec<CaseAttachment>, DomainError> {
        let rows = case_attachments::Entity::find()
            .filter(case_attachments::Column::CaseId.eq(case_id))
            .order_by_asc(case_attachments::Column::CreatedAt)
            .order_by_asc(case_attachments::Column::Id)
            .all(&self.db)
            .await
            .map_err(|err| {
                DomainError::Infrastructure(format!("case attachment list failed: {err}"))
            })?;

        Ok(rows.into_iter().map(model_to_domain).collect())
    }

    async fn list_by_case_ids(
        &self,
        case_ids: &[Uuid],
    ) -> Result<Vec<CaseAttachment>, DomainError> {
        if case_ids.is_empty() {
            return Ok(Vec::new());
        }
        let rows = case_attachments::Entity::find()
            .filter(case_attachments::Column::CaseId.is_in(case_ids.iter().copied()))
            .order_by_asc(case_attachments::Column::CreatedAt)
            .order_by_asc(case_attachments::Column::Id)
            .all(&self.db)
            .await
            .map_err(|err| {
                DomainError::Infrastructure(format!("case attachment batch list failed: {err}"))
            })?;

        Ok(rows.into_iter().map(model_to_domain).collect())
    }

    async fn list_by_workflow(
        &self,
        workflow_id: &str,
    ) -> Result<Vec<CaseAttachment>, DomainError> {
        let rows = case_attachments::Entity::find()
            .filter(case_attachments::Column::WorkflowId.eq(workflow_id))
            .order_by_asc(case_attachments::Column::CreatedAt)
            .order_by_asc(case_attachments::Column::Id)
            .all(&self.db)
            .await
            .map_err(|err| {
                DomainError::Infrastructure(format!("workflow attachment list failed: {err}"))
            })?;

        Ok(rows.into_iter().map(model_to_domain).collect())
    }

    async fn list_by_workflow_ids(
        &self,
        workflow_ids: &[String],
    ) -> Result<Vec<CaseAttachment>, DomainError> {
        if workflow_ids.is_empty() {
            return Ok(Vec::new());
        }
        let rows = case_attachments::Entity::find()
            .filter(case_attachments::Column::WorkflowId.is_in(workflow_ids.iter().cloned()))
            .order_by_asc(case_attachments::Column::CreatedAt)
            .order_by_asc(case_attachments::Column::Id)
            .all(&self.db)
            .await
            .map_err(|err| {
                DomainError::Infrastructure(format!("workflow attachment batch list failed: {err}"))
            })?;

        Ok(rows.into_iter().map(model_to_domain).collect())
    }

    async fn link_workflow_attachments_to_case(
        &self,
        workflow_id: &str,
        case_id: Uuid,
    ) -> Result<u64, DomainError> {
        let res = case_attachments::Entity::update_many()
            .col_expr(case_attachments::Column::CaseId, Expr::value(case_id))
            .filter(case_attachments::Column::WorkflowId.eq(workflow_id))
            .filter(case_attachments::Column::CaseId.is_null())
            .exec(&self.db)
            .await
            .map_err(|err| {
                DomainError::Infrastructure(format!("case attachment linking failed: {err}"))
            })?;

        Ok(res.rows_affected)
    }

    async fn list_orphans_older_than(
        &self,
        cutoff: DateTime<Utc>,
        batch_limit: u64,
    ) -> Result<Vec<CaseAttachment>, DomainError> {
        let rows = case_attachments::Entity::find()
            .filter(case_attachments::Column::CaseId.is_null())
            .filter(case_attachments::Column::CreatedAt.lte(cutoff.fixed_offset()))
            .order_by_asc(case_attachments::Column::CreatedAt)
            .order_by_asc(case_attachments::Column::Id)
            .limit(batch_limit.max(1))
            .all(&self.db)
            .await
            .map_err(|err| {
                DomainError::Infrastructure(format!("orphan attachment query failed: {err}"))
            })?;

        Ok(rows.into_iter().map(model_to_domain).collect())
    }

    async fn delete_unlinked_by_id(&self, id: Uuid) -> Result<bool, DomainError> {
        let res = case_attachments::Entity::delete_many()
            .filter(case_attachments::Column::Id.eq(id))
            .filter(case_attachments::Column::CaseId.is_null())
            .exec(&self.db)
            .await
            .map_err(|err| {
                DomainError::Infrastructure(format!("orphan attachment delete failed: {err}"))
            })?;

        Ok(res.rows_affected > 0)
    }
}

fn model_to_domain(m: case_attachments::Model) -> CaseAttachment {
    CaseAttachment {
        id: m.id,
        case_id: m.case_id,
        workflow_id: m.workflow_id,
        customer_line_id: m.customer_line_id,
        line_message_id: m.line_message_id,
        content_type: m.content_type,
        size_bytes: m.size_bytes,
        sha256: m.sha256,
        storage_key: m.storage_key,
        created_at: m.created_at.with_timezone(&Utc),
    }
}
