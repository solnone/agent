//! `PostgreSQL` repository for refund cases with optimistic version locking.

use std::str::FromStr;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use domain::{
    CaseListFilter, CreateRefundCase, Currency, DomainError, Money, RefundCase,
    RefundCaseRepository, RefundCaseStatus, RiskLevel,
};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, DatabaseConnection, EntityTrait, PaginatorTrait, QueryFilter,
    QueryOrder, QuerySelect, Set, TransactionTrait,
};
use uuid::Uuid;

use crate::{entities::refund_cases, repositories::map_insert_err};

const EXCLUDED_FROM_RECENT_REFUND_COUNT: [&str; 3] = [
    RefundCaseStatus::AutoRejected.as_str(),
    RefundCaseStatus::HumanRejected.as_str(),
    RefundCaseStatus::Expired.as_str(),
];

const TERMINAL_CASE_STATUSES: [&str; 5] = [
    RefundCaseStatus::AutoRejected.as_str(),
    RefundCaseStatus::HumanRejected.as_str(),
    RefundCaseStatus::Refunded.as_str(),
    RefundCaseStatus::FailedManualReview.as_str(),
    RefundCaseStatus::Expired.as_str(),
];

/// `SeaORM`-backed `RefundCaseRepository`.
#[derive(Clone)]
pub struct PgRefundCaseRepository {
    db: DatabaseConnection,
}

impl PgRefundCaseRepository {
    /// Creates a new `PgRefundCaseRepository`.
    pub const fn new(db: DatabaseConnection) -> Self {
        Self { db }
    }
}

#[async_trait]
impl RefundCaseRepository for PgRefundCaseRepository {
    async fn create(&self, input: CreateRefundCase) -> Result<RefundCase, DomainError> {
        let now = Utc::now().fixed_offset();
        let active = refund_cases::ActiveModel {
            id: Set(Uuid::now_v7()),
            case_no: Set(input.case_no),
            order_id: Set(input.order_id),
            workflow_id: Set(input.workflow_id),
            customer_line_id: Set(input.customer_line_id),
            requested_minor: Set(input.requested_amount.map(Money::minor)),
            currency: Set(input
                .requested_amount
                .map(|m| m.currency().as_str().to_owned())),
            reason: Set(input.reason),
            status: Set(input.status.as_str().to_owned()),
            risk_level: Set(input.risk_level.as_str().to_owned()),
            initiator_user_id: Set(input.initiator_user_id),
            version: Set(1),
            created_at: Set(now),
            updated_at: Set(now),
        };

        let inserted = active
            .insert(&self.db)
            .await
            .map_err(|err| map_insert_err("failed to create refund case", &err))?;

        model_to_domain(inserted)
    }

    async fn find_by_id(&self, id: Uuid) -> Result<Option<RefundCase>, DomainError> {
        let row = refund_cases::Entity::find_by_id(id)
            .one(&self.db)
            .await
            .map_err(|err| {
                DomainError::Infrastructure(format!("refund case query failed: {err}"))
            })?;

        row.map(model_to_domain).transpose()
    }

    async fn find_by_ids(&self, ids: &[Uuid]) -> Result<Vec<RefundCase>, DomainError> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let rows = refund_cases::Entity::find()
            .filter(refund_cases::Column::Id.is_in(ids.iter().copied()))
            .all(&self.db)
            .await
            .map_err(|err| {
                DomainError::Infrastructure(format!("refund case batch query failed: {err}"))
            })?;

        rows.into_iter().map(model_to_domain).collect()
    }

    async fn find_by_case_no(&self, case_no: &str) -> Result<Option<RefundCase>, DomainError> {
        let row = refund_cases::Entity::find()
            .filter(refund_cases::Column::CaseNo.eq(case_no))
            .one(&self.db)
            .await
            .map_err(|err| {
                DomainError::Infrastructure(format!("refund case query failed: {err}"))
            })?;

        row.map(model_to_domain).transpose()
    }

    async fn find_by_workflow_id(
        &self,
        workflow_id: &str,
    ) -> Result<Option<RefundCase>, DomainError> {
        let row = refund_cases::Entity::find()
            .filter(refund_cases::Column::WorkflowId.eq(workflow_id))
            .order_by_desc(refund_cases::Column::CreatedAt)
            .order_by_desc(refund_cases::Column::Id)
            .one(&self.db)
            .await
            .map_err(|err| {
                DomainError::Infrastructure(format!("refund case query failed: {err}"))
            })?;

        row.map(model_to_domain).transpose()
    }

    async fn list_active_by_customer(
        &self,
        customer_line_id: &str,
    ) -> Result<Vec<RefundCase>, DomainError> {
        let rows = refund_cases::Entity::find()
            .filter(refund_cases::Column::CustomerLineId.eq(customer_line_id))
            .filter(refund_cases::Column::Status.is_not_in(TERMINAL_CASE_STATUSES))
            .order_by_desc(refund_cases::Column::UpdatedAt)
            .order_by_desc(refund_cases::Column::Id)
            .all(&self.db)
            .await
            .map_err(|err| {
                DomainError::Infrastructure(format!("active refund case list failed: {err}"))
            })?;

        rows.into_iter().map(model_to_domain).collect()
    }

    async fn list_filtered(&self, filter: CaseListFilter) -> Result<Vec<RefundCase>, DomainError> {
        let mut query = refund_cases::Entity::find();
        if let Some(status) = filter.status {
            query = query.filter(refund_cases::Column::Status.eq(status.as_str()));
        }
        if let Some(cid) = filter
            .customer_line_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            query = query.filter(refund_cases::Column::CustomerLineId.eq(cid));
        }
        let rows = query
            .order_by_desc(refund_cases::Column::UpdatedAt)
            .order_by_desc(refund_cases::Column::Id)
            .limit(filter.limit.max(1))
            .offset(filter.offset)
            .all(&self.db)
            .await
            .map_err(|err| {
                DomainError::Infrastructure(format!("filtered refund case list failed: {err}"))
            })?;

        rows.into_iter().map(model_to_domain).collect()
    }

    async fn update_status_optimistic(
        &self,
        id: Uuid,
        expected_version: i32,
        next_status: RefundCaseStatus,
        risk_level: Option<RiskLevel>,
    ) -> Result<RefundCase, DomainError> {
        let tx = self.db.begin().await.map_err(|err| {
            DomainError::Infrastructure(format!("refund case tx begin failed: {err}"))
        })?;

        let existing_model = refund_cases::Entity::find_by_id(id)
            .lock_exclusive()
            .one(&tx)
            .await
            .map_err(|err| {
                DomainError::Infrastructure(format!("refund case lock query failed: {err}"))
            })?
            .ok_or_else(|| DomainError::NotFound(format!("refund case {id} not found")))?;

        let existing = model_to_domain(existing_model)?;
        if existing.version != expected_version {
            return Err(DomainError::OptimisticLockConflict(format!(
                "optimistic lock failure updating refund case {id}: expected version {expected_version}, actual {}",
                existing.version
            )));
        }

        let validated_status = existing.status.transition_to(next_status)?;
        let next_version = expected_version
            .checked_add(1)
            .ok_or_else(|| DomainError::Conflict("refund case version overflow".to_owned()))?;

        let mut active = refund_cases::ActiveModel {
            id: Set(id),
            status: Set(validated_status.as_str().to_owned()),
            version: Set(next_version),
            updated_at: Set(Utc::now().fixed_offset()),
            ..Default::default()
        };
        if let Some(risk) = risk_level {
            active.risk_level = Set(risk.as_str().to_owned());
        }

        let updated = active.update(&tx).await.map_err(|err| {
            DomainError::Infrastructure(format!("refund case update failed: {err}"))
        })?;

        tx.commit().await.map_err(|err| {
            DomainError::Infrastructure(format!("refund case commit failed: {err}"))
        })?;

        model_to_domain(updated)
    }

    async fn update_request_details(
        &self,
        id: Uuid,
        order_id: Option<Uuid>,
        requested_amount: Option<Money>,
        reason: Option<String>,
    ) -> Result<RefundCase, DomainError> {
        let tx = self.db.begin().await.map_err(|err| {
            DomainError::Infrastructure(format!("refund case tx begin failed: {err}"))
        })?;

        let existing = refund_cases::Entity::find_by_id(id)
            .lock_exclusive()
            .one(&tx)
            .await
            .map_err(|err| {
                DomainError::Infrastructure(format!("refund case lock query failed: {err}"))
            })?
            .ok_or_else(|| DomainError::NotFound(format!("refund case {id} not found")))?;
        if existing.order_id != order_id
            && !RefundCaseStatus::from_str(&existing.status)?.can_change_order()
        {
            return Err(DomainError::Conflict(
                "cannot change the order after refund execution or case closure".to_owned(),
            ));
        }

        let next_version = existing
            .version
            .checked_add(1)
            .ok_or_else(|| DomainError::Conflict("refund case version overflow".to_owned()))?;
        let active = refund_cases::ActiveModel {
            id: Set(id),
            order_id: Set(order_id),
            requested_minor: Set(requested_amount.map(Money::minor)),
            currency: Set(requested_amount.map(|m| m.currency().as_str().to_owned())),
            reason: Set(reason),
            version: Set(next_version),
            updated_at: Set(Utc::now().fixed_offset()),
            ..Default::default()
        };

        let updated = active.update(&tx).await.map_err(|err| {
            DomainError::Infrastructure(format!("refund case details update failed: {err}"))
        })?;

        tx.commit().await.map_err(|err| {
            DomainError::Infrastructure(format!("refund case commit failed: {err}"))
        })?;

        model_to_domain(updated)
    }

    async fn count_recent_by_customer(
        &self,
        customer_line_id: &str,
        since: DateTime<Utc>,
        exclude_case_id: Option<Uuid>,
    ) -> Result<u32, DomainError> {
        let mut query = refund_cases::Entity::find()
            .filter(refund_cases::Column::CustomerLineId.eq(customer_line_id))
            .filter(refund_cases::Column::CreatedAt.gte(since.fixed_offset()))
            .filter(refund_cases::Column::Status.is_not_in(EXCLUDED_FROM_RECENT_REFUND_COUNT));
        if let Some(exclude_id) = exclude_case_id {
            query = query.filter(refund_cases::Column::Id.ne(exclude_id));
        }
        let count = query.count(&self.db).await.map_err(|err| {
            DomainError::Infrastructure(format!("refund case count failed: {err}"))
        })?;

        Ok(u32::try_from(count).unwrap_or(u32::MAX))
    }

    async fn count_by_status(&self, status: RefundCaseStatus) -> Result<u64, DomainError> {
        refund_cases::Entity::find()
            .filter(refund_cases::Column::Status.eq(status.as_str()))
            .count(&self.db)
            .await
            .map_err(|err| {
                DomainError::Infrastructure(format!("refund case status count failed: {err}"))
            })
    }
}

pub(crate) fn model_to_domain(m: refund_cases::Model) -> Result<RefundCase, DomainError> {
    let requested_amount = match (m.requested_minor, m.currency) {
        (Some(minor), Some(curr)) => Some(Money::new(minor, Currency::from_str(&curr)?)?),
        (None, None) => None,
        _ => {
            return Err(DomainError::Infrastructure(
                "corrupted refund_case: partial requested_minor/currency".to_owned(),
            ));
        }
    };

    Ok(RefundCase {
        id: m.id,
        case_no: m.case_no,
        order_id: m.order_id,
        workflow_id: m.workflow_id,
        customer_line_id: m.customer_line_id,
        requested_amount,
        reason: m.reason,
        status: RefundCaseStatus::from_str(&m.status)?,
        risk_level: RiskLevel::from_str(&m.risk_level)?,
        initiator_user_id: m.initiator_user_id,
        version: m.version,
        created_at: m.created_at.with_timezone(&Utc),
        updated_at: m.updated_at.with_timezone(&Utc),
    })
}
