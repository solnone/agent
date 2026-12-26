//! In-memory `RefundCaseRepository`.

use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, Mutex},
};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use domain::{
    CaseListFilter, CreateRefundCase, DomainError, Money, RefundCase, RefundCaseRepository,
    RefundCaseStatus, RiskLevel,
};
use uuid::Uuid;

use super::lock_err;

/// In-memory `RefundCaseRepository`.
#[derive(Debug, Default, Clone)]
pub struct InMemoryRefundCaseRepository {
    pub(super) cases: Arc<Mutex<HashMap<Uuid, RefundCase>>>,
}

impl InMemoryRefundCaseRepository {
    /// Creates an empty repository.
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl RefundCaseRepository for InMemoryRefundCaseRepository {
    async fn create(&self, input: CreateRefundCase) -> Result<RefundCase, DomainError> {
        let mut guard = self.cases.lock().map_err(|e| lock_err(&e))?;
        if guard.values().any(|c| c.case_no == input.case_no) {
            return Err(DomainError::Conflict(format!(
                "duplicate case_no '{}'",
                input.case_no
            )));
        }
        let now = Utc::now();
        let case = RefundCase {
            id: Uuid::now_v7(),
            case_no: input.case_no,
            order_id: input.order_id,
            workflow_id: input.workflow_id,
            customer_line_id: input.customer_line_id,
            requested_amount: input.requested_amount,
            reason: input.reason,
            status: input.status,
            risk_level: input.risk_level,
            initiator_user_id: input.initiator_user_id,
            version: 1,
            created_at: now,
            updated_at: now,
        };
        guard.insert(case.id, case.clone());
        Ok(case)
    }

    async fn find_by_id(&self, id: Uuid) -> Result<Option<RefundCase>, DomainError> {
        let guard = self.cases.lock().map_err(|e| lock_err(&e))?;
        Ok(guard.get(&id).cloned())
    }

    async fn find_by_ids(&self, ids: &[Uuid]) -> Result<Vec<RefundCase>, DomainError> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let guard = self.cases.lock().map_err(|e| lock_err(&e))?;
        let mut seen = HashSet::with_capacity(ids.len());
        let mut out = Vec::with_capacity(ids.len());
        for id in ids {
            if seen.insert(*id)
                && let Some(case) = guard.get(id)
            {
                out.push(case.clone());
            }
        }
        Ok(out)
    }

    async fn find_by_case_no(&self, case_no: &str) -> Result<Option<RefundCase>, DomainError> {
        let guard = self.cases.lock().map_err(|e| lock_err(&e))?;
        Ok(guard.values().find(|c| c.case_no == case_no).cloned())
    }

    async fn find_by_workflow_id(
        &self,
        workflow_id: &str,
    ) -> Result<Option<RefundCase>, DomainError> {
        let guard = self.cases.lock().map_err(|e| lock_err(&e))?;
        Ok(guard
            .values()
            .filter(|c| c.workflow_id == workflow_id)
            .max_by_key(|c| (c.created_at, c.id))
            .cloned())
    }

    async fn list_active_by_customer(
        &self,
        customer_line_id: &str,
    ) -> Result<Vec<RefundCase>, DomainError> {
        let guard = self.cases.lock().map_err(|e| lock_err(&e))?;
        let mut active: Vec<RefundCase> = guard
            .values()
            .filter(|c| c.customer_line_id == customer_line_id && !c.status.is_terminal())
            .cloned()
            .collect();
        active.sort_by_key(|c| std::cmp::Reverse((c.updated_at, c.id)));
        Ok(active)
    }

    async fn list_filtered(&self, filter: CaseListFilter) -> Result<Vec<RefundCase>, DomainError> {
        let customer_filter = filter
            .customer_line_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let guard = self.cases.lock().map_err(|e| lock_err(&e))?;
        let mut items: Vec<RefundCase> = guard
            .values()
            .filter(|c| filter.status.is_none_or(|s| c.status == s))
            .filter(|c| customer_filter.is_none_or(|cid| c.customer_line_id == cid))
            .cloned()
            .collect();
        items.sort_by_key(|c| std::cmp::Reverse((c.updated_at, c.id)));
        let skip = usize::try_from(filter.offset).unwrap_or(usize::MAX);
        let take = usize::try_from(filter.limit.max(1)).unwrap_or(usize::MAX);
        Ok(items.into_iter().skip(skip).take(take).collect())
    }

    async fn update_status_optimistic(
        &self,
        id: Uuid,
        expected_version: i32,
        next_status: RefundCaseStatus,
        risk_level: Option<RiskLevel>,
    ) -> Result<RefundCase, DomainError> {
        let mut guard = self.cases.lock().map_err(|e| lock_err(&e))?;
        let case = guard
            .get_mut(&id)
            .ok_or_else(|| DomainError::NotFound(format!("refund case {id} not found")))?;
        if case.version != expected_version {
            return Err(DomainError::OptimisticLockConflict(format!(
                "optimistic lock failure updating refund case {id}: expected version {expected_version}, actual {}",
                case.version
            )));
        }
        case.status = case.status.transition_to(next_status)?;
        if let Some(risk) = risk_level {
            case.risk_level = risk;
        }
        case.version = case
            .version
            .checked_add(1)
            .ok_or_else(|| DomainError::Conflict("refund case version overflow".to_owned()))?;
        case.updated_at = Utc::now();
        Ok(case.clone())
    }

    async fn update_request_details(
        &self,
        id: Uuid,
        order_id: Option<Uuid>,
        requested_amount: Option<Money>,
        reason: Option<String>,
    ) -> Result<RefundCase, DomainError> {
        let mut guard = self.cases.lock().map_err(|e| lock_err(&e))?;
        let case = guard
            .get_mut(&id)
            .ok_or_else(|| DomainError::NotFound(format!("refund case {id} not found")))?;
        if !case.status.can_edit_request_details() {
            return Err(DomainError::Conflict(
                "cannot modify refund request details after refund execution or case closure"
                    .to_owned(),
            ));
        }
        case.order_id = order_id;
        case.requested_amount = requested_amount;
        case.reason = reason;
        case.version = case
            .version
            .checked_add(1)
            .ok_or_else(|| DomainError::Conflict("refund case version overflow".to_owned()))?;
        case.updated_at = Utc::now();
        Ok(case.clone())
    }

    async fn count_recent_by_customer(
        &self,
        customer_line_id: &str,
        since: DateTime<Utc>,
        exclude_case_id: Option<Uuid>,
    ) -> Result<u32, DomainError> {
        let guard = self.cases.lock().map_err(|e| lock_err(&e))?;
        let count = guard
            .values()
            .filter(|c| {
                c.customer_line_id == customer_line_id
                    && c.created_at >= since
                    && Some(c.id) != exclude_case_id
                    && !matches!(
                        c.status,
                        RefundCaseStatus::AutoRejected
                            | RefundCaseStatus::HumanRejected
                            | RefundCaseStatus::Expired
                    )
            })
            .count();
        Ok(u32::try_from(count).unwrap_or(u32::MAX))
    }

    async fn count_by_status(&self, status: RefundCaseStatus) -> Result<u64, DomainError> {
        let guard = self.cases.lock().map_err(|e| lock_err(&e))?;
        let count = guard.values().filter(|c| c.status == status).count();
        Ok(u64::try_from(count).unwrap_or(u64::MAX))
    }
}
