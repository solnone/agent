//! Thread-safe in-memory repository implementations for fast deterministic tests.

use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, Mutex},
};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use domain::{
    ApprovalDecisionKind, ApprovalStatus, ApprovalTask, ApprovalTaskRepository, AuditLogEntry,
    AuditLogRepository, CaseListFilter, CreateRefundCase, DomainError, ManualResolutionKind,
    ManualResolveCaseCommand, ManualResolveCaseOutcome, Money, NewAuditLog, NewNotificationOutbox,
    NotificationListFilter, NotificationOutboxEntry, NotificationOutboxRepository,
    NotificationStatus, NotificationStatusCounts, Order, OrderRepository, OrderStatus, RefundCase,
    RefundCaseRepository, RefundCaseStatus, RefundSettlementRepository, RefundTransaction,
    RefundTransactionRepository, RefundTxStatus, RiskLevel, SettleRefundCommand,
    SettleRefundOutcome, TransitionRefundTxCommand, TransitionRefundTxOutcome, UpdateUserCommand,
    User, UserRepository, UserRole,
};
use secrecy::SecretString;
use uuid::Uuid;

use crate::audit::GENESIS_HASH;

fn lock_err<T>(err: &std::sync::PoisonError<T>) -> DomainError {
    DomainError::Infrastructure(format!("in-memory repository lock poisoned: {err}"))
}

/// In-memory `UserRepository`.
#[derive(Debug, Default, Clone)]
pub struct InMemoryUserRepository {
    users: Arc<Mutex<HashMap<Uuid, User>>>,
}

impl InMemoryUserRepository {
    /// Creates an empty repository.
    pub fn new() -> Self {
        Self::default()
    }

    /// Updates `is_active` for an existing user (used in tests for immediate JWT revocation checks).
    pub fn set_active(&self, id: Uuid, is_active: bool) -> Result<(), DomainError> {
        let mut guard = self.users.lock().map_err(|e| lock_err(&e))?;
        let user = guard
            .get_mut(&id)
            .ok_or_else(|| DomainError::NotFound(format!("user {id} not found")))?;
        user.is_active = is_active;
        user.updated_at = Utc::now();
        Ok(())
    }
}

#[async_trait]
impl UserRepository for InMemoryUserRepository {
    async fn find_by_email(&self, email: &str) -> Result<Option<User>, DomainError> {
        let normalized = email.trim().to_ascii_lowercase();
        let guard = self.users.lock().map_err(|e| lock_err(&e))?;
        Ok(guard
            .values()
            .find(|u| u.email.trim().to_ascii_lowercase() == normalized)
            .cloned())
    }

    async fn find_by_id(&self, id: Uuid) -> Result<Option<User>, DomainError> {
        let guard = self.users.lock().map_err(|e| lock_err(&e))?;
        Ok(guard.get(&id).cloned())
    }

    async fn list(&self, limit: u64, offset: u64) -> Result<Vec<User>, DomainError> {
        let guard = self.users.lock().map_err(|e| lock_err(&e))?;
        let mut items: Vec<User> = guard.values().cloned().collect();
        items.sort_by_key(|u| (u.created_at, u.id));
        let skip = usize::try_from(offset).unwrap_or(usize::MAX);
        let take = usize::try_from(limit.max(1)).unwrap_or(usize::MAX);
        Ok(items.into_iter().skip(skip).take(take).collect())
    }

    async fn create(
        &self,
        email: &str,
        password_hash: &str,
        role: UserRole,
    ) -> Result<User, DomainError> {
        let normalized = email.trim().to_ascii_lowercase();
        let mut guard = self.users.lock().map_err(|e| lock_err(&e))?;
        if guard
            .values()
            .any(|u| u.email.trim().to_ascii_lowercase() == normalized)
        {
            return Err(DomainError::Conflict(format!(
                "user with email '{normalized}' already exists"
            )));
        }
        let now = Utc::now();
        let user = User {
            id: Uuid::now_v7(),
            email: normalized,
            password_hash: password_hash.to_owned(),
            role,
            is_active: true,
            created_at: now,
            updated_at: now,
        };
        guard.insert(user.id, user.clone());
        Ok(user)
    }

    async fn update(&self, id: Uuid, patch: UpdateUserCommand) -> Result<User, DomainError> {
        let mut guard = self.users.lock().map_err(|e| lock_err(&e))?;
        let (existing_role, existing_active) = guard
            .get(&id)
            .map(|u| (u.role, u.is_active))
            .ok_or_else(|| DomainError::NotFound(format!("user {id} not found")))?;

        let next_role = patch.role.unwrap_or(existing_role);
        let next_active = patch.is_active.unwrap_or(existing_active);
        let removing_active_admin = existing_role == UserRole::Admin
            && existing_active
            && (next_role != UserRole::Admin || !next_active);

        if removing_active_admin {
            let active_admin_count = guard
                .values()
                .filter(|u| u.role == UserRole::Admin && u.is_active)
                .count();
            if active_admin_count <= 1 {
                return Err(DomainError::Conflict(
                    "cannot deactivate or demote the last active admin".to_owned(),
                ));
            }
        }

        let user = guard
            .get_mut(&id)
            .ok_or_else(|| DomainError::NotFound(format!("user {id} not found")))?;
        if let Some(role) = patch.role {
            user.role = role;
        }
        if let Some(is_active) = patch.is_active {
            user.is_active = is_active;
        }
        if let Some(password_hash) = patch.password_hash {
            user.password_hash = password_hash;
        }
        user.updated_at = Utc::now();
        Ok(user.clone())
    }
}

/// In-memory `OrderRepository`.
#[derive(Debug, Default, Clone)]
pub struct InMemoryOrderRepository {
    orders: Arc<Mutex<HashMap<Uuid, Order>>>,
}

impl InMemoryOrderRepository {
    /// Creates an empty repository.
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl OrderRepository for InMemoryOrderRepository {
    async fn find_by_order_no(&self, order_no: &str) -> Result<Option<Order>, DomainError> {
        let guard = self.orders.lock().map_err(|e| lock_err(&e))?;
        Ok(guard.values().find(|o| o.order_no == order_no).cloned())
    }

    async fn find_by_order_no_for_customer(
        &self,
        order_no: &str,
        customer_line_id: &str,
    ) -> Result<Option<Order>, DomainError> {
        let guard = self.orders.lock().map_err(|e| lock_err(&e))?;
        Ok(guard
            .values()
            .find(|o| o.order_no == order_no && o.customer_line_id == customer_line_id)
            .cloned())
    }

    async fn list_by_customer(&self, customer_line_id: &str) -> Result<Vec<Order>, DomainError> {
        let guard = self.orders.lock().map_err(|e| lock_err(&e))?;
        let mut out: Vec<Order> = guard
            .values()
            .filter(|o| o.customer_line_id == customer_line_id)
            .cloned()
            .collect();
        out.sort_by_key(|a| std::cmp::Reverse((a.created_at, a.id)));
        Ok(out)
    }

    async fn create(
        &self,
        order_no: &str,
        customer_line_id: &str,
        amount: Money,
        status: OrderStatus,
        shipped_at: Option<DateTime<Utc>>,
    ) -> Result<Order, DomainError> {
        let mut guard = self.orders.lock().map_err(|e| lock_err(&e))?;
        if guard.values().any(|o| o.order_no == order_no) {
            return Err(DomainError::Conflict(format!(
                "order '{order_no}' already exists"
            )));
        }
        let now = Utc::now();
        let order = Order {
            id: Uuid::now_v7(),
            order_no: order_no.to_owned(),
            customer_line_id: customer_line_id.to_owned(),
            amount,
            refunded: Money::zero(amount.currency()),
            status,
            shipped_at,
            created_at: now,
            updated_at: now,
        };
        guard.insert(order.id, order.clone());
        Ok(order)
    }

    async fn apply_refund_locked(
        &self,
        order_id: Uuid,
        refund_amount: Money,
    ) -> Result<Order, DomainError> {
        let mut guard = self.orders.lock().map_err(|e| lock_err(&e))?;
        let order = guard
            .get_mut(&order_id)
            .ok_or_else(|| DomainError::NotFound(format!("order {order_id} not found")))?;
        let (new_refunded, next_status) = order.apply_refund(refund_amount)?;
        order.refunded = new_refunded;
        order.status = next_status;
        order.updated_at = Utc::now();
        Ok(order.clone())
    }
}

/// In-memory `RefundCaseRepository`.
#[derive(Debug, Default, Clone)]
pub struct InMemoryRefundCaseRepository {
    cases: Arc<Mutex<HashMap<Uuid, RefundCase>>>,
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
            return Err(DomainError::Conflict(format!(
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
        case.order_id = order_id;
        case.requested_amount = requested_amount;
        case.reason = reason;
        case.updated_at = Utc::now();
        Ok(case.clone())
    }

    async fn count_recent_by_customer(
        &self,
        customer_line_id: &str,
        since: DateTime<Utc>,
    ) -> Result<u32, DomainError> {
        let guard = self.cases.lock().map_err(|e| lock_err(&e))?;
        let count = guard
            .values()
            .filter(|c| c.customer_line_id == customer_line_id && c.created_at >= since)
            .count();
        Ok(u32::try_from(count).unwrap_or(u32::MAX))
    }
}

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
}

/// In-memory `RefundTransactionRepository`.
#[derive(Debug, Default, Clone)]
pub struct InMemoryRefundTransactionRepository {
    txs: Arc<Mutex<HashMap<Uuid, RefundTransaction>>>,
}

impl InMemoryRefundTransactionRepository {
    /// Creates an empty repository.
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl RefundTransactionRepository for InMemoryRefundTransactionRepository {
    async fn create_pending(
        &self,
        case_id: Uuid,
        provider_idempotency_key: &str,
        amount: Money,
    ) -> Result<RefundTransaction, DomainError> {
        let mut guard = self.txs.lock().map_err(|e| lock_err(&e))?;
        if guard
            .values()
            .any(|t| t.provider_idempotency_key == provider_idempotency_key)
        {
            return Err(DomainError::Conflict(format!(
                "duplicate provider_idempotency_key '{provider_idempotency_key}'"
            )));
        }
        let now = Utc::now();
        let tx = RefundTransaction {
            id: Uuid::now_v7(),
            case_id,
            provider_idempotency_key: provider_idempotency_key.to_owned(),
            amount,
            status: RefundTxStatus::Pending,
            provider_tx_id: None,
            failure_reason: None,
            attempt_count: 1,
            last_reconciled_at: None,
            created_at: now,
            updated_at: now,
        };
        guard.insert(tx.id, tx.clone());
        Ok(tx)
    }

    async fn find_by_id(&self, id: Uuid) -> Result<Option<RefundTransaction>, DomainError> {
        let guard = self.txs.lock().map_err(|e| lock_err(&e))?;
        Ok(guard.get(&id).cloned())
    }

    async fn find_by_idempotency_key(
        &self,
        provider_idempotency_key: &str,
    ) -> Result<Option<RefundTransaction>, DomainError> {
        let guard = self.txs.lock().map_err(|e| lock_err(&e))?;
        Ok(guard
            .values()
            .find(|t| t.provider_idempotency_key == provider_idempotency_key)
            .cloned())
    }

    async fn list_by_case(&self, case_id: Uuid) -> Result<Vec<RefundTransaction>, DomainError> {
        let guard = self.txs.lock().map_err(|e| lock_err(&e))?;
        let mut items: Vec<RefundTransaction> = guard
            .values()
            .filter(|t| t.case_id == case_id)
            .cloned()
            .collect();
        items.sort_by_key(|t| (t.created_at, t.id));
        Ok(items)
    }

    async fn update_status(
        &self,
        id: Uuid,
        status: RefundTxStatus,
        provider_tx_id: Option<String>,
        failure_reason: Option<String>,
        increment_attempt: bool,
        reconciled_at: Option<DateTime<Utc>>,
    ) -> Result<RefundTransaction, DomainError> {
        let mut guard = self.txs.lock().map_err(|e| lock_err(&e))?;
        let tx = guard
            .get_mut(&id)
            .ok_or_else(|| DomainError::NotFound(format!("refund transaction {id} not found")))?;
        tx.status = tx.status.transition_to(status)?;
        if increment_attempt {
            tx.attempt_count = tx.attempt_count.saturating_add(1);
        }
        if let Some(ptx) = provider_tx_id {
            tx.provider_tx_id = Some(ptx);
        }
        if let Some(reason) = failure_reason {
            tx.failure_reason = Some(reason);
        } else if tx.status == RefundTxStatus::Succeeded {
            tx.failure_reason = None;
        }
        if let Some(ts) = reconciled_at {
            tx.last_reconciled_at = Some(ts);
        }
        tx.updated_at = Utc::now();
        Ok(tx.clone())
    }
}

/// In-memory hash-chained `AuditLogRepository`.
#[derive(Debug, Clone)]
pub struct InMemoryAuditLogRepository {
    entries: Arc<Mutex<Vec<AuditLogEntry>>>,
    shard_count: u16,
    hmac_key: Option<SecretString>,
}

impl Default for InMemoryAuditLogRepository {
    fn default() -> Self {
        Self::new()
    }
}

impl InMemoryAuditLogRepository {
    /// Creates an empty single-chain repository (`shard_count = 1`).
    pub fn new() -> Self {
        Self {
            entries: Arc::new(Mutex::new(Vec::new())),
            shard_count: 1,
            hmac_key: None,
        }
    }

    /// Creates an empty repository distributing entries across `shard_count` independent chains (`1..=64`).
    pub fn with_shards(shard_count: u16) -> Self {
        Self {
            entries: Arc::new(Mutex::new(Vec::new())),
            shard_count: shard_count.clamp(1, crate::audit::MAX_AUDIT_CHAIN_SHARDS),
            hmac_key: None,
        }
    }

    /// Configures an optional HMAC-SHA256 key protecting the audit hash chain.
    #[must_use]
    pub fn with_hmac_key(mut self, hmac_key: Option<SecretString>) -> Self {
        self.hmac_key = hmac_key;
        self
    }

    pub(crate) fn append_sync(&self, entry: NewAuditLog) -> Result<AuditLogEntry, DomainError> {
        let shard_id = crate::audit::compute_audit_shard_id(
            &entry.entity_type,
            &entry.entity_id,
            self.shard_count,
        );
        let mut guard = self.entries.lock().map_err(|e| lock_err(&e))?;
        let prev_hash = guard
            .iter()
            .rev()
            .find(|e| e.shard_id == shard_id)
            .map_or_else(|| GENESIS_HASH.to_owned(), |last| last.entry_hash.clone());
        let id = i64::try_from(guard.len() + 1)
            .map_err(|err| DomainError::Infrastructure(format!("audit id overflow: {err}")))?;
        let (now_millis, redacted, entry_hash) = crate::audit::prepare_audit_entry(
            &prev_hash,
            &entry,
            shard_id,
            self.hmac_key.as_ref(),
        )?;

        let record = AuditLogEntry {
            id,
            shard_id,
            trace_id: entry.trace_id,
            workflow_id: entry.workflow_id,
            entity_type: entry.entity_type,
            entity_id: entry.entity_id,
            actor_type: entry.actor_type,
            actor_id: entry.actor_id,
            action: entry.action,
            payload_json: redacted,
            prev_hash,
            entry_hash,
            created_at: now_millis,
        };
        guard.push(record.clone());
        Ok(record)
    }
}

#[async_trait]
impl AuditLogRepository for InMemoryAuditLogRepository {
    async fn append(&self, entry: NewAuditLog) -> Result<AuditLogEntry, DomainError> {
        self.append_sync(entry)
    }

    async fn list_by_entity(
        &self,
        entity_type: &str,
        entity_id: &str,
    ) -> Result<Vec<AuditLogEntry>, DomainError> {
        let guard = self.entries.lock().map_err(|e| lock_err(&e))?;
        Ok(guard
            .iter()
            .filter(|e| e.entity_type == entity_type && e.entity_id == entity_id)
            .cloned()
            .collect())
    }

    async fn list_by_entity_after_id(
        &self,
        entity_type: &str,
        entity_id: &str,
        after_id: i64,
        limit: u64,
    ) -> Result<Vec<AuditLogEntry>, DomainError> {
        let guard = self.entries.lock().map_err(|e| lock_err(&e))?;
        let max_len = usize::try_from(limit.max(1)).unwrap_or(usize::MAX);
        Ok(guard
            .iter()
            .filter(|e| e.entity_type == entity_type && e.entity_id == entity_id && e.id > after_id)
            .take(max_len)
            .cloned()
            .collect())
    }

    async fn list_all_ordered(&self, limit: u64) -> Result<Vec<AuditLogEntry>, DomainError> {
        let guard = self.entries.lock().map_err(|e| lock_err(&e))?;
        let max_len = usize::try_from(limit).unwrap_or(usize::MAX);
        Ok(guard.iter().take(max_len).cloned().collect())
    }

    async fn list_after_id(
        &self,
        after_id: i64,
        limit: u64,
    ) -> Result<Vec<AuditLogEntry>, DomainError> {
        let guard = self.entries.lock().map_err(|e| lock_err(&e))?;
        let max_len = usize::try_from(limit).unwrap_or(usize::MAX);
        Ok(guard
            .iter()
            .filter(|e| e.id > after_id)
            .take(max_len)
            .cloned()
            .collect())
    }

    async fn latest_hashes_up_to(
        &self,
        up_to_id: i64,
    ) -> Result<HashMap<i16, String>, DomainError> {
        if up_to_id <= 0 {
            return Ok(HashMap::new());
        }
        let guard = self.entries.lock().map_err(|e| lock_err(&e))?;
        let mut anchors = HashMap::new();
        for entry in guard.iter().filter(|e| e.id <= up_to_id) {
            anchors.insert(entry.shard_id, entry.entry_hash.clone());
        }
        Ok(anchors)
    }
}

/// Atomic in-memory refund settlement repository matching `PgRefundSettlementRepository` semantics.
#[derive(Debug, Clone)]
pub struct InMemoryRefundSettlementRepository {
    orders: InMemoryOrderRepository,
    cases: InMemoryRefundCaseRepository,
    refund_txs: InMemoryRefundTransactionRepository,
    audit_logs: Option<InMemoryAuditLogRepository>,
    notification_outbox: Option<InMemoryNotificationOutboxRepository>,
    settlement_lock: Arc<Mutex<()>>,
}

impl InMemoryRefundSettlementRepository {
    /// Creates a new in-memory settlement repository coordinating the given stores.
    pub fn new(
        orders: InMemoryOrderRepository,
        cases: InMemoryRefundCaseRepository,
        refund_txs: InMemoryRefundTransactionRepository,
    ) -> Self {
        Self {
            orders,
            cases,
            refund_txs,
            audit_logs: None,
            notification_outbox: None,
            settlement_lock: Arc::new(Mutex::new(())),
        }
    }

    /// Attaches an audit log repository so settlement audit entries append atomically under the lock.
    #[must_use]
    pub fn with_audit_logs(mut self, audit_logs: InMemoryAuditLogRepository) -> Self {
        self.audit_logs = Some(audit_logs);
        self
    }

    /// Attaches a notification outbox repository so notifications enqueue atomically under the lock.
    #[must_use]
    pub fn with_notification_outbox(
        mut self,
        notification_outbox: InMemoryNotificationOutboxRepository,
    ) -> Self {
        self.notification_outbox = Some(notification_outbox);
        self
    }
}

fn apply_case_status(
    case: &mut RefundCase,
    next_status: RefundCaseStatus,
    now: DateTime<Utc>,
) -> Result<(), DomainError> {
    if case.status == next_status {
        return Ok(());
    }
    let validated = case.status.transition_to(next_status)?;
    set_case_status(case, validated, now)
}

fn set_case_status(
    case: &mut RefundCase,
    next_status: RefundCaseStatus,
    now: DateTime<Utc>,
) -> Result<(), DomainError> {
    if case.status == next_status {
        return Ok(());
    }
    case.status = next_status;
    case.version = case
        .version
        .checked_add(1)
        .ok_or_else(|| DomainError::Conflict("refund case version overflow".to_owned()))?;
    case.updated_at = now;
    Ok(())
}

#[async_trait]
impl RefundSettlementRepository for InMemoryRefundSettlementRepository {
    async fn settle_succeeded_refund(
        &self,
        cmd: SettleRefundCommand,
    ) -> Result<SettleRefundOutcome, DomainError> {
        let tx_id = cmd.tx_id;
        let case_id = cmd.case_id;
        let _guard = self.settlement_lock.lock().map_err(|e| lock_err(&e))?;
        let mut txs_guard = self.refund_txs.txs.lock().map_err(|e| lock_err(&e))?;
        let mut cases_guard = self.cases.cases.lock().map_err(|e| lock_err(&e))?;
        let mut orders_guard = self.orders.orders.lock().map_err(|e| lock_err(&e))?;

        let tx = txs_guard.get_mut(&tx_id).ok_or_else(|| {
            DomainError::NotFound(format!("refund transaction {tx_id} not found"))
        })?;
        if tx.case_id != case_id {
            return Err(DomainError::Conflict(format!(
                "refund transaction {tx_id} belongs to case {}, expected {case_id}",
                tx.case_id
            )));
        }

        let case = cases_guard
            .get_mut(&case_id)
            .ok_or_else(|| DomainError::NotFound(format!("refund case {case_id} not found")))?;

        if tx.status == RefundTxStatus::Succeeded {
            let next_case_status = case
                .status
                .resolve_gateway_settlement(cmd.allow_failed_manual_review_resolution)?;
            set_case_status(case, next_case_status, Utc::now())?;
            let order = case
                .order_id
                .and_then(|oid| orders_guard.get(&oid).cloned());
            let outbox_notification = match (&self.notification_outbox, cmd.outbox_notification) {
                (Some(outbox_repo), Some(notif)) => {
                    outbox_repo.find_by_dedupe_sync(&notif.dedupe_key)?
                }
                _ => None,
            };
            return Ok(SettleRefundOutcome {
                tx: tx.clone(),
                order,
                case: case.clone(),
                already_settled: true,
                outbox_notification,
            });
        }

        let next_tx_status = tx.status.transition_to(RefundTxStatus::Succeeded)?;
        // Enforce case state transition strictly BEFORE mutating order balance or tx.
        let next_case_status = case
            .status
            .resolve_gateway_settlement(cmd.allow_failed_manual_review_resolution)?;

        let updated_order = match case.order_id {
            Some(oid) => {
                let order = orders_guard
                    .get_mut(&oid)
                    .ok_or_else(|| DomainError::NotFound(format!("order {oid} not found")))?;
                let (new_refunded, next_status) = order.apply_refund(tx.amount)?;
                order.refunded = new_refunded;
                order.status = next_status;
                order.updated_at = Utc::now();
                Some(order.clone())
            }
            None => None,
        };

        let now = Utc::now();
        tx.status = next_tx_status;
        tx.provider_tx_id = Some(cmd.provider_tx_id);
        tx.failure_reason = None;
        if let Some(ts) = cmd.reconciled_at {
            tx.last_reconciled_at = Some(ts);
        }
        tx.updated_at = now;

        set_case_status(case, next_case_status, now)?;

        let outbox_notification = match (&self.notification_outbox, cmd.outbox_notification) {
            (Some(outbox_repo), Some(notif)) => Some(outbox_repo.enqueue_sync(notif)?.0),
            _ => None,
        };

        if let (Some(audit_repo), Some(audit_entry)) = (&self.audit_logs, cmd.audit_entry) {
            audit_repo.append_sync(audit_entry)?;
        }

        Ok(SettleRefundOutcome {
            tx: tx.clone(),
            order: updated_order,
            case: case.clone(),
            already_settled: false,
            outbox_notification,
        })
    }

    async fn transition_tx_and_case(
        &self,
        cmd: TransitionRefundTxCommand,
    ) -> Result<TransitionRefundTxOutcome, DomainError> {
        let _guard = self.settlement_lock.lock().map_err(|e| lock_err(&e))?;
        let mut txs_guard = self.refund_txs.txs.lock().map_err(|e| lock_err(&e))?;
        let mut cases_guard = self.cases.cases.lock().map_err(|e| lock_err(&e))?;

        let tx = txs_guard.get_mut(&cmd.tx_id).ok_or_else(|| {
            DomainError::NotFound(format!("refund transaction {} not found", cmd.tx_id))
        })?;
        if tx.case_id != cmd.case_id {
            return Err(DomainError::Conflict(format!(
                "refund transaction {} belongs to case {}, expected {}",
                cmd.tx_id, tx.case_id, cmd.case_id
            )));
        }

        let case = cases_guard.get_mut(&cmd.case_id).ok_or_else(|| {
            DomainError::NotFound(format!("refund case {} not found", cmd.case_id))
        })?;

        let next_tx_status = tx.status.transition_to(cmd.next_tx_status)?;
        if case.status != cmd.next_case_status {
            case.status.transition_to(cmd.next_case_status)?;
        }

        let now = Utc::now();
        tx.status = next_tx_status;
        if cmd.increment_attempt {
            tx.attempt_count = tx.attempt_count.saturating_add(1);
        }
        if let Some(reason) = cmd.failure_reason {
            tx.failure_reason = Some(reason);
        } else if matches!(
            next_tx_status,
            RefundTxStatus::Succeeded | RefundTxStatus::Pending
        ) {
            tx.failure_reason = None;
        }
        if let Some(ts) = cmd.reconciled_at {
            tx.last_reconciled_at = Some(ts);
        }
        tx.updated_at = now;

        apply_case_status(case, cmd.next_case_status, now)?;

        let outbox_notification = match (&self.notification_outbox, cmd.outbox_notification) {
            (Some(outbox_repo), Some(notif)) => Some(outbox_repo.enqueue_sync(notif)?.0),
            _ => None,
        };

        if let (Some(audit_repo), Some(audit_entry)) = (&self.audit_logs, cmd.audit_entry) {
            audit_repo.append_sync(audit_entry)?;
        }

        Ok(TransitionRefundTxOutcome {
            tx: tx.clone(),
            case: case.clone(),
            outbox_notification,
        })
    }

    async fn resolve_manual_review(
        &self,
        cmd: ManualResolveCaseCommand,
    ) -> Result<ManualResolveCaseOutcome, DomainError> {
        let _guard = self.settlement_lock.lock().map_err(|e| lock_err(&e))?;
        let txs_guard = self.refund_txs.txs.lock().map_err(|e| lock_err(&e))?;
        let mut cases_guard = self.cases.cases.lock().map_err(|e| lock_err(&e))?;
        let mut orders_guard = self.orders.orders.lock().map_err(|e| lock_err(&e))?;

        let case = cases_guard.get_mut(&cmd.case_id).ok_or_else(|| {
            DomainError::NotFound(format!("refund case {} not found", cmd.case_id))
        })?;
        let next_status = case.status.resolve_manually(cmd.resolution)?;

        for tx in txs_guard.values().filter(|t| t.case_id == cmd.case_id) {
            tx.status.ensure_manual_resolution_allowed()?;
        }

        let now = Utc::now();
        let updated_order = match cmd.resolution {
            ManualResolutionKind::MarkRefunded => {
                let amount = case.requested_amount.ok_or_else(|| {
                    DomainError::Validation(
                        "refund case has no requested amount to settle".to_owned(),
                    )
                })?;
                let oid = case.order_id.ok_or_else(|| {
                    DomainError::Validation("refund case is not linked to an order".to_owned())
                })?;
                let order = orders_guard
                    .get_mut(&oid)
                    .ok_or_else(|| DomainError::NotFound(format!("order {oid} not found")))?;
                let (new_refunded, next_order_status) = order.apply_refund(amount)?;
                order.refunded = new_refunded;
                order.status = next_order_status;
                order.updated_at = now;
                Some(order.clone())
            }
            ManualResolutionKind::CloseRejected => case
                .order_id
                .and_then(|oid| orders_guard.get(&oid).cloned()),
        };

        case.status = next_status;
        case.version = case
            .version
            .checked_add(1)
            .ok_or_else(|| DomainError::Conflict("refund case version overflow".to_owned()))?;
        case.updated_at = now;

        let outbox_notification = match (&self.notification_outbox, cmd.outbox_notification) {
            (Some(outbox_repo), Some(notif)) => Some(outbox_repo.enqueue_sync(notif)?.0),
            _ => None,
        };

        if let (Some(audit_repo), Some(audit_entry)) = (&self.audit_logs, cmd.audit_entry) {
            audit_repo.append_sync(audit_entry)?;
        }

        Ok(ManualResolveCaseOutcome {
            case: case.clone(),
            order: updated_order,
            outbox_notification,
        })
    }
}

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
}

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
}
