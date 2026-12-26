//! Persistence ports for internal user accounts and customer orders.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use uuid::Uuid;

use crate::{
    error::DomainError,
    model::{Order, OrderStatus, User, UserRole},
    money::Money,
};

/// Partial update fields for modifying an internal user account.
#[derive(Debug, Clone, Default)]
pub struct UpdateUserCommand {
    pub role: Option<UserRole>,
    pub is_active: Option<bool>,
    pub password_hash: Option<String>,
    pub mfa_reset: bool,
}

impl UpdateUserCommand {
    /// Returns `true` when applying `self` demotes or deactivates a currently active admin.
    pub fn removes_active_admin(&self, current: &User) -> bool {
        let next_role = self.role.unwrap_or(current.role);
        let next_active = self.is_active.unwrap_or(current.is_active);
        current.role == UserRole::Admin
            && current.is_active
            && (next_role != UserRole::Admin || !next_active)
    }

    /// Returns `true` when applying `self` must increment `token_version` to revoke live JWTs.
    pub fn should_bump_token_version(&self, current: &User) -> bool {
        self.password_hash.is_some()
            || self.mfa_reset
            || (current.is_active && self.is_active == Some(false))
            || self.role.is_some_and(|role| role != current.role)
    }
}

/// Persistence port for internal user accounts.
#[async_trait]
pub trait UserRepository: Send + Sync {
    async fn find_by_email(&self, email: &str) -> Result<Option<User>, DomainError>;
    async fn find_by_id(&self, id: Uuid) -> Result<Option<User>, DomainError>;
    async fn list(&self, limit: u64, offset: u64) -> Result<Vec<User>, DomainError>;
    async fn create(
        &self,
        email: &str,
        password_hash: &str,
        role: UserRole,
    ) -> Result<User, DomainError>;
    async fn update(&self, id: Uuid, patch: UpdateUserCommand) -> Result<User, DomainError>;
    /// Stores an encrypted pending TOTP secret for an account that has not yet enabled MFA.
    async fn set_pending_mfa_secret(
        &self,
        id: Uuid,
        encrypted_secret: String,
    ) -> Result<User, DomainError>;
    /// Activates MFA using the previously stored pending secret, records `verified_step`,
    /// and bumps `token_version` to invalidate pre-MFA JWTs.
    async fn enable_mfa(&self, id: Uuid, verified_step: i64) -> Result<User, DomainError>;
    /// Disables MFA, wipes the encrypted secret and last-used step, and bumps `token_version`.
    async fn disable_mfa(&self, id: Uuid) -> Result<User, DomainError>;
    /// Atomically advances `mfa_last_used_step` to `step` when `step` is strictly newer than the
    /// previously accepted step. Returns `Ok(false)` on replay or disabled MFA.
    async fn consume_mfa_step(&self, id: Uuid, step: i64) -> Result<bool, DomainError>;
}

/// Persistence port for customer orders.
#[async_trait]
pub trait OrderRepository: Send + Sync {
    async fn find_by_id(&self, id: Uuid) -> Result<Option<Order>, DomainError>;
    async fn find_by_order_no(&self, order_no: &str) -> Result<Option<Order>, DomainError>;
    async fn find_by_order_no_for_customer(
        &self,
        order_no: &str,
        customer_line_id: &str,
    ) -> Result<Option<Order>, DomainError>;
    async fn list_by_customer(&self, customer_line_id: &str) -> Result<Vec<Order>, DomainError>;
    /// Lists orders for `customer_line_id`, ordered newest first by `(created_at DESC, id DESC)`,
    /// with SQL-level offset pagination.
    async fn list_by_customer_paginated(
        &self,
        customer_line_id: &str,
        limit: u64,
        offset: u64,
    ) -> Result<Vec<Order>, DomainError>;
    async fn create(
        &self,
        order_no: &str,
        customer_line_id: &str,
        amount: Money,
        status: OrderStatus,
        shipped_at: Option<DateTime<Utc>>,
    ) -> Result<Order, DomainError>;
    /// Atomically locks the order row (`SELECT ... FOR UPDATE`), verifies balance, and applies refund.
    async fn apply_refund_locked(
        &self,
        order_id: Uuid,
        refund_amount: Money,
    ) -> Result<Order, DomainError>;
}
