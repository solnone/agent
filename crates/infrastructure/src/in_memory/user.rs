//! In-memory `UserRepository`.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

use async_trait::async_trait;
use chrono::Utc;
use domain::{DomainError, UpdateUserCommand, User, UserRepository, UserRole};
use uuid::Uuid;

use super::{lock_err, paginate};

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
        Ok(paginate(items, limit, offset))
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
            token_version: 1,
            mfa_enabled: false,
            mfa_totp_secret_enc: None,
            mfa_last_used_step: None,
            created_at: now,
            updated_at: now,
        };
        guard.insert(user.id, user.clone());
        Ok(user)
    }

    async fn update(&self, id: Uuid, patch: UpdateUserCommand) -> Result<User, DomainError> {
        let mut guard = self.users.lock().map_err(|e| lock_err(&e))?;
        let existing = guard
            .get(&id)
            .ok_or_else(|| DomainError::NotFound(format!("user {id} not found")))?;

        if patch.removes_active_admin(existing) {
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

        let bump_token_version = patch.should_bump_token_version(existing);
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
        if patch.mfa_reset {
            user.mfa_enabled = false;
            user.mfa_totp_secret_enc = None;
            user.mfa_last_used_step = None;
        }
        if bump_token_version {
            user.token_version = user.token_version.saturating_add(1);
        }
        user.updated_at = Utc::now();
        Ok(user.clone())
    }

    async fn set_pending_mfa_secret(
        &self,
        id: Uuid,
        encrypted_secret: String,
    ) -> Result<User, DomainError> {
        let mut guard = self.users.lock().map_err(|e| lock_err(&e))?;
        let user = guard
            .get_mut(&id)
            .ok_or_else(|| DomainError::NotFound(format!("user {id} not found")))?;
        user.ensure_can_start_mfa_enrollment()?;
        user.mfa_totp_secret_enc = Some(encrypted_secret);
        user.updated_at = Utc::now();
        Ok(user.clone())
    }

    async fn enable_mfa(&self, id: Uuid, verified_step: i64) -> Result<User, DomainError> {
        let mut guard = self.users.lock().map_err(|e| lock_err(&e))?;
        let user = guard
            .get_mut(&id)
            .ok_or_else(|| DomainError::NotFound(format!("user {id} not found")))?;
        user.ensure_can_enable_mfa()?;
        user.mfa_enabled = true;
        user.mfa_last_used_step = Some(verified_step);
        user.token_version = user.token_version.saturating_add(1);
        user.updated_at = Utc::now();
        Ok(user.clone())
    }

    async fn disable_mfa(&self, id: Uuid) -> Result<User, DomainError> {
        let mut guard = self.users.lock().map_err(|e| lock_err(&e))?;
        let user = guard
            .get_mut(&id)
            .ok_or_else(|| DomainError::NotFound(format!("user {id} not found")))?;
        user.mfa_enabled = false;
        user.mfa_totp_secret_enc = None;
        user.mfa_last_used_step = None;
        user.token_version = user.token_version.saturating_add(1);
        user.updated_at = Utc::now();
        Ok(user.clone())
    }

    async fn consume_mfa_step(&self, id: Uuid, step: i64) -> Result<bool, DomainError> {
        let mut guard = self.users.lock().map_err(|e| lock_err(&e))?;
        let Some(user) = guard.get_mut(&id) else {
            return Ok(false);
        };
        if !user.mfa_enabled || user.mfa_last_used_step.is_some_and(|prev| prev >= step) {
            return Ok(false);
        }
        user.mfa_last_used_step = Some(step);
        user.updated_at = Utc::now();
        Ok(true)
    }
}
