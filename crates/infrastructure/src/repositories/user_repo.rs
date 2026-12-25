//! `PostgreSQL` repository for internal users.

use std::str::FromStr;

use async_trait::async_trait;
use chrono::Utc;
use domain::{DomainError, UpdateUserCommand, User, UserRepository, UserRole};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, DatabaseConnection, DbBackend, EntityTrait,
    QueryFilter, QueryOrder, QuerySelect, Set, Statement, TransactionTrait,
};
use uuid::Uuid;

use crate::{entities::users, repositories::map_insert_err};

/// Serializes role/active updates across concurrent admin transactions to prevent
/// last-active-admin races and row-lock deadlocks.
const USER_ADMIN_LOCK_KEY: i64 = 9_148_273_651;

pub(crate) fn should_bump_token_version(
    existing_role: UserRole,
    existing_active: bool,
    patch: &UpdateUserCommand,
) -> bool {
    patch.password_hash.is_some()
        || patch.mfa_reset
        || (existing_active && patch.is_active == Some(false))
        || patch.role.is_some_and(|role| role != existing_role)
}

/// `SeaORM`-backed `UserRepository`.
#[derive(Clone)]
pub struct PgUserRepository {
    db: DatabaseConnection,
}

impl PgUserRepository {
    /// Creates a new `PgUserRepository`.
    pub const fn new(db: DatabaseConnection) -> Self {
        Self { db }
    }
}

#[async_trait]
impl UserRepository for PgUserRepository {
    async fn find_by_email(&self, email: &str) -> Result<Option<User>, DomainError> {
        let normalized = email.trim().to_ascii_lowercase();
        let row = users::Entity::find()
            .filter(users::Column::Email.eq(normalized))
            .one(&self.db)
            .await
            .map_err(|err| DomainError::Infrastructure(format!("user query failed: {err}")))?;

        row.map(model_to_domain).transpose()
    }

    async fn find_by_id(&self, id: Uuid) -> Result<Option<User>, DomainError> {
        let row = users::Entity::find_by_id(id)
            .one(&self.db)
            .await
            .map_err(|err| DomainError::Infrastructure(format!("user query failed: {err}")))?;

        row.map(model_to_domain).transpose()
    }

    async fn list(&self, limit: u64, offset: u64) -> Result<Vec<User>, DomainError> {
        let rows = users::Entity::find()
            .order_by_asc(users::Column::CreatedAt)
            .order_by_asc(users::Column::Id)
            .limit(limit.max(1))
            .offset(offset)
            .all(&self.db)
            .await
            .map_err(|err| DomainError::Infrastructure(format!("user list query failed: {err}")))?;

        rows.into_iter().map(model_to_domain).collect()
    }

    async fn create(
        &self,
        email: &str,
        password_hash: &str,
        role: UserRole,
    ) -> Result<User, DomainError> {
        let normalized = email.trim().to_ascii_lowercase();
        let now = Utc::now().fixed_offset();
        let active = users::ActiveModel {
            id: Set(Uuid::now_v7()),
            email: Set(normalized),
            password_hash: Set(password_hash.to_owned()),
            role: Set(role.as_str().to_owned()),
            is_active: Set(true),
            token_version: Set(1),
            mfa_enabled: Set(false),
            mfa_totp_secret_enc: Set(None),
            mfa_last_used_step: Set(None),
            created_at: Set(now),
            updated_at: Set(now),
        };

        let inserted = active
            .insert(&self.db)
            .await
            .map_err(|err| map_insert_err("failed to create user", &err))?;

        model_to_domain(inserted)
    }

    async fn update(&self, id: Uuid, patch: UpdateUserCommand) -> Result<User, DomainError> {
        let tx = self.db.begin().await.map_err(|err| {
            DomainError::Infrastructure(format!("user update tx begin failed: {err}"))
        })?;

        // Acquire the advisory lock BEFORE row locks so concurrent admin demotions cannot deadlock.
        if patch.role.is_some() || patch.is_active.is_some() {
            tx.execute_raw(Statement::from_sql_and_values(
                DbBackend::Postgres,
                "SELECT pg_advisory_xact_lock($1)",
                [USER_ADMIN_LOCK_KEY.into()],
            ))
            .await
            .map_err(|err| {
                DomainError::Infrastructure(format!("user admin advisory lock failed: {err}"))
            })?;
        }

        let existing_model = users::Entity::find_by_id(id)
            .lock_exclusive()
            .one(&tx)
            .await
            .map_err(|err| DomainError::Infrastructure(format!("user lock query failed: {err}")))?
            .ok_or_else(|| DomainError::NotFound(format!("user {id} not found")))?;

        let existing = model_to_domain(existing_model)?;
        let next_role = patch.role.unwrap_or(existing.role);
        let next_active = patch.is_active.unwrap_or(existing.is_active);
        let removing_active_admin = existing.role == UserRole::Admin
            && existing.is_active
            && (next_role != UserRole::Admin || !next_active);

        if removing_active_admin {
            let active_admins = users::Entity::find()
                .filter(users::Column::Role.eq(UserRole::Admin.as_str()))
                .filter(users::Column::IsActive.eq(true))
                .lock_exclusive()
                .all(&tx)
                .await
                .map_err(|err| {
                    DomainError::Infrastructure(format!("active admin lock query failed: {err}"))
                })?;
            if active_admins.len() <= 1 {
                return Err(DomainError::Conflict(
                    "cannot deactivate or demote the last active admin".to_owned(),
                ));
            }
        }

        let bump_token_version =
            should_bump_token_version(existing.role, existing.is_active, &patch);
        let mut active = users::ActiveModel {
            id: Set(id),
            updated_at: Set(Utc::now().fixed_offset()),
            ..Default::default()
        };
        if let Some(role) = patch.role {
            active.role = Set(role.as_str().to_owned());
        }
        if let Some(is_active) = patch.is_active {
            active.is_active = Set(is_active);
        }
        if let Some(password_hash) = patch.password_hash {
            active.password_hash = Set(password_hash);
        }
        if patch.mfa_reset {
            active.mfa_enabled = Set(false);
            active.mfa_totp_secret_enc = Set(None);
            active.mfa_last_used_step = Set(None);
        }
        if bump_token_version {
            active.token_version = Set(existing.token_version.saturating_add(1));
        }

        let updated = active
            .update(&tx)
            .await
            .map_err(|err| DomainError::Infrastructure(format!("failed to update user: {err}")))?;

        tx.commit().await.map_err(|err| {
            DomainError::Infrastructure(format!("user update tx commit failed: {err}"))
        })?;

        model_to_domain(updated)
    }

    async fn set_pending_mfa_secret(
        &self,
        id: Uuid,
        encrypted_secret: String,
    ) -> Result<User, DomainError> {
        let tx = self.db.begin().await.map_err(|err| {
            DomainError::Infrastructure(format!("mfa enroll tx begin failed: {err}"))
        })?;
        let existing = users::Entity::find_by_id(id)
            .lock_exclusive()
            .one(&tx)
            .await
            .map_err(|err| DomainError::Infrastructure(format!("user lock query failed: {err}")))?
            .ok_or_else(|| DomainError::NotFound(format!("user {id} not found")))?;
        if existing.mfa_enabled {
            return Err(DomainError::Conflict(
                "MFA is already enabled for this account".to_owned(),
            ));
        }
        let active = users::ActiveModel {
            id: Set(id),
            mfa_totp_secret_enc: Set(Some(encrypted_secret)),
            updated_at: Set(Utc::now().fixed_offset()),
            ..Default::default()
        };
        let updated = active.update(&tx).await.map_err(|err| {
            DomainError::Infrastructure(format!("failed saving pending MFA secret: {err}"))
        })?;
        tx.commit().await.map_err(|err| {
            DomainError::Infrastructure(format!("mfa enroll tx commit failed: {err}"))
        })?;
        model_to_domain(updated)
    }

    async fn enable_mfa(&self, id: Uuid, verified_step: i64) -> Result<User, DomainError> {
        let tx = self.db.begin().await.map_err(|err| {
            DomainError::Infrastructure(format!("mfa enable tx begin failed: {err}"))
        })?;
        let existing = users::Entity::find_by_id(id)
            .lock_exclusive()
            .one(&tx)
            .await
            .map_err(|err| DomainError::Infrastructure(format!("user lock query failed: {err}")))?
            .ok_or_else(|| DomainError::NotFound(format!("user {id} not found")))?;
        if existing.mfa_enabled {
            return Err(DomainError::Conflict(
                "MFA is already enabled for this account".to_owned(),
            ));
        }
        if existing.mfa_totp_secret_enc.is_none() {
            return Err(DomainError::Conflict(
                "MFA enrollment has not been started for this account".to_owned(),
            ));
        }
        let active = users::ActiveModel {
            id: Set(id),
            mfa_enabled: Set(true),
            mfa_last_used_step: Set(Some(verified_step)),
            token_version: Set(existing.token_version.saturating_add(1)),
            updated_at: Set(Utc::now().fixed_offset()),
            ..Default::default()
        };
        let updated = active
            .update(&tx)
            .await
            .map_err(|err| DomainError::Infrastructure(format!("failed enabling MFA: {err}")))?;
        tx.commit().await.map_err(|err| {
            DomainError::Infrastructure(format!("mfa enable tx commit failed: {err}"))
        })?;
        model_to_domain(updated)
    }

    async fn disable_mfa(&self, id: Uuid) -> Result<User, DomainError> {
        let tx = self.db.begin().await.map_err(|err| {
            DomainError::Infrastructure(format!("mfa disable tx begin failed: {err}"))
        })?;
        let existing = users::Entity::find_by_id(id)
            .lock_exclusive()
            .one(&tx)
            .await
            .map_err(|err| DomainError::Infrastructure(format!("user lock query failed: {err}")))?
            .ok_or_else(|| DomainError::NotFound(format!("user {id} not found")))?;
        let active = users::ActiveModel {
            id: Set(id),
            mfa_enabled: Set(false),
            mfa_totp_secret_enc: Set(None),
            mfa_last_used_step: Set(None),
            token_version: Set(existing.token_version.saturating_add(1)),
            updated_at: Set(Utc::now().fixed_offset()),
            ..Default::default()
        };
        let updated = active
            .update(&tx)
            .await
            .map_err(|err| DomainError::Infrastructure(format!("failed disabling MFA: {err}")))?;
        tx.commit().await.map_err(|err| {
            DomainError::Infrastructure(format!("mfa disable tx commit failed: {err}"))
        })?;
        model_to_domain(updated)
    }

    async fn consume_mfa_step(&self, id: Uuid, step: i64) -> Result<bool, DomainError> {
        let now = Utc::now().fixed_offset();
        let res = self
            .db
            .execute_raw(Statement::from_sql_and_values(
                DbBackend::Postgres,
                "UPDATE users SET mfa_last_used_step = $1, updated_at = $3 \
                 WHERE id = $2 AND mfa_enabled = true \
                 AND (mfa_last_used_step IS NULL OR mfa_last_used_step < $1)",
                [step.into(), id.into(), now.into()],
            ))
            .await
            .map_err(|err| {
                DomainError::Infrastructure(format!("mfa anti-replay update failed: {err}"))
            })?;
        Ok(res.rows_affected() == 1)
    }
}

fn model_to_domain(m: users::Model) -> Result<User, DomainError> {
    Ok(User {
        id: m.id,
        email: m.email,
        password_hash: m.password_hash,
        role: UserRole::from_str(&m.role)?,
        is_active: m.is_active,
        token_version: m.token_version,
        mfa_enabled: m.mfa_enabled,
        mfa_totp_secret_enc: m.mfa_totp_secret_enc,
        mfa_last_used_step: m.mfa_last_used_step,
        created_at: m.created_at.with_timezone(&Utc),
        updated_at: m.updated_at.with_timezone(&Utc),
    })
}
