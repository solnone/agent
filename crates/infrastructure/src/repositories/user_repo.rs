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
}

fn model_to_domain(m: users::Model) -> Result<User, DomainError> {
    Ok(User {
        id: m.id,
        email: m.email,
        password_hash: m.password_hash,
        role: UserRole::from_str(&m.role)?,
        is_active: m.is_active,
        token_version: m.token_version,
        created_at: m.created_at.with_timezone(&Utc),
        updated_at: m.updated_at.with_timezone(&Utc),
    })
}
