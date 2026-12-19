//! `PostgreSQL` repository for internal users.

use std::str::FromStr;

use async_trait::async_trait;
use chrono::Utc;
use domain::{DomainError, User, UserRepository, UserRole};
use sea_orm::{ActiveModelTrait, ColumnTrait, DatabaseConnection, EntityTrait, QueryFilter, Set};
use uuid::Uuid;

use crate::{entities::users, repositories::map_insert_err};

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
            created_at: Set(now),
            updated_at: Set(now),
        };

        let inserted = active
            .insert(&self.db)
            .await
            .map_err(|err| map_insert_err("failed to create user", &err))?;

        model_to_domain(inserted)
    }
}

fn model_to_domain(m: users::Model) -> Result<User, DomainError> {
    Ok(User {
        id: m.id,
        email: m.email,
        password_hash: m.password_hash,
        role: UserRole::from_str(&m.role)?,
        is_active: m.is_active,
        created_at: m.created_at.with_timezone(&Utc),
        updated_at: m.updated_at.with_timezone(&Utc),
    })
}
