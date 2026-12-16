//! Database schema migrations powered by `SeaORM` 2.0.

pub use sea_orm_migration::MigratorTrait;
use sea_orm_migration::{
    prelude::*,
    sea_orm::{ConnectionTrait, DatabaseConnection, TransactionTrait},
};

mod m20261215_000001_create_core_tables;
mod m20261215_000002_relax_refund_case_workflow_id_unique;
mod m20261216_000001_add_table_column_comments;

const MIGRATION_LOCK_KEY: i64 = 918_273_645;

/// Workspace migration registry.
pub struct Migrator;

/// Runs all pending `SeaORM` migrations serialized behind a `PostgreSQL` advisory lock.
///
/// Prevents concurrent startup DDL/catalog races when `api` and `worker` launch simultaneously
/// against a newly provisioned database.
pub async fn run_locked_migrations(db: &DatabaseConnection) -> Result<(), DbErr> {
    let tx = db.begin().await?;
    tx.execute_unprepared(&format!(
        "SELECT pg_advisory_xact_lock({MIGRATION_LOCK_KEY});"
    ))
    .await?;
    Migrator::up(&tx, None).await?;
    tx.commit().await
}

#[async_trait::async_trait]
impl MigratorTrait for Migrator {
    fn migrations() -> Vec<Box<dyn MigrationTrait>> {
        vec![
            Box::new(m20261215_000001_create_core_tables::Migration),
            Box::new(m20261215_000002_relax_refund_case_workflow_id_unique::Migration),
            Box::new(m20261216_000001_add_table_column_comments::Migration),
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn migrator_registers_core_migration() {
        assert_eq!(Migrator::migrations().len(), 3);
    }
}
