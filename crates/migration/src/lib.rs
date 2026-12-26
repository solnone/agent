//! Database schema migrations powered by `SeaORM` 2.0.

pub use sea_orm_migration::MigratorTrait;
use sea_orm_migration::{
    prelude::*,
    sea_orm::{ConnectionTrait, DatabaseConnection, TransactionTrait},
};

mod m20261215_000001_create_core_tables;
mod m20261215_000002_relax_refund_case_workflow_id_unique;
mod m20261216_000001_add_table_column_comments;
mod m20261219_000001_create_case_attachments;
mod m20261219_000002_add_rate_limits_and_audit_shards;
mod m20261219_000003_create_revoked_tokens;
mod m20261223_000001_create_notification_outbox;
mod m20261224_000001_add_user_token_version;
mod m20261224_000002_index_refund_reservations;
mod m20261225_000001_harden_financial_and_audit_constraints;
mod m20261225_000002_add_operational_query_indexes;
mod m20261225_000003_create_audit_verify_checkpoints;
mod m20261225_000004_add_user_mfa;
mod m20261226_000001_idempotency_lease_and_audit_action_index;

const MIGRATION_LOCK_SQL: &str = "SELECT pg_advisory_xact_lock(918273645);";

/// Workspace migration registry.
pub struct Migrator;

/// Runs all pending `SeaORM` migrations serialized behind a `PostgreSQL` advisory lock.
///
/// Prevents concurrent startup DDL/catalog races when `api` and `worker` launch simultaneously
/// against a newly provisioned database.
pub async fn run_locked_migrations(db: &DatabaseConnection) -> Result<(), DbErr> {
    let tx = db.begin().await?;
    tx.execute_unprepared(MIGRATION_LOCK_SQL).await?;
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
            Box::new(m20261219_000001_create_case_attachments::Migration),
            Box::new(m20261219_000002_add_rate_limits_and_audit_shards::Migration),
            Box::new(m20261219_000003_create_revoked_tokens::Migration),
            Box::new(m20261223_000001_create_notification_outbox::Migration),
            Box::new(m20261224_000001_add_user_token_version::Migration),
            Box::new(m20261224_000002_index_refund_reservations::Migration),
            Box::new(m20261225_000001_harden_financial_and_audit_constraints::Migration),
            Box::new(m20261225_000002_add_operational_query_indexes::Migration),
            Box::new(m20261225_000003_create_audit_verify_checkpoints::Migration),
            Box::new(m20261225_000004_add_user_mfa::Migration),
            Box::new(m20261226_000001_idempotency_lease_and_audit_action_index::Migration),
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn migrator_registers_all_migrations() {
        assert_eq!(Migrator::migrations().len(), 14);
    }
}
