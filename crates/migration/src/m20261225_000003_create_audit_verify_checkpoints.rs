//! Creates `audit_verify_checkpoints` so `AuditChainMonitor` resumes verification across restarts.

use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

const UP_SQL: &str = "\
CREATE TABLE IF NOT EXISTS audit_verify_checkpoints (
    shard_id SMALLINT PRIMARY KEY CHECK (shard_id >= 0 AND shard_id < 64),
    last_verified_id BIGINT NOT NULL CHECK (last_verified_id >= 0),
    last_verified_hash VARCHAR(64) NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);";

const DOWN_SQL: &str = "DROP TABLE IF EXISTS audit_verify_checkpoints;";

#[allow(elided_lifetimes_in_paths)]
#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager.get_connection().execute_unprepared(UP_SQL).await?;
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .get_connection()
            .execute_unprepared(DOWN_SQL)
            .await?;
        Ok(())
    }
}
