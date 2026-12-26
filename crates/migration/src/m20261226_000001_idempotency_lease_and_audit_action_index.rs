//! Adds per-lease fencing token to `idempotency_keys` and `(action, id DESC)` index on `audit_logs`.

use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

const UP_SQL: &str = "\
ALTER TABLE idempotency_keys
    ADD COLUMN IF NOT EXISTS lease_token UUID;

COMMENT ON COLUMN idempotency_keys.lease_token
    IS 'Per-acquisition fencing token preventing stale timed-out workers from releasing or overwriting a newer lease';

CREATE INDEX IF NOT EXISTS idx_audit_logs_action_id
    ON audit_logs (action, id DESC);";

const DOWN_SQL: &str = "\
DROP INDEX IF EXISTS idx_audit_logs_action_id;
ALTER TABLE idempotency_keys DROP COLUMN IF EXISTS lease_token;";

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
