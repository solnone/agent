//! Relaxes unique constraint on `refund_cases.workflow_id` so sequential workflow runs can persist distinct historical cases.

use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[async_trait::async_trait]
#[allow(elided_lifetimes_in_paths)]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .get_connection()
            .execute_unprepared(
                "ALTER TABLE refund_cases DROP CONSTRAINT IF EXISTS refund_cases_workflow_id_key;",
            )
            .await?;

        manager
            .get_connection()
            .execute_unprepared(
                "CREATE INDEX IF NOT EXISTS idx_refund_cases_workflow_id ON refund_cases (workflow_id, created_at DESC);",
            )
            .await?;

        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .get_connection()
            .execute_unprepared("DROP INDEX IF EXISTS idx_refund_cases_workflow_id;")
            .await?;

        manager
            .get_connection()
            .execute_unprepared(
                "ALTER TABLE refund_cases ADD CONSTRAINT refund_cases_workflow_id_key UNIQUE (workflow_id);",
            )
            .await?;

        Ok(())
    }
}
