//! Indexes the order-to-transaction lookup used during refund reservation.

use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[allow(elided_lifetimes_in_paths)]
#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .get_connection()
            .execute_unprepared(
                "CREATE INDEX IF NOT EXISTS idx_refund_cases_order_id ON refund_cases (order_id); \
                 CREATE INDEX IF NOT EXISTS idx_refund_tx_case_status ON refund_transactions (case_id, status);",
            )
            .await?;
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .get_connection()
            .execute_unprepared(
                "DROP INDEX IF EXISTS idx_refund_tx_case_status; DROP INDEX IF EXISTS idx_refund_cases_order_id;",
            )
            .await?;
        Ok(())
    }
}
