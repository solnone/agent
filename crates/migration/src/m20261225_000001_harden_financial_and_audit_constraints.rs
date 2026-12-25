//! Hardens financial `CHECK` constraints, partial unique guards, audit `TRUNCATE`
//! protection, and foreign-key integrity across core tables.

use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

const UP_SQL: &str = "\
ALTER TABLE orders DROP CONSTRAINT IF EXISTS chk_orders_amounts_valid;
ALTER TABLE orders ADD CONSTRAINT chk_orders_amounts_valid
    CHECK (amount_minor >= 0 AND refunded_minor >= 0 AND refunded_minor <= amount_minor);

ALTER TABLE refund_cases DROP CONSTRAINT IF EXISTS chk_refund_cases_amount_valid;
ALTER TABLE refund_cases ADD CONSTRAINT chk_refund_cases_amount_valid
    CHECK (
        (requested_minor IS NULL AND currency IS NULL)
        OR (requested_minor IS NOT NULL AND requested_minor > 0 AND currency IS NOT NULL)
    );

ALTER TABLE refund_cases DROP CONSTRAINT IF EXISTS chk_refund_cases_version_positive;
ALTER TABLE refund_cases ADD CONSTRAINT chk_refund_cases_version_positive
    CHECK (version >= 1);

ALTER TABLE refund_transactions DROP CONSTRAINT IF EXISTS chk_refund_tx_amounts_valid;
ALTER TABLE refund_transactions ADD CONSTRAINT chk_refund_tx_amounts_valid
    CHECK (amount_minor > 0 AND attempt_count >= 1);

CREATE UNIQUE INDEX IF NOT EXISTS uq_approval_tasks_one_open_per_case
    ON approval_tasks (case_id)
    WHERE status IN ('PENDING', 'ESCALATED');

CREATE UNIQUE INDEX IF NOT EXISTS uq_refund_tx_one_active_or_succeeded_per_case
    ON refund_transactions (case_id)
    WHERE status IN ('PENDING', 'UNKNOWN_TIMEOUT', 'SUCCEEDED');

DROP TRIGGER IF EXISTS trg_audit_logs_no_truncate ON audit_logs;
CREATE TRIGGER trg_audit_logs_no_truncate
    BEFORE TRUNCATE ON audit_logs
    FOR EACH STATEMENT
    EXECUTE FUNCTION prevent_audit_log_mutation();

ALTER TABLE approval_tasks DROP CONSTRAINT IF EXISTS fk_approval_tasks_case_id;
ALTER TABLE approval_tasks ADD CONSTRAINT fk_approval_tasks_case_id
    FOREIGN KEY (case_id) REFERENCES refund_cases (id)
    ON DELETE RESTRICT ON UPDATE CASCADE;

ALTER TABLE refund_cases DROP CONSTRAINT IF EXISTS fk_refund_cases_initiator_user_id;
ALTER TABLE refund_cases ADD CONSTRAINT fk_refund_cases_initiator_user_id
    FOREIGN KEY (initiator_user_id) REFERENCES users (id)
    ON DELETE SET NULL ON UPDATE CASCADE;";

const DOWN_SQL: &str = "\
ALTER TABLE refund_cases DROP CONSTRAINT IF EXISTS fk_refund_cases_initiator_user_id;

ALTER TABLE approval_tasks DROP CONSTRAINT IF EXISTS fk_approval_tasks_case_id;
ALTER TABLE approval_tasks ADD CONSTRAINT fk_approval_tasks_case_id
    FOREIGN KEY (case_id) REFERENCES refund_cases (id)
    ON DELETE CASCADE ON UPDATE CASCADE;

DROP TRIGGER IF EXISTS trg_audit_logs_no_truncate ON audit_logs;

DROP INDEX IF EXISTS uq_refund_tx_one_active_or_succeeded_per_case;
DROP INDEX IF EXISTS uq_approval_tasks_one_open_per_case;

ALTER TABLE refund_transactions DROP CONSTRAINT IF EXISTS chk_refund_tx_amounts_valid;
ALTER TABLE refund_cases DROP CONSTRAINT IF EXISTS chk_refund_cases_version_positive;
ALTER TABLE refund_cases DROP CONSTRAINT IF EXISTS chk_refund_cases_amount_valid;
ALTER TABLE orders DROP CONSTRAINT IF EXISTS chk_orders_amounts_valid;";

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
