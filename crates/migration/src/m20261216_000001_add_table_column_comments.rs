//! Adds PostgreSQL `COMMENT ON TABLE` and `COMMENT ON COLUMN` metadata for all core tables.

use std::fmt::Write as _;

use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

type ColumnComment = (&'static str, &'static str);
type TableComments = (&'static str, &'static str, &'static [ColumnComment]);

const TABLE_COMMENTS: &[TableComments] = &[
    (
        "users",
        "Internal operators, approvers, and administrators",
        &[
            ("id", "Primary UUID identifier"),
            ("email", "Unique login email address"),
            ("password_hash", "Argon2id password hash"),
            (
                "role",
                "Authorization role (CUSTOMER_SUPPORT|REFUND_REVIEWER|FINANCE_APPROVER|AUDITOR|ADMIN|SERVICE_ACCOUNT)",
            ),
            ("is_active", "Whether the account is enabled for login"),
            ("created_at", "Record creation timestamp (UTC)"),
            ("updated_at", "Last update timestamp (UTC)"),
        ],
    ),
    (
        "orders",
        "Customer purchase orders eligible for refund evaluation",
        &[
            ("id", "Primary UUID identifier"),
            ("order_no", "Unique external order number"),
            ("customer_line_id", "Customer LINE user ID"),
            ("amount_minor", "Total order amount in minor currency units"),
            ("currency", "ISO 4217 currency code"),
            ("status", "Order lifecycle status"),
            (
                "refunded_minor",
                "Cumulative refunded amount in minor currency units",
            ),
            ("shipped_at", "Timestamp when the order was shipped (UTC)"),
            ("created_at", "Record creation timestamp (UTC)"),
            ("updated_at", "Last update timestamp (UTC)"),
        ],
    ),
    (
        "refund_cases",
        "Refund request cases tracked across workflow execution",
        &[
            ("id", "Primary UUID identifier"),
            ("case_no", "Unique human-readable refund case number"),
            ("order_id", "Referenced order UUID, if linked"),
            ("workflow_id", "Associated workflow execution ID"),
            ("customer_line_id", "Requesting customer LINE user ID"),
            (
                "requested_minor",
                "Requested refund amount in minor currency units",
            ),
            (
                "currency",
                "ISO 4217 currency code for the requested refund",
            ),
            ("reason", "Customer-provided refund reason"),
            ("status", "Current refund case state"),
            (
                "risk_level",
                "Evaluated risk level (LOW|MEDIUM|HIGH|CRITICAL)",
            ),
            (
                "initiator_user_id",
                "Internal user who initiated the case, if any",
            ),
            ("version", "Optimistic locking version counter"),
            ("created_at", "Record creation timestamp (UTC)"),
            ("updated_at", "Last update timestamp (UTC)"),
        ],
    ),
    (
        "approval_tasks",
        "Human approval tasks required for high-risk or manual-review refund cases",
        &[
            ("id", "Primary UUID identifier"),
            ("case_id", "Referenced refund_cases.id"),
            (
                "required_role",
                "Minimum user role required to decide this task",
            ),
            (
                "status",
                "Approval task status (PENDING|APPROVED|REJECTED|INFO_REQUESTED|ESCALATED)",
            ),
            (
                "decided_by",
                "User ID of the approver who made the decision",
            ),
            ("decision", "Recorded approval decision"),
            (
                "decision_note",
                "Optional rationale or note from the approver",
            ),
            (
                "decided_at",
                "Timestamp when the decision was recorded (UTC)",
            ),
            (
                "sla_due_at",
                "SLA deadline for completing the approval (UTC)",
            ),
            ("created_at", "Record creation timestamp (UTC)"),
        ],
    ),
    (
        "refund_transactions",
        "Payment provider refund execution attempts and reconciliation state",
        &[
            ("id", "Primary UUID identifier"),
            ("case_id", "Referenced refund_cases.id"),
            (
                "provider_idempotency_key",
                "Unique idempotency key sent to the payment provider",
            ),
            (
                "amount_minor",
                "Refund transaction amount in minor currency units",
            ),
            ("currency", "ISO 4217 currency code"),
            ("status", "Transaction execution status"),
            (
                "provider_tx_id",
                "External transaction ID returned by the payment provider",
            ),
            (
                "failure_reason",
                "Failure details when the provider rejects or errors",
            ),
            ("attempt_count", "Number of execution attempts made"),
            (
                "last_reconciled_at",
                "Timestamp of the most recent reconciliation check (UTC)",
            ),
            ("created_at", "Record creation timestamp (UTC)"),
            ("updated_at", "Last update timestamp (UTC)"),
        ],
    ),
    (
        "idempotency_keys",
        "HTTP and webhook idempotency cache for safe request retries",
        &[
            ("scope", "Logical namespace for the idempotency key"),
            (
                "idempotency_key",
                "Client-supplied or derived idempotency key",
            ),
            (
                "request_hash",
                "SHA-256 hash of the canonical request payload",
            ),
            ("status", "Processing status (IN_PROGRESS|COMPLETED)"),
            ("response_status", "Cached HTTP status code"),
            ("response_body", "Cached JSON response payload"),
            (
                "expires_at",
                "Expiration timestamp after which the key may be purged (UTC)",
            ),
        ],
    ),
    (
        "audit_logs",
        "Append-only hash-chained audit trail for domain and workflow events",
        &[
            ("id", "Monotonic bigserial primary key"),
            ("trace_id", "Distributed trace identifier"),
            (
                "workflow_id",
                "Associated workflow execution ID, if applicable",
            ),
            (
                "entity_type",
                "Target entity kind (e.g. refund_case, approval_task)",
            ),
            ("entity_id", "Target entity identifier"),
            (
                "actor_type",
                "Actor category (CUSTOMER|LLM_AGENT|WORKFLOW|SYSTEM|HUMAN)",
            ),
            ("actor_id", "Identifier of the actor performing the action"),
            ("action", "Audited action name"),
            ("payload_json", "Structured event payload in JSONB format"),
            ("prev_hash", "SHA-256 hash of the preceding audit log entry"),
            (
                "entry_hash",
                "SHA-256 hash of this entry chained with prev_hash",
            ),
            ("created_at", "Event creation timestamp (UTC)"),
        ],
    ),
];

fn escape_sql_literal(input: &str) -> String {
    input.replace('\'', "''")
}

fn build_comments_sql(apply: bool) -> String {
    let mut sql = String::new();
    for (table, table_comment, columns) in TABLE_COMMENTS {
        if apply {
            let escaped = escape_sql_literal(table_comment);
            let _ = writeln!(sql, "COMMENT ON TABLE {table} IS '{escaped}';");
        } else {
            let _ = writeln!(sql, "COMMENT ON TABLE {table} IS NULL;");
        }

        for (column, col_comment) in *columns {
            if apply {
                let escaped = escape_sql_literal(col_comment);
                let _ = writeln!(sql, "COMMENT ON COLUMN {table}.{column} IS '{escaped}';");
            } else {
                let _ = writeln!(sql, "COMMENT ON COLUMN {table}.{column} IS NULL;");
            }
        }
    }
    sql
}

#[async_trait::async_trait]
#[allow(elided_lifetimes_in_paths)]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .get_connection()
            .execute_unprepared(&build_comments_sql(true))
            .await?;
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .get_connection()
            .execute_unprepared(&build_comments_sql(false))
            .await?;
        Ok(())
    }
}
