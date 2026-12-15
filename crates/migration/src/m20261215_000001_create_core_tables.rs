//! Initial schema migration: 7 core tables, indexes, and append-only `audit_logs` trigger.

use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[allow(elided_lifetimes_in_paths)]
#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        create_users_table(manager).await?;
        create_orders_table(manager).await?;
        create_refund_cases_table(manager).await?;
        create_approval_tasks_table(manager).await?;
        create_refund_transactions_table(manager).await?;
        create_idempotency_keys_table(manager).await?;
        create_audit_logs_table(manager).await?;
        create_audit_immutability_trigger(manager).await?;
        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .get_connection()
            .execute_unprepared(
                "DROP TRIGGER IF EXISTS trg_audit_logs_immutable ON audit_logs;
                 DROP FUNCTION IF EXISTS prevent_audit_log_mutation();",
            )
            .await?;

        for table in [
            AuditLogs::Table.into_iden(),
            IdempotencyKeys::Table.into_iden(),
            RefundTransactions::Table.into_iden(),
            ApprovalTasks::Table.into_iden(),
            RefundCases::Table.into_iden(),
            Orders::Table.into_iden(),
            Users::Table.into_iden(),
        ] {
            manager
                .drop_table(Table::drop().table(table).if_exists().to_owned())
                .await?;
        }
        Ok(())
    }
}

async fn create_users_table(manager: &SchemaManager<'_>) -> Result<(), DbErr> {
    manager
        .create_table(
            Table::create()
                .table(Users::Table)
                .if_not_exists()
                .col(ColumnDef::new(Users::Id).uuid().not_null().primary_key())
                .col(
                    ColumnDef::new(Users::Email)
                        .string()
                        .not_null()
                        .unique_key(),
                )
                .col(ColumnDef::new(Users::PasswordHash).string().not_null())
                .col(ColumnDef::new(Users::Role).string().not_null())
                .col(
                    ColumnDef::new(Users::IsActive)
                        .boolean()
                        .not_null()
                        .default(true),
                )
                .col(
                    ColumnDef::new(Users::CreatedAt)
                        .timestamp_with_time_zone()
                        .not_null(),
                )
                .col(
                    ColumnDef::new(Users::UpdatedAt)
                        .timestamp_with_time_zone()
                        .not_null(),
                )
                .to_owned(),
        )
        .await
}

async fn create_orders_table(manager: &SchemaManager<'_>) -> Result<(), DbErr> {
    manager
        .create_table(
            Table::create()
                .table(Orders::Table)
                .if_not_exists()
                .col(ColumnDef::new(Orders::Id).uuid().not_null().primary_key())
                .col(
                    ColumnDef::new(Orders::OrderNo)
                        .string()
                        .not_null()
                        .unique_key(),
                )
                .col(ColumnDef::new(Orders::CustomerLineId).string().not_null())
                .col(ColumnDef::new(Orders::AmountMinor).big_integer().not_null())
                .col(ColumnDef::new(Orders::Currency).string().not_null())
                .col(ColumnDef::new(Orders::Status).string().not_null())
                .col(
                    ColumnDef::new(Orders::RefundedMinor)
                        .big_integer()
                        .not_null()
                        .default(0),
                )
                .col(
                    ColumnDef::new(Orders::ShippedAt)
                        .timestamp_with_time_zone()
                        .null(),
                )
                .col(
                    ColumnDef::new(Orders::CreatedAt)
                        .timestamp_with_time_zone()
                        .not_null(),
                )
                .col(
                    ColumnDef::new(Orders::UpdatedAt)
                        .timestamp_with_time_zone()
                        .not_null(),
                )
                .to_owned(),
        )
        .await?;

    manager
        .create_index(
            Index::create()
                .if_not_exists()
                .name("idx_orders_customer_line_id")
                .table(Orders::Table)
                .col(Orders::CustomerLineId)
                .to_owned(),
        )
        .await
}

async fn create_refund_cases_table(manager: &SchemaManager<'_>) -> Result<(), DbErr> {
    manager
        .create_table(
            Table::create()
                .table(RefundCases::Table)
                .if_not_exists()
                .col(
                    ColumnDef::new(RefundCases::Id)
                        .uuid()
                        .not_null()
                        .primary_key(),
                )
                .col(
                    ColumnDef::new(RefundCases::CaseNo)
                        .string()
                        .not_null()
                        .unique_key(),
                )
                .col(ColumnDef::new(RefundCases::OrderId).uuid().null())
                .col(
                    ColumnDef::new(RefundCases::WorkflowId)
                        .string()
                        .not_null()
                        .unique_key(),
                )
                .col(
                    ColumnDef::new(RefundCases::CustomerLineId)
                        .string()
                        .not_null(),
                )
                .col(
                    ColumnDef::new(RefundCases::RequestedMinor)
                        .big_integer()
                        .null(),
                )
                .col(ColumnDef::new(RefundCases::Currency).string().null())
                .col(ColumnDef::new(RefundCases::Reason).text().null())
                .col(ColumnDef::new(RefundCases::Status).string().not_null())
                .col(ColumnDef::new(RefundCases::RiskLevel).string().not_null())
                .col(ColumnDef::new(RefundCases::InitiatorUserId).uuid().null())
                .col(
                    ColumnDef::new(RefundCases::Version)
                        .integer()
                        .not_null()
                        .default(1),
                )
                .col(
                    ColumnDef::new(RefundCases::CreatedAt)
                        .timestamp_with_time_zone()
                        .not_null(),
                )
                .col(
                    ColumnDef::new(RefundCases::UpdatedAt)
                        .timestamp_with_time_zone()
                        .not_null(),
                )
                .foreign_key(
                    ForeignKey::create()
                        .name("fk_refund_cases_order_id")
                        .from(RefundCases::Table, RefundCases::OrderId)
                        .to(Orders::Table, Orders::Id)
                        .on_delete(ForeignKeyAction::Restrict)
                        .on_update(ForeignKeyAction::Cascade),
                )
                .to_owned(),
        )
        .await?;

    manager
        .create_index(
            Index::create()
                .if_not_exists()
                .name("idx_refund_cases_status_created_at")
                .table(RefundCases::Table)
                .col(RefundCases::Status)
                .col(RefundCases::CreatedAt)
                .to_owned(),
        )
        .await?;

    manager
        .create_index(
            Index::create()
                .if_not_exists()
                .name("idx_refund_cases_customer")
                .table(RefundCases::Table)
                .col(RefundCases::CustomerLineId)
                .col(RefundCases::CreatedAt)
                .to_owned(),
        )
        .await
}

async fn create_approval_tasks_table(manager: &SchemaManager<'_>) -> Result<(), DbErr> {
    manager
        .create_table(
            Table::create()
                .table(ApprovalTasks::Table)
                .if_not_exists()
                .col(
                    ColumnDef::new(ApprovalTasks::Id)
                        .uuid()
                        .not_null()
                        .primary_key(),
                )
                .col(ColumnDef::new(ApprovalTasks::CaseId).uuid().not_null())
                .col(
                    ColumnDef::new(ApprovalTasks::RequiredRole)
                        .string()
                        .not_null(),
                )
                .col(ColumnDef::new(ApprovalTasks::Status).string().not_null())
                .col(ColumnDef::new(ApprovalTasks::DecidedBy).uuid().null())
                .col(ColumnDef::new(ApprovalTasks::Decision).string().null())
                .col(ColumnDef::new(ApprovalTasks::DecisionNote).text().null())
                .col(
                    ColumnDef::new(ApprovalTasks::DecidedAt)
                        .timestamp_with_time_zone()
                        .null(),
                )
                .col(
                    ColumnDef::new(ApprovalTasks::SlaDueAt)
                        .timestamp_with_time_zone()
                        .not_null(),
                )
                .col(
                    ColumnDef::new(ApprovalTasks::CreatedAt)
                        .timestamp_with_time_zone()
                        .not_null(),
                )
                .foreign_key(
                    ForeignKey::create()
                        .name("fk_approval_tasks_case_id")
                        .from(ApprovalTasks::Table, ApprovalTasks::CaseId)
                        .to(RefundCases::Table, RefundCases::Id)
                        .on_delete(ForeignKeyAction::Cascade)
                        .on_update(ForeignKeyAction::Cascade),
                )
                .foreign_key(
                    ForeignKey::create()
                        .name("fk_approval_tasks_decided_by")
                        .from(ApprovalTasks::Table, ApprovalTasks::DecidedBy)
                        .to(Users::Table, Users::Id)
                        .on_delete(ForeignKeyAction::Restrict)
                        .on_update(ForeignKeyAction::Cascade),
                )
                .to_owned(),
        )
        .await?;

    manager
        .create_index(
            Index::create()
                .if_not_exists()
                .name("idx_approval_tasks_status_sla")
                .table(ApprovalTasks::Table)
                .col(ApprovalTasks::Status)
                .col(ApprovalTasks::SlaDueAt)
                .to_owned(),
        )
        .await?;

    manager
        .create_index(
            Index::create()
                .if_not_exists()
                .name("idx_approval_tasks_case_id")
                .table(ApprovalTasks::Table)
                .col(ApprovalTasks::CaseId)
                .to_owned(),
        )
        .await
}

async fn create_refund_transactions_table(manager: &SchemaManager<'_>) -> Result<(), DbErr> {
    manager
        .create_table(
            Table::create()
                .table(RefundTransactions::Table)
                .if_not_exists()
                .col(
                    ColumnDef::new(RefundTransactions::Id)
                        .uuid()
                        .not_null()
                        .primary_key(),
                )
                .col(ColumnDef::new(RefundTransactions::CaseId).uuid().not_null())
                .col(
                    ColumnDef::new(RefundTransactions::ProviderIdempotencyKey)
                        .string()
                        .not_null()
                        .unique_key(),
                )
                .col(
                    ColumnDef::new(RefundTransactions::AmountMinor)
                        .big_integer()
                        .not_null(),
                )
                .col(
                    ColumnDef::new(RefundTransactions::Currency)
                        .string()
                        .not_null(),
                )
                .col(
                    ColumnDef::new(RefundTransactions::Status)
                        .string()
                        .not_null(),
                )
                .col(
                    ColumnDef::new(RefundTransactions::ProviderTxId)
                        .string()
                        .null(),
                )
                .col(
                    ColumnDef::new(RefundTransactions::FailureReason)
                        .text()
                        .null(),
                )
                .col(
                    ColumnDef::new(RefundTransactions::AttemptCount)
                        .integer()
                        .not_null()
                        .default(1),
                )
                .col(
                    ColumnDef::new(RefundTransactions::LastReconciledAt)
                        .timestamp_with_time_zone()
                        .null(),
                )
                .col(
                    ColumnDef::new(RefundTransactions::CreatedAt)
                        .timestamp_with_time_zone()
                        .not_null(),
                )
                .col(
                    ColumnDef::new(RefundTransactions::UpdatedAt)
                        .timestamp_with_time_zone()
                        .not_null(),
                )
                .foreign_key(
                    ForeignKey::create()
                        .name("fk_refund_transactions_case_id")
                        .from(RefundTransactions::Table, RefundTransactions::CaseId)
                        .to(RefundCases::Table, RefundCases::Id)
                        .on_delete(ForeignKeyAction::Restrict)
                        .on_update(ForeignKeyAction::Cascade),
                )
                .to_owned(),
        )
        .await?;

    manager
        .create_index(
            Index::create()
                .if_not_exists()
                .name("idx_refund_tx_status_reconciled")
                .table(RefundTransactions::Table)
                .col(RefundTransactions::Status)
                .col(RefundTransactions::LastReconciledAt)
                .to_owned(),
        )
        .await
}

async fn create_idempotency_keys_table(manager: &SchemaManager<'_>) -> Result<(), DbErr> {
    manager
        .create_table(
            Table::create()
                .table(IdempotencyKeys::Table)
                .if_not_exists()
                .col(ColumnDef::new(IdempotencyKeys::Scope).string().not_null())
                .col(
                    ColumnDef::new(IdempotencyKeys::IdempotencyKey)
                        .string()
                        .not_null(),
                )
                .col(
                    ColumnDef::new(IdempotencyKeys::RequestHash)
                        .string()
                        .not_null(),
                )
                .col(ColumnDef::new(IdempotencyKeys::Status).string().not_null())
                .col(
                    ColumnDef::new(IdempotencyKeys::ResponseStatus)
                        .small_integer()
                        .null(),
                )
                .col(
                    ColumnDef::new(IdempotencyKeys::ResponseBody)
                        .json_binary()
                        .null(),
                )
                .col(
                    ColumnDef::new(IdempotencyKeys::ExpiresAt)
                        .timestamp_with_time_zone()
                        .not_null(),
                )
                .primary_key(
                    Index::create()
                        .col(IdempotencyKeys::Scope)
                        .col(IdempotencyKeys::IdempotencyKey),
                )
                .to_owned(),
        )
        .await?;

    manager
        .create_index(
            Index::create()
                .if_not_exists()
                .name("idx_idempotency_expires_at")
                .table(IdempotencyKeys::Table)
                .col(IdempotencyKeys::ExpiresAt)
                .to_owned(),
        )
        .await
}

async fn create_audit_logs_table(manager: &SchemaManager<'_>) -> Result<(), DbErr> {
    manager
        .create_table(
            Table::create()
                .table(AuditLogs::Table)
                .if_not_exists()
                .col(
                    ColumnDef::new(AuditLogs::Id)
                        .big_integer()
                        .not_null()
                        .auto_increment()
                        .primary_key(),
                )
                .col(ColumnDef::new(AuditLogs::TraceId).string().not_null())
                .col(ColumnDef::new(AuditLogs::WorkflowId).string().null())
                .col(ColumnDef::new(AuditLogs::EntityType).string().not_null())
                .col(ColumnDef::new(AuditLogs::EntityId).string().not_null())
                .col(ColumnDef::new(AuditLogs::ActorType).string().not_null())
                .col(ColumnDef::new(AuditLogs::ActorId).string().not_null())
                .col(ColumnDef::new(AuditLogs::Action).string().not_null())
                .col(
                    ColumnDef::new(AuditLogs::PayloadJson)
                        .json_binary()
                        .not_null(),
                )
                .col(ColumnDef::new(AuditLogs::PrevHash).string().not_null())
                .col(ColumnDef::new(AuditLogs::EntryHash).string().not_null())
                .col(
                    ColumnDef::new(AuditLogs::CreatedAt)
                        .timestamp_with_time_zone()
                        .not_null(),
                )
                .to_owned(),
        )
        .await?;

    manager
        .create_index(
            Index::create()
                .if_not_exists()
                .name("idx_audit_logs_entity_created")
                .table(AuditLogs::Table)
                .col(AuditLogs::EntityType)
                .col(AuditLogs::EntityId)
                .col(AuditLogs::CreatedAt)
                .to_owned(),
        )
        .await?;

    manager
        .create_index(
            Index::create()
                .if_not_exists()
                .name("idx_audit_logs_trace_id")
                .table(AuditLogs::Table)
                .col(AuditLogs::TraceId)
                .to_owned(),
        )
        .await
}

async fn create_audit_immutability_trigger(manager: &SchemaManager<'_>) -> Result<(), DbErr> {
    manager
        .get_connection()
        .execute_unprepared(
            "CREATE OR REPLACE FUNCTION prevent_audit_log_mutation()
             RETURNS TRIGGER AS $$
             BEGIN
                 RAISE EXCEPTION 'audit_logs is append-only and cannot be modified or deleted';
             END;
             $$ LANGUAGE plpgsql;

             DROP TRIGGER IF EXISTS trg_audit_logs_immutable ON audit_logs;
             CREATE TRIGGER trg_audit_logs_immutable
             BEFORE UPDATE OR DELETE ON audit_logs
             FOR EACH ROW
             EXECUTE FUNCTION prevent_audit_log_mutation();",
        )
        .await?;
    Ok(())
}

#[derive(DeriveIden)]
enum Users {
    Table,
    Id,
    Email,
    PasswordHash,
    Role,
    IsActive,
    CreatedAt,
    UpdatedAt,
}

#[derive(DeriveIden)]
enum Orders {
    Table,
    Id,
    OrderNo,
    CustomerLineId,
    AmountMinor,
    Currency,
    Status,
    RefundedMinor,
    ShippedAt,
    CreatedAt,
    UpdatedAt,
}

#[derive(DeriveIden)]
enum RefundCases {
    Table,
    Id,
    CaseNo,
    OrderId,
    WorkflowId,
    CustomerLineId,
    RequestedMinor,
    Currency,
    Reason,
    Status,
    RiskLevel,
    InitiatorUserId,
    Version,
    CreatedAt,
    UpdatedAt,
}

#[derive(DeriveIden)]
enum ApprovalTasks {
    Table,
    Id,
    CaseId,
    RequiredRole,
    Status,
    DecidedBy,
    Decision,
    DecisionNote,
    DecidedAt,
    SlaDueAt,
    CreatedAt,
}

#[derive(DeriveIden)]
enum RefundTransactions {
    Table,
    Id,
    CaseId,
    ProviderIdempotencyKey,
    AmountMinor,
    Currency,
    Status,
    ProviderTxId,
    FailureReason,
    AttemptCount,
    LastReconciledAt,
    CreatedAt,
    UpdatedAt,
}

#[derive(DeriveIden)]
enum IdempotencyKeys {
    Table,
    Scope,
    IdempotencyKey,
    RequestHash,
    Status,
    ResponseStatus,
    ResponseBody,
    ExpiresAt,
}

#[derive(DeriveIden)]
enum AuditLogs {
    Table,
    Id,
    TraceId,
    WorkflowId,
    EntityType,
    EntityId,
    ActorType,
    ActorId,
    Action,
    PayloadJson,
    PrevHash,
    EntryHash,
    CreatedAt,
}
