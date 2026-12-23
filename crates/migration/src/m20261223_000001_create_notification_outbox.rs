//! Adds `notification_outbox` table for durable transactional customer notifications.

use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[allow(elided_lifetimes_in_paths)]
#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        Box::pin(create_table(manager)).await?;
        create_indexes(manager).await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_table(
                Table::drop()
                    .table(NotificationOutbox::Table)
                    .if_exists()
                    .to_owned(),
            )
            .await
    }
}

#[derive(DeriveIden)]
enum NotificationOutbox {
    Table,
    Id,
    DedupeKey,
    CaseId,
    WorkflowId,
    TraceId,
    Channel,
    EventKind,
    RecipientId,
    Message,
    Status,
    AttemptCount,
    MaxAttempts,
    NextAttemptAt,
    LockedUntil,
    LockedBy,
    LastError,
    DeliveredVia,
    SentAt,
    CreatedAt,
    UpdatedAt,
}

#[derive(DeriveIden)]
enum RefundCases {
    Table,
    Id,
}

#[allow(clippy::too_many_lines)]
async fn create_table(manager: &SchemaManager<'_>) -> Result<(), DbErr> {
    manager
        .create_table(
            Table::create()
                .table(NotificationOutbox::Table)
                .if_not_exists()
                .col(
                    ColumnDef::new(NotificationOutbox::Id)
                        .uuid()
                        .not_null()
                        .primary_key(),
                )
                .col(
                    ColumnDef::new(NotificationOutbox::DedupeKey)
                        .string_len(255)
                        .not_null()
                        .unique_key(),
                )
                .col(ColumnDef::new(NotificationOutbox::CaseId).uuid().null())
                .col(
                    ColumnDef::new(NotificationOutbox::WorkflowId)
                        .string_len(255)
                        .null(),
                )
                .col(
                    ColumnDef::new(NotificationOutbox::TraceId)
                        .string_len(128)
                        .not_null(),
                )
                .col(
                    ColumnDef::new(NotificationOutbox::Channel)
                        .string_len(32)
                        .not_null(),
                )
                .col(
                    ColumnDef::new(NotificationOutbox::EventKind)
                        .string_len(64)
                        .not_null(),
                )
                .col(
                    ColumnDef::new(NotificationOutbox::RecipientId)
                        .string_len(128)
                        .not_null(),
                )
                .col(
                    ColumnDef::new(NotificationOutbox::Message)
                        .text()
                        .not_null(),
                )
                .col(
                    ColumnDef::new(NotificationOutbox::Status)
                        .string_len(32)
                        .not_null(),
                )
                .col(
                    ColumnDef::new(NotificationOutbox::AttemptCount)
                        .integer()
                        .not_null()
                        .default(0),
                )
                .col(
                    ColumnDef::new(NotificationOutbox::MaxAttempts)
                        .integer()
                        .not_null()
                        .default(10),
                )
                .col(
                    ColumnDef::new(NotificationOutbox::NextAttemptAt)
                        .timestamp_with_time_zone()
                        .not_null(),
                )
                .col(
                    ColumnDef::new(NotificationOutbox::LockedUntil)
                        .timestamp_with_time_zone()
                        .null(),
                )
                .col(
                    ColumnDef::new(NotificationOutbox::LockedBy)
                        .string_len(128)
                        .null(),
                )
                .col(ColumnDef::new(NotificationOutbox::LastError).text().null())
                .col(
                    ColumnDef::new(NotificationOutbox::DeliveredVia)
                        .string_len(32)
                        .null(),
                )
                .col(
                    ColumnDef::new(NotificationOutbox::SentAt)
                        .timestamp_with_time_zone()
                        .null(),
                )
                .col(
                    ColumnDef::new(NotificationOutbox::CreatedAt)
                        .timestamp_with_time_zone()
                        .not_null(),
                )
                .col(
                    ColumnDef::new(NotificationOutbox::UpdatedAt)
                        .timestamp_with_time_zone()
                        .not_null(),
                )
                .foreign_key(
                    ForeignKey::create()
                        .name("fk_notification_outbox_case_id")
                        .from(NotificationOutbox::Table, NotificationOutbox::CaseId)
                        .to(RefundCases::Table, RefundCases::Id)
                        .on_delete(ForeignKeyAction::SetNull),
                )
                .to_owned(),
        )
        .await
}

async fn create_indexes(manager: &SchemaManager<'_>) -> Result<(), DbErr> {
    manager
        .create_index(
            Index::create()
                .name("idx_notification_outbox_due")
                .table(NotificationOutbox::Table)
                .col(NotificationOutbox::Status)
                .col(NotificationOutbox::NextAttemptAt)
                .if_not_exists()
                .to_owned(),
        )
        .await?;

    manager
        .create_index(
            Index::create()
                .name("idx_notification_outbox_locked")
                .table(NotificationOutbox::Table)
                .col(NotificationOutbox::Status)
                .col(NotificationOutbox::LockedUntil)
                .if_not_exists()
                .to_owned(),
        )
        .await?;

    manager
        .create_index(
            Index::create()
                .name("idx_notification_outbox_case_created")
                .table(NotificationOutbox::Table)
                .col(NotificationOutbox::CaseId)
                .col(NotificationOutbox::CreatedAt)
                .if_not_exists()
                .to_owned(),
        )
        .await?;

    manager
        .create_index(
            Index::create()
                .name("idx_notification_outbox_created")
                .table(NotificationOutbox::Table)
                .col(NotificationOutbox::CreatedAt)
                .if_not_exists()
                .to_owned(),
        )
        .await?;

    Ok(())
}
