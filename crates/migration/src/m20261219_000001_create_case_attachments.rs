//! Adds `case_attachments` table for LINE image evidence linked to workflows and refund cases.

use sea_orm_migration::prelude::*;

#[derive(DeriveMigrationName)]
pub struct Migration;

#[allow(elided_lifetimes_in_paths)]
#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .create_table(
                Table::create()
                    .table(CaseAttachments::Table)
                    .if_not_exists()
                    .col(
                        ColumnDef::new(CaseAttachments::Id)
                            .uuid()
                            .not_null()
                            .primary_key(),
                    )
                    .col(ColumnDef::new(CaseAttachments::CaseId).uuid().null())
                    .col(
                        ColumnDef::new(CaseAttachments::WorkflowId)
                            .string()
                            .not_null(),
                    )
                    .col(
                        ColumnDef::new(CaseAttachments::CustomerLineId)
                            .string()
                            .not_null(),
                    )
                    .col(
                        ColumnDef::new(CaseAttachments::LineMessageId)
                            .string()
                            .not_null()
                            .unique_key(),
                    )
                    .col(
                        ColumnDef::new(CaseAttachments::ContentType)
                            .string()
                            .not_null(),
                    )
                    .col(
                        ColumnDef::new(CaseAttachments::SizeBytes)
                            .big_integer()
                            .not_null(),
                    )
                    .col(ColumnDef::new(CaseAttachments::Sha256).string().not_null())
                    .col(
                        ColumnDef::new(CaseAttachments::StorageKey)
                            .string()
                            .not_null()
                            .unique_key(),
                    )
                    .col(
                        ColumnDef::new(CaseAttachments::CreatedAt)
                            .timestamp_with_time_zone()
                            .not_null(),
                    )
                    .foreign_key(
                        ForeignKey::create()
                            .name("fk_case_attachments_case_id")
                            .from(CaseAttachments::Table, CaseAttachments::CaseId)
                            .to(RefundCases::Table, RefundCases::Id)
                            .on_delete(ForeignKeyAction::SetNull),
                    )
                    .to_owned(),
            )
            .await?;

        manager
            .create_index(
                Index::create()
                    .name("idx_case_attachments_case_created")
                    .table(CaseAttachments::Table)
                    .col(CaseAttachments::CaseId)
                    .col(CaseAttachments::CreatedAt)
                    .if_not_exists()
                    .to_owned(),
            )
            .await?;

        manager
            .create_index(
                Index::create()
                    .name("idx_case_attachments_workflow_created")
                    .table(CaseAttachments::Table)
                    .col(CaseAttachments::WorkflowId)
                    .col(CaseAttachments::CreatedAt)
                    .if_not_exists()
                    .to_owned(),
            )
            .await?;

        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .drop_table(
                Table::drop()
                    .table(CaseAttachments::Table)
                    .if_exists()
                    .to_owned(),
            )
            .await
    }
}

#[derive(DeriveIden)]
enum CaseAttachments {
    Table,
    Id,
    CaseId,
    WorkflowId,
    CustomerLineId,
    LineMessageId,
    ContentType,
    SizeBytes,
    Sha256,
    StorageKey,
    CreatedAt,
}

#[derive(DeriveIden)]
enum RefundCases {
    Table,
    Id,
}
