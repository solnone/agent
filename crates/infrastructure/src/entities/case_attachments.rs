//! `case_attachments` table entity.

use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(
    table_name = "case_attachments",
    comment = "Customer-uploaded image evidence attachments linked to workflows and refund cases"
)]
pub struct Model {
    #[sea_orm(
        primary_key,
        auto_increment = false,
        comment = "Primary UUID identifier"
    )]
    pub id: Uuid,
    #[sea_orm(comment = "Linked refund case UUID, if created")]
    pub case_id: Option<Uuid>,
    #[sea_orm(comment = "Associated Temporal workflow execution ID")]
    pub workflow_id: String,
    #[sea_orm(comment = "Uploading customer LINE user ID")]
    pub customer_line_id: String,
    #[sea_orm(unique, comment = "LINE message ID (deduplication key)")]
    pub line_message_id: String,
    #[sea_orm(comment = "Validated canonical image MIME type")]
    pub content_type: String,
    #[sea_orm(comment = "Attachment payload size in bytes")]
    pub size_bytes: i64,
    #[sea_orm(comment = "Lowercase hex SHA-256 digest of attachment bytes")]
    pub sha256: String,
    #[sea_orm(unique, comment = "Relative object storage key")]
    pub storage_key: String,
    #[sea_orm(comment = "Record creation timestamp (UTC)")]
    pub created_at: DateTimeWithTimeZone,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
