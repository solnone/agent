//! `refund_cases` table entity.

use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(
    table_name = "refund_cases",
    comment = "Refund request cases tracked across workflow execution"
)]
pub struct Model {
    #[sea_orm(
        primary_key,
        auto_increment = false,
        comment = "Primary UUID identifier"
    )]
    pub id: Uuid,
    #[sea_orm(unique, comment = "Unique human-readable refund case number")]
    pub case_no: String,
    #[sea_orm(comment = "Referenced order UUID, if linked")]
    pub order_id: Option<Uuid>,
    #[sea_orm(comment = "Associated workflow execution ID")]
    pub workflow_id: String,
    #[sea_orm(comment = "Requesting customer LINE user ID")]
    pub customer_line_id: String,
    #[sea_orm(comment = "Requested refund amount in minor currency units")]
    pub requested_minor: Option<i64>,
    #[sea_orm(comment = "ISO 4217 currency code for the requested refund")]
    pub currency: Option<String>,
    #[sea_orm(
        column_type = "Text",
        nullable,
        comment = "Customer-provided refund reason"
    )]
    pub reason: Option<String>,
    #[sea_orm(comment = "Current refund case state")]
    pub status: String,
    #[sea_orm(comment = "Evaluated risk level (e.g. low, medium, high)")]
    pub risk_level: String,
    #[sea_orm(comment = "Internal user who initiated the case, if any")]
    pub initiator_user_id: Option<Uuid>,
    #[sea_orm(comment = "Optimistic locking version counter")]
    pub version: i32,
    #[sea_orm(comment = "Record creation timestamp (UTC)")]
    pub created_at: DateTimeWithTimeZone,
    #[sea_orm(comment = "Last update timestamp (UTC)")]
    pub updated_at: DateTimeWithTimeZone,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
