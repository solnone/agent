//! `orders` table entity.

use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(
    table_name = "orders",
    comment = "Customer purchase orders eligible for refund evaluation"
)]
pub struct Model {
    #[sea_orm(
        primary_key,
        auto_increment = false,
        comment = "Primary UUID identifier"
    )]
    pub id: Uuid,
    #[sea_orm(unique, comment = "Unique external order number")]
    pub order_no: String,
    #[sea_orm(comment = "Customer LINE user ID")]
    pub customer_line_id: String,
    #[sea_orm(comment = "Total order amount in minor currency units")]
    pub amount_minor: i64,
    #[sea_orm(comment = "ISO 4217 currency code")]
    pub currency: String,
    #[sea_orm(comment = "Order lifecycle status")]
    pub status: String,
    #[sea_orm(comment = "Cumulative refunded amount in minor currency units")]
    pub refunded_minor: i64,
    #[sea_orm(comment = "Timestamp when the order was shipped (UTC)")]
    pub shipped_at: Option<DateTimeWithTimeZone>,
    #[sea_orm(comment = "Record creation timestamp (UTC)")]
    pub created_at: DateTimeWithTimeZone,
    #[sea_orm(comment = "Last update timestamp (UTC)")]
    pub updated_at: DateTimeWithTimeZone,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
