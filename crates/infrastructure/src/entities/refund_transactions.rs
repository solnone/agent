//! `refund_transactions` table entity.

use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(
    table_name = "refund_transactions",
    comment = "Payment provider refund execution attempts and reconciliation state"
)]
pub struct Model {
    #[sea_orm(
        primary_key,
        auto_increment = false,
        comment = "Primary UUID identifier"
    )]
    pub id: Uuid,
    #[sea_orm(comment = "Referenced refund_cases.id")]
    pub case_id: Uuid,
    #[sea_orm(
        unique,
        comment = "Unique idempotency key sent to the payment provider"
    )]
    pub provider_idempotency_key: String,
    #[sea_orm(comment = "Refund transaction amount in minor currency units")]
    pub amount_minor: i64,
    #[sea_orm(comment = "ISO 4217 currency code")]
    pub currency: String,
    #[sea_orm(comment = "Transaction execution status")]
    pub status: String,
    #[sea_orm(comment = "External transaction ID returned by the payment provider")]
    pub provider_tx_id: Option<String>,
    #[sea_orm(
        column_type = "Text",
        nullable,
        comment = "Failure details when the provider rejects or errors"
    )]
    pub failure_reason: Option<String>,
    #[sea_orm(comment = "Number of execution attempts made")]
    pub attempt_count: i32,
    #[sea_orm(comment = "Timestamp of the most recent reconciliation check (UTC)")]
    pub last_reconciled_at: Option<DateTimeWithTimeZone>,
    #[sea_orm(comment = "Record creation timestamp (UTC)")]
    pub created_at: DateTimeWithTimeZone,
    #[sea_orm(comment = "Last update timestamp (UTC)")]
    pub updated_at: DateTimeWithTimeZone,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
