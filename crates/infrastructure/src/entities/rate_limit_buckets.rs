//! `rate_limit_buckets` table entity.

use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(
    table_name = "rate_limit_buckets",
    comment = "Shared fixed-window rate-limit counters for multi-replica deployments"
)]
pub struct Model {
    #[sea_orm(
        primary_key,
        auto_increment = false,
        comment = "Composite rate-limit bucket key"
    )]
    pub bucket_key: String,
    #[sea_orm(comment = "Number of recorded attempts in the active window")]
    pub attempt_count: i32,
    #[sea_orm(comment = "UTC expiration timestamp of the active window")]
    pub window_expires_at: DateTimeWithTimeZone,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
