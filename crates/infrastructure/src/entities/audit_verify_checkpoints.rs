//! `audit_verify_checkpoints` table entity.

use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(
    table_name = "audit_verify_checkpoints",
    comment = "Persisted per-shard verification cursors for incremental audit hash-chain monitoring"
)]
pub struct Model {
    #[sea_orm(
        primary_key,
        auto_increment = false,
        comment = "Audit hash-chain shard identifier (0..63)"
    )]
    pub shard_id: i16,
    #[sea_orm(comment = "Highest continuously verified audit_logs.id for this shard")]
    pub last_verified_id: i64,
    #[sea_orm(comment = "Entry hash corresponding to last_verified_id")]
    pub last_verified_hash: String,
    #[sea_orm(comment = "UTC timestamp when this checkpoint was last advanced")]
    pub updated_at: DateTimeWithTimeZone,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
