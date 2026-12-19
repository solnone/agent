//! `revoked_tokens` table entity.

use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(
    table_name = "revoked_tokens",
    comment = "Explicitly revoked JWT IDs retained until token expiration"
)]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false, comment = "JWT ID (jti) claim")]
    pub jti: Uuid,
    #[sea_orm(comment = "UTC timestamp when the revoked token naturally expires")]
    pub expires_at: DateTimeWithTimeZone,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
