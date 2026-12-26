//! `idempotency_keys` table entity.

use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(
    table_name = "idempotency_keys",
    comment = "HTTP and webhook idempotency cache for safe request retries"
)]
pub struct Model {
    #[sea_orm(
        primary_key,
        auto_increment = false,
        comment = "Logical namespace for the idempotency key"
    )]
    pub scope: String,
    #[sea_orm(
        primary_key,
        auto_increment = false,
        comment = "Client-supplied or derived idempotency key"
    )]
    pub idempotency_key: String,
    #[sea_orm(comment = "SHA-256 hash of the canonical request payload")]
    pub request_hash: String,
    #[sea_orm(comment = "Processing status (e.g. in_progress, completed)")]
    pub status: String,
    #[sea_orm(comment = "Cached HTTP status code")]
    pub response_status: Option<i16>,
    #[sea_orm(
        column_type = "JsonBinary",
        nullable,
        comment = "Cached JSON response payload"
    )]
    pub response_body: Option<Json>,
    #[sea_orm(
        nullable,
        comment = "Per-acquisition fencing token preventing stale workers from overwriting a newer lease"
    )]
    pub lease_token: Option<Uuid>,
    #[sea_orm(comment = "Expiration timestamp after which the key may be purged (UTC)")]
    pub expires_at: DateTimeWithTimeZone,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
