//! `users` table entity.

use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(
    table_name = "users",
    comment = "Internal operators, approvers, and administrators"
)]
pub struct Model {
    #[sea_orm(
        primary_key,
        auto_increment = false,
        comment = "Primary UUID identifier"
    )]
    pub id: Uuid,
    #[sea_orm(unique, comment = "Unique login email address")]
    pub email: String,
    #[sea_orm(comment = "Argon2id password hash")]
    pub password_hash: String,
    #[sea_orm(
        comment = "Authorization role (CUSTOMER_SUPPORT|REFUND_REVIEWER|FINANCE_APPROVER|AUDITOR|ADMIN|SERVICE_ACCOUNT)"
    )]
    pub role: String,
    #[sea_orm(comment = "Whether the account is enabled for login")]
    pub is_active: bool,
    #[sea_orm(
        comment = "Monotonic token version incremented on password reset to revoke prior JWTs"
    )]
    pub token_version: i32,
    #[sea_orm(comment = "Whether RFC 6238 TOTP MFA is enrolled and required at login")]
    pub mfa_enabled: bool,
    #[sea_orm(
        comment = "Encrypt-then-MAC ciphertext of the user TOTP shared secret (never plaintext)"
    )]
    pub mfa_totp_secret_enc: Option<String>,
    #[sea_orm(
        comment = "Last accepted TOTP 30s time-step index for monotonic anti-replay enforcement"
    )]
    pub mfa_last_used_step: Option<i64>,
    #[sea_orm(comment = "Record creation timestamp (UTC)")]
    pub created_at: DateTimeWithTimeZone,
    #[sea_orm(comment = "Last update timestamp (UTC)")]
    pub updated_at: DateTimeWithTimeZone,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}
