//! Adds optional TOTP MFA columns (`mfa_enabled`, `mfa_totp_secret_enc`, `mfa_last_used_step`) to `users`.

use sea_orm_migration::{prelude::*, sea_orm::DatabaseBackend};

#[derive(DeriveMigrationName)]
pub struct Migration;

#[allow(elided_lifetimes_in_paths)]
#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .alter_table(
                Table::alter()
                    .table(Users::Table)
                    .add_column_if_not_exists(
                        ColumnDef::new(Users::MfaEnabled)
                            .boolean()
                            .not_null()
                            .default(false),
                    )
                    .add_column_if_not_exists(ColumnDef::new(Users::MfaTotpSecretEnc).text().null())
                    .add_column_if_not_exists(
                        ColumnDef::new(Users::MfaLastUsedStep).big_integer().null(),
                    )
                    .to_owned(),
            )
            .await?;

        if manager.get_database_backend() == DatabaseBackend::Postgres {
            manager
                .get_connection()
                .execute_unprepared(
                    "COMMENT ON COLUMN users.mfa_enabled IS 'Whether RFC 6238 TOTP MFA is enrolled and required at login';\
                     COMMENT ON COLUMN users.mfa_totp_secret_enc IS 'Encrypt-then-MAC ciphertext of the user TOTP shared secret (never plaintext)';\
                     COMMENT ON COLUMN users.mfa_last_used_step IS 'Last accepted TOTP 30s time-step index for monotonic anti-replay enforcement';",
                )
                .await?;
        }

        Ok(())
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .alter_table(
                Table::alter()
                    .table(Users::Table)
                    .drop_column(Users::MfaLastUsedStep)
                    .drop_column(Users::MfaTotpSecretEnc)
                    .drop_column(Users::MfaEnabled)
                    .to_owned(),
            )
            .await
    }
}

#[derive(DeriveIden)]
enum Users {
    Table,
    MfaEnabled,
    MfaTotpSecretEnc,
    MfaLastUsedStep,
}
