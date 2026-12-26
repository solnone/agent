//! Application user entities and RBAC role definitions.

use std::fmt;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::DomainError;

/// Application RBAC roles for human operators and internal services.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum UserRole {
    CustomerSupport,
    RefundReviewer,
    FinanceApprover,
    Auditor,
    Admin,
    ServiceAccount,
}

impl_str_enum!(UserRole, "user role", {
    CustomerSupport => "CUSTOMER_SUPPORT",
    RefundReviewer => "REFUND_REVIEWER",
    FinanceApprover => "FINANCE_APPROVER",
    Auditor => "AUDITOR",
    Admin => "ADMIN",
    ServiceAccount => "SERVICE_ACCOUNT",
});

impl UserRole {
    /// Checks whether a principal holding `self` satisfies the `required` approval role.
    pub const fn can_approve(self, required: Self) -> bool {
        matches!(
            (self, required),
            (Self::Admin, _)
                | (
                    Self::FinanceApprover,
                    Self::FinanceApprover | Self::RefundReviewer
                )
                | (Self::RefundReviewer, Self::RefundReviewer)
        )
    }

    /// Returns `true` for privileged human operator roles subject to optional MFA enforcement.
    pub const fn is_privileged_human(self) -> bool {
        matches!(
            self,
            Self::Admin | Self::FinanceApprover | Self::RefundReviewer
        )
    }
}

const fn default_token_version() -> i32 {
    1
}

/// Authenticated internal user or reviewer.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct User {
    pub id: Uuid,
    pub email: String,
    #[serde(skip_serializing)]
    pub password_hash: String,
    pub role: UserRole,
    pub is_active: bool,
    #[serde(default = "default_token_version")]
    pub token_version: i32,
    #[serde(default)]
    pub mfa_enabled: bool,
    #[serde(skip_serializing, default)]
    pub mfa_totp_secret_enc: Option<String>,
    #[serde(skip_serializing, default)]
    pub mfa_last_used_step: Option<i64>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl User {
    /// Validates that TOTP MFA enrollment may be started for this account.
    pub fn ensure_can_start_mfa_enrollment(&self) -> Result<(), DomainError> {
        if self.mfa_enabled {
            return Err(DomainError::Conflict(
                "MFA is already enabled for this account".to_owned(),
            ));
        }
        Ok(())
    }

    /// Validates that a previously enrolled pending TOTP secret may be activated.
    pub fn ensure_can_enable_mfa(&self) -> Result<(), DomainError> {
        self.ensure_can_start_mfa_enrollment()?;
        if self.mfa_totp_secret_enc.is_none() {
            return Err(DomainError::Conflict(
                "MFA enrollment has not been started for this account".to_owned(),
            ));
        }
        Ok(())
    }
}

impl fmt::Debug for User {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("User")
            .field("id", &self.id)
            .field("email", &self.email)
            .field("password_hash", &"[REDACTED]")
            .field("role", &self.role)
            .field("is_active", &self.is_active)
            .field("token_version", &self.token_version)
            .field("mfa_enabled", &self.mfa_enabled)
            .field(
                "mfa_totp_secret_enc",
                &self.mfa_totp_secret_enc.as_ref().map(|_| "[REDACTED]"),
            )
            .field("mfa_last_used_step", &self.mfa_last_used_step)
            .field("created_at", &self.created_at)
            .field("updated_at", &self.updated_at)
            .finish()
    }
}
