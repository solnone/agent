//! Core domain entities, role enums, status types, and audit/idempotency records.

macro_rules! impl_str_enum {
    ($ty:ty, $err_label:literal, { $($variant:ident => $str_val:literal),+ $(,)? }) => {
        impl $ty {
            /// Canonical uppercase string representation.
            pub const fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $str_val,)+
                }
            }
        }

        impl ::std::fmt::Display for $ty {
            fn fmt(&self, f: &mut ::std::fmt::Formatter<'_>) -> ::std::fmt::Result {
                f.write_str(self.as_str())
            }
        }

        impl ::std::str::FromStr for $ty {
            type Err = crate::error::DomainError;

            fn from_str(s: &str) -> ::core::result::Result<Self, Self::Err> {
                let trimmed = s.trim();
                $(
                    if trimmed.eq_ignore_ascii_case($str_val) {
                        return Ok(Self::$variant);
                    }
                )+
                Err(crate::error::DomainError::Validation(format!(
                    concat!("unknown ", $err_label, " '{}'"),
                    trimmed.to_ascii_uppercase()
                )))
            }
        }
    };
}

mod attachment;
mod audit;
mod notification;
mod order;
mod refund;
mod user;

pub use attachment::{
    CaseAttachment, CreateCaseAttachment, DownloadedLineContent, MAX_ATTACHMENT_BYTES,
    validate_image_attachment,
};
pub use audit::{
    ActorType, AuditLogEntry, IdempotencyRecord, IdempotencyStatus, NewAuditLog, RateLimitDecision,
};
pub use notification::{
    DEFAULT_NOTIFICATION_MAX_ATTEMPTS, NewNotificationOutbox, NotificationChannel,
    NotificationEventKind, NotificationListFilter, NotificationOutboxEntry, NotificationStatus,
    NotificationStatusCounts, canonical_case_notification_dedupe_key,
};
pub use order::{Order, OrderStatus, extract_order_no};
pub use refund::{
    ApprovalDecisionKind, ApprovalStatus, ApprovalTask, ManualResolutionKind, RefundCase,
    RefundCaseStatus, RefundTransaction, RefundTxStatus, RiskLevel,
    canonical_provider_idempotency_key,
};
pub use user::{User, UserRole};
