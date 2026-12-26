//! `SeaORM` repository implementations for domain persistence ports.

mod approval_repo;
mod case_attachment_repo;
mod notification_outbox_repo;
mod order_repo;
mod refund_case_repo;
mod refund_tx_repo;
mod settlement_repo;
mod user_repo;

pub use approval_repo::PgApprovalTaskRepository;
pub use case_attachment_repo::PgCaseAttachmentRepository;
pub use notification_outbox_repo::PgNotificationOutboxRepository;
pub use order_repo::PgOrderRepository;
pub use refund_case_repo::PgRefundCaseRepository;
pub use refund_tx_repo::PgRefundTransactionRepository;
pub use settlement_repo::PgRefundSettlementRepository;
pub use user_repo::PgUserRepository;

pub(crate) fn map_insert_err(context: &str, err: &sea_orm::DbErr) -> domain::DomainError {
    if matches!(
        err.sql_err(),
        Some(sea_orm::SqlErr::UniqueConstraintViolation(_))
    ) {
        domain::DomainError::Conflict(format!("{context}: {err}"))
    } else {
        domain::DomainError::Infrastructure(format!("{context}: {err}"))
    }
}
