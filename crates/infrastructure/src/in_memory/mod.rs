//! Thread-safe in-memory repository implementations for fast deterministic tests.

mod approval;
mod attachment;
mod audit;
mod notification_outbox;
mod order;
mod refund_case;
mod refund_tx;
mod settlement;
mod user;

use domain::DomainError;

pub use approval::InMemoryApprovalTaskRepository;
pub use attachment::InMemoryCaseAttachmentRepository;
pub use audit::InMemoryAuditLogRepository;
pub use notification_outbox::InMemoryNotificationOutboxRepository;
pub use order::InMemoryOrderRepository;
pub use refund_case::InMemoryRefundCaseRepository;
pub use refund_tx::InMemoryRefundTransactionRepository;
pub use settlement::InMemoryRefundSettlementRepository;
pub use user::InMemoryUserRepository;

pub(super) fn lock_err<T>(err: &std::sync::PoisonError<T>) -> DomainError {
    DomainError::Infrastructure(format!("in-memory repository lock poisoned: {err}"))
}
