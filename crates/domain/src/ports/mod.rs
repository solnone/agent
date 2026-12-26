//! Port traits defining boundaries between pure domain logic and infrastructure adapters.

mod external;
mod refund;
mod system;
mod user_order;

pub use external::{
    AttachmentStorage, CaseAttachmentRepository, GatewayError, GatewayQueryResult,
    GatewayRefundRequest, GatewayRefundResponse, LineContentFetcher, LineNotifier, PaymentGateway,
};
pub use refund::{
    ApprovalTaskRepository, CaseListFilter, CreateRefundCase, ManualResolveCaseCommand,
    ManualResolveCaseOutcome, RefundCaseRepository, RefundSettlementRepository,
    RefundTransactionRepository, ReserveRefundCommand, SettleRefundCommand, SettleRefundOutcome,
    TransitionRefundTxCommand, TransitionRefundTxOutcome,
};
pub use system::{
    AuditLogRepository, CustomerSessionLock, IdempotencyBeginResult, IdempotencyStore,
    NotificationOutboxRepository, RateLimitStore, SessionLockGuard, TokenRevocationStore,
};
pub use user_order::{OrderRepository, UpdateUserCommand, UserRepository};
