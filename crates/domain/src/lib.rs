//! Pure domain layer for the LINE AI Refund System.
//!
//! Contains integer minor-unit monetary value objects, deterministic state machines,
//! eligibility & risk-threshold policies, and port traits with zero I/O or framework coupling.

pub mod error;
pub mod model;
pub mod money;
pub mod notification_templates;
pub mod pii;
pub mod policy;
pub mod ports;
pub mod state_machine;

pub use error::DomainError;
pub use model::{
    ActorType, ApprovalDecisionKind, ApprovalStatus, ApprovalTask, AuditLogEntry, CaseAttachment,
    CreateCaseAttachment, DEFAULT_NOTIFICATION_MAX_ATTEMPTS, DownloadedLineContent,
    IdempotencyRecord, IdempotencyStatus, MAX_ATTACHMENT_BYTES, ManualResolutionKind, NewAuditLog,
    NewNotificationOutbox, NotificationChannel, NotificationEventKind, NotificationListFilter,
    NotificationOutboxEntry, NotificationStatus, NotificationStatusCounts, Order, OrderStatus,
    RateLimitDecision, RefundCase, RefundCaseStatus, RefundTransaction, RefundTxStatus, RiskLevel,
    User, UserRole, canonical_case_notification_dedupe_key, canonical_provider_idempotency_key,
    extract_order_no, validate_image_attachment,
};
pub use money::{Currency, Money};
pub use pii::redact_pii_string;
pub use policy::{
    EligibilityOutcome, FREQUENT_REFUND_LOOKBACK_DAYS, IneligibilityCode, RefundPolicyConfig,
    RefundWorkflowTimings, evaluate_refund_eligibility, validate_human_decision,
};
pub use ports::{
    ApprovalTaskRepository, AttachmentStorage, AuditLogRepository, CaseAttachmentRepository,
    CaseListFilter, CreateRefundCase, CustomerSessionLock, GatewayError, GatewayQueryResult,
    GatewayRefundRequest, GatewayRefundResponse, IdempotencyBeginResult, IdempotencyStore,
    LineContentFetcher, LineNotifier, ManualResolveCaseCommand, ManualResolveCaseOutcome,
    NotificationOutboxRepository, OrderRepository, PaymentGateway, RateLimitStore,
    RefundCaseRepository, RefundSettlementRepository, RefundTransactionRepository,
    ReserveRefundCommand, SessionLockGuard, SettleRefundCommand, SettleRefundOutcome,
    TokenRevocationStore, TransitionRefundTxCommand, TransitionRefundTxOutcome, UpdateUserCommand,
    UserRepository,
};
