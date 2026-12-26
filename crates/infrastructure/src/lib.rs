//! Infrastructure layer: `SeaORM` repositories, idempotency store,
//! tamper-evident audit log, auth/JWT, LINE Messaging API adapter,
//! object storage, session lock, and payment gateway.

pub mod attachment_ingestion;
pub mod audit;
pub mod audit_checkpoint;
pub mod audit_monitor;
pub mod auth;
pub mod bootstrap;
pub mod config;
pub mod db;
pub(crate) mod entities;
pub mod idempotency;
pub mod image_sanitizer;
pub mod in_memory;
pub(crate) mod internal;
pub mod leader_lock;
pub mod line;
pub mod metrics_exporter;
pub mod notification_outbox;
pub mod payment_gateway;
pub mod rate_limit;
pub mod readiness;
pub mod refund_execution;
pub mod repositories;
pub mod runtime;
pub mod seed;
pub mod session_lock;
pub mod storage;
pub mod telemetry;
pub mod token_revocation;
pub mod totp;

pub use attachment_ingestion::{
    AttachmentIngestionService, IngestImageCommand, format_image_evidence_summary,
};
pub use audit::{
    AuditHashInput, AuditVerifyReport, GENESIS_HASH, PgAuditLogRepository, ShardVerifyState,
    canonicalize_json, compute_entry_hash, redact_pii, verify_audit_chain, verify_audit_chain_from,
    verify_audit_chain_from_with_key, verify_audit_chain_with_key, verify_audit_log_stream,
    verify_audit_log_stream_with_key, verify_audit_log_window_with_key,
    verify_audit_shard_window_with_key,
};
pub use audit_checkpoint::{
    AuditVerifyCheckpointStore, InMemoryAuditVerifyCheckpointStore, PgAuditVerifyCheckpointStore,
};
pub use audit_monitor::{AuditChainMonitor, AuditMonitorCycleOutcome};
pub use auth::{
    AuthClaims, JWT_AUDIENCE, JWT_ISSUER, JwtService, MAX_USER_EMAIL_LEN, MAX_USER_PASSWORD_LEN,
    PasswordService, compute_line_signature, validate_user_email, validate_user_password,
    verify_bearer_secret, verify_line_signature,
};
pub use bootstrap::{BootstrapError, CoreInfrastructure};
pub use config::{
    AppConfig, AppEnvironment, AttachmentStorageKind, AuditMonitorConfig, ConfigError,
    DEFAULT_LLM_CALL_TIMEOUT_SECS, DEFAULT_LLM_MAX_HISTORY_TURNS, DEFAULT_LLM_MAX_TURN_CHARS,
    DatabasePoolConfig, LlmProviderKind, LogFileConfig, LogFormat, LogRotation, MfaConfig,
    NotificationOutboxConfig, OperationalEndpointsConfig, OtelConfig, PaymentGatewayKind,
    TrustedProxyCidr,
};
pub use db::{
    DatabaseConnection, connect_database, connect_database_url, connect_session_lock_database,
};
pub use domain::redact_pii_string;
pub use idempotency::{InMemoryIdempotencyStore, PgIdempotencyStore, sha256_hex};
pub use in_memory::{
    InMemoryApprovalTaskRepository, InMemoryAuditLogRepository, InMemoryCaseAttachmentRepository,
    InMemoryNotificationOutboxRepository, InMemoryOrderRepository, InMemoryRefundCaseRepository,
    InMemoryRefundSettlementRepository, InMemoryRefundTransactionRepository,
    InMemoryUserRepository,
};
pub use leader_lock::{
    AUDIT_MONITOR_LEADER_LOCK_KEY, BACKGROUND_GC_LEADER_LOCK_KEY, BackgroundLeaderLock,
    InMemoryLeaderLock, LeaderLease, PgAdvisoryLeaderLock,
};
pub use line::{HttpLineNotifier, MockLineContentFetcher, MockLineNotifier, build_line_notifier};
pub use metrics_exporter::{PROMETHEUS_CONTENT_TYPE, install_prometheus_recorder};
pub use notification_outbox::{
    DeliveryAttemptResult, NotificationOutboxService, line_retry_key_from_seed,
    spawn_notification_outbox_relay,
};
pub use payment_gateway::{
    FaultMode, HttpPaymentGateway, MockPaymentGateway, build_payment_gateway,
};
pub use rate_limit::{InMemoryRateLimitStore, PgRateLimitStore};
pub use readiness::{
    CompositeReadinessProbe, PgReadinessProbe, ReadinessProbe, StubReadinessProbe,
};
pub use refund_execution::{
    ExecuteRefundCommand, ExecuteRefundOutcome, ReconcileCaseLatestCommand, ReconcileRefundCommand,
    ReconcileRefundOutcome, RefundExecutionError, RefundExecutionService,
};
pub use repositories::{
    PgApprovalTaskRepository, PgCaseAttachmentRepository, PgNotificationOutboxRepository,
    PgOrderRepository, PgRefundCaseRepository, PgRefundSettlementRepository,
    PgRefundTransactionRepository, PgUserRepository,
};
pub use runtime::{await_shutdown_task, shutdown_signal, wait_for_shutdown_signal};
pub use seed::seed_demo_data;
pub use session_lock::{
    InMemoryCustomerSessionLock, PgCustomerSessionLock, compute_session_lock_key,
};
pub use storage::{
    InMemoryAttachmentStorage, LocalFileAttachmentStorage, S3CompatibleAttachmentStorage,
    S3SignInput, S3StorageConfig, sign_s3_request,
};
pub use telemetry::{
    TelemetryError, TelemetryGuard, attach_parent_trace_context, attach_parent_traceparent,
    current_traceparent, init_telemetry, inject_current_trace_headers,
};
pub use token_revocation::{InMemoryTokenRevocationStore, PgTokenRevocationStore};
pub use totp::{
    MfaSecretCipher, TOTP_DIGITS, TOTP_ISSUER, TOTP_PERIOD_SECS, build_otpauth_uri,
    compute_totp_at_step, decode_base32_nopad, encode_base32_nopad, generate_totp_secret,
    totp_step_for_unix_secs, verify_totp_code,
};
