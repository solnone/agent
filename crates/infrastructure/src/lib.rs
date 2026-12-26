//! Infrastructure layer: `SeaORM` repositories, idempotency store,
//! tamper-evident audit log, auth/JWT, LINE Messaging API adapter,
//! object storage, session lock, and payment gateway.

pub mod attachment_ingestion;
pub mod audit;
pub mod audit_checkpoint;
pub mod audit_monitor;
pub mod audit_pii;
pub mod auth;
pub mod bootstrap;
pub mod config;
pub mod db;
pub(crate) mod entities;
pub mod idempotency;
pub mod image_sanitizer;
pub mod in_memory;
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
    AuditHashInput, AuditVerifyReport, GENESIS_HASH, MAX_AUDIT_CHAIN_SHARDS,
    MIN_AUDIT_HMAC_KEY_LEN, PgAuditLogRepository, ShardVerifyState, canonicalize_json,
    compute_audit_shard_id, compute_entry_hash, compute_entry_hash_for_shard,
    compute_entry_hash_for_shard_with_key, redact_pii, verify_audit_chain, verify_audit_chain_from,
    verify_audit_chain_from_with_key, verify_audit_chain_with_key, verify_audit_log_stream,
    verify_audit_log_stream_with_key, verify_audit_log_window_with_key,
    verify_audit_shard_window_with_key, verify_audit_shards_incremental,
};
pub use audit_checkpoint::{
    AuditVerifyCheckpointStore, InMemoryAuditVerifyCheckpointStore, PgAuditVerifyCheckpointStore,
};
pub use audit_monitor::{AuditChainMonitor, AuditMonitorCycleOutcome};
pub use audit_pii::redact_pii_string;
pub use auth::{
    AuthClaims, DEFAULT_JWT_KEY_ID, JWT_AUDIENCE, JWT_ISSUER, JwtService, MAX_USER_EMAIL_LEN,
    MAX_USER_PASSWORD_LEN, MIN_JWT_SECRET_LEN, MIN_METRICS_TOKEN_LEN, MIN_USER_PASSWORD_LEN,
    PasswordService, compute_line_signature, validate_user_email, validate_user_password,
    verify_bearer_secret, verify_line_signature,
};
pub use bootstrap::{BootstrapError, CoreInfrastructure};
pub use config::{
    AppConfig, AppEnvironment, AttachmentStorageKind, AuditMonitorConfig, ConfigError,
    DEFAULT_AUDIT_MONITOR_INTERVAL_SECS, DEFAULT_AUDIT_MONITOR_MAX_ENTRIES_PER_TICK,
    DEFAULT_LLM_CALL_TIMEOUT_SECS, DEFAULT_LLM_MAX_HISTORY_TURNS, DEFAULT_LLM_MAX_TURN_CHARS,
    DEFAULT_LOG_MAX_FILES, DEFAULT_NOTIFICATION_OUTBOX_BASE_BACKOFF_SECS,
    DEFAULT_NOTIFICATION_OUTBOX_BATCH_SIZE, DEFAULT_NOTIFICATION_OUTBOX_LEASE_SECS,
    DEFAULT_NOTIFICATION_OUTBOX_MAX_ATTEMPTS, DEFAULT_NOTIFICATION_OUTBOX_MAX_BACKOFF_SECS,
    DEFAULT_NOTIFICATION_OUTBOX_POLL_INTERVAL_SECS, DEFAULT_NOTIFICATION_OUTBOX_RETENTION_DAYS,
    DEFAULT_ORPHAN_ATTACHMENT_RETENTION_DAYS, DatabasePoolConfig, LlmProviderKind, LogFileConfig,
    LogFormat, LogRotation, MAX_LLM_CALL_TIMEOUT_SECS, MAX_LLM_MAX_HISTORY_TURNS,
    MAX_LLM_MAX_TOKENS, MAX_LLM_MAX_TURN_CHARS, MIN_LLM_CALL_TIMEOUT_SECS,
    MIN_LLM_MAX_HISTORY_TURNS, MIN_LLM_MAX_TOKENS, MIN_LLM_MAX_TURN_CHARS, MfaConfig,
    NotificationOutboxConfig, OperationalEndpointsConfig, OtelConfig, PaymentGatewayKind,
    TrustedProxyCidr,
};
pub use db::{
    DatabaseConnection, build_connect_options, connect_database, connect_database_url,
    connect_session_lock_database,
};
pub use idempotency::{InMemoryIdempotencyStore, PgIdempotencyStore, sha256_hex};
pub use image_sanitizer::{SanitizedImage, sanitize_image_metadata};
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
pub use line::{
    HttpLineContentFetcher, HttpLineNotifier, MockLineContentFetcher, MockLineNotifier,
    RecordedLineMessage, build_line_content_fetcher, build_line_notifier,
};
pub use metrics_exporter::{
    DURATION_HISTOGRAM_BUCKETS, LLM_TOKEN_HISTOGRAM_BUCKETS, build_prometheus_builder,
    install_prometheus_recorder,
};
pub use notification_outbox::{
    DeliveryAttemptResult, NotificationOutboxService, OutboxBatchSummary,
    compute_retry_backoff_secs, line_retry_key_for_notification, line_retry_key_from_seed,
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
pub use runtime::{shutdown_signal, wait_for_shutdown_signal};
pub use seed::seed_demo_data;
pub use session_lock::{
    InMemoryCustomerSessionLock, PgCustomerSessionLock, compute_session_lock_key,
};
pub use storage::{
    InMemoryAttachmentStorage, LocalFileAttachmentStorage, S3CompatibleAttachmentStorage,
    S3SignInput, S3SignedHeaders, S3StorageConfig, build_attachment_storage, sign_s3_request,
    validate_storage_key,
};
pub use telemetry::{
    TelemetryError, TelemetryGuard, attach_parent_trace_context, attach_parent_traceparent,
    current_trace_headers, current_traceparent, init_telemetry, init_tracing,
    init_tracing_with_file, inject_current_trace_headers,
};
pub use token_revocation::{InMemoryTokenRevocationStore, PgTokenRevocationStore};
pub use totp::{
    DEFAULT_MFA_KEY_ID, MIN_MFA_ENCRYPTION_KEY_LEN, MfaSecretCipher, TOTP_ALLOWED_SKEW_STEPS,
    TOTP_DIGITS, TOTP_ISSUER, TOTP_PERIOD_SECS, TOTP_SECRET_BYTES, build_otpauth_uri,
    compute_totp_at_step, decode_base32_nopad, encode_base32_nopad, generate_totp_secret,
    totp_step_for_unix_secs, validate_mfa_key_id, verify_totp_code,
};
