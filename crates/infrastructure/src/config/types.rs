//! Typed configuration enums, CIDR parser, endpoint toggles, and error types.

use std::net::IpAddr;

use thiserror::Error;

/// IPv4 or IPv6 CIDR range identifying a trusted reverse proxy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustedProxyCidr {
    /// IPv4 network prefix.
    V4 { network: u32, mask: u32 },
    /// IPv6 network prefix.
    V6 { network: u128, mask: u128 },
}

fn parse_cidr_prefix(prefix_opt: Option<&str>, max: u8, raw: &str) -> Result<u8, ConfigError> {
    let prefix = match prefix_opt {
        Some(p) => p.parse::<u8>().map_err(|_| ConfigError::InvalidValue {
            key: "TRUSTED_PROXY_CIDRS",
            reason: format!("invalid prefix length in '{raw}'"),
        })?,
        None => max,
    };
    if prefix > max {
        return Err(ConfigError::InvalidValue {
            key: "TRUSTED_PROXY_CIDRS",
            reason: format!("prefix length must be <= {max} in '{raw}'"),
        });
    }
    Ok(prefix)
}

impl TrustedProxyCidr {
    /// Parses a CIDR string (`10.0.0.0/8`, `::1/128`) or single IP (`127.0.0.1`).
    pub fn parse(raw: &str) -> Result<Self, ConfigError> {
        let trimmed = raw.trim();
        let (ip_str, prefix_opt) = match trimmed.split_once('/') {
            Some((ip, prefix)) => (ip.trim(), Some(prefix.trim())),
            None => (trimmed, None),
        };
        let ip: IpAddr = ip_str.parse().map_err(|_| ConfigError::InvalidValue {
            key: "TRUSTED_PROXY_CIDRS",
            reason: format!("invalid IP/CIDR entry '{trimmed}'"),
        })?;
        match ip {
            IpAddr::V4(v4) => {
                let prefix = parse_cidr_prefix(prefix_opt, 32, trimmed)?;
                let mask = if prefix == 0 {
                    0
                } else {
                    !0_u32 << (32 - u32::from(prefix))
                };
                Ok(Self::V4 {
                    network: v4.to_bits() & mask,
                    mask,
                })
            }
            IpAddr::V6(v6) => {
                let prefix = parse_cidr_prefix(prefix_opt, 128, trimmed)?;
                let mask = if prefix == 0 {
                    0
                } else {
                    !0_u128 << (128 - u32::from(prefix))
                };
                Ok(Self::V6 {
                    network: v6.to_bits() & mask,
                    mask,
                })
            }
        }
    }

    /// Returns `true` when `ip` (canonicalized for IPv4-mapped IPv6) falls inside this CIDR range.
    pub fn contains(self, ip: IpAddr) -> bool {
        match (self, ip.to_canonical()) {
            (Self::V4 { network, mask }, IpAddr::V4(v4)) => (v4.to_bits() & mask) == network,
            (Self::V6 { network, mask }, IpAddr::V6(v6)) => (v6.to_bits() & mask) == network,
            _ => false,
        }
    }
}

/// Deployment environment controlling strictness of runtime security validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppEnvironment {
    /// Local development / demo environment.
    Development,
    /// Production environment enforcing non-default secrets and disabling simulator routes.
    Production,
}

/// Output format for structured application logs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogFormat {
    /// Human-readable logs for local development.
    Pretty,
    /// Structured JSON logs for production aggregation.
    Json,
}

/// Time-based rotation schedule for file-backed application logs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogRotation {
    /// Rotate log file once per day (UTC).
    Daily,
    /// Rotate log file once per hour (UTC).
    Hourly,
    /// Rotate log file once per minute (UTC).
    Minutely,
    /// Never rotate log file automatically.
    Never,
}

/// Default number of rotated log files retained on disk when `LOG_DIR` is enabled.
pub const DEFAULT_LOG_MAX_FILES: usize = 14;

/// Optional rotating log file configuration shared by API and Worker binaries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogFileConfig {
    /// Directory where log files are written. `None` disables file logging (stdout only).
    pub dir: Option<String>,
    /// Rotation interval for log files.
    pub rotation: LogRotation,
    /// Maximum number of rotated log files to retain (`None` disables automatic pruning).
    pub max_files: Option<usize>,
}

impl Default for LogFileConfig {
    fn default() -> Self {
        Self {
            dir: None,
            rotation: LogRotation::Daily,
            max_files: Some(DEFAULT_LOG_MAX_FILES),
        }
    }
}

/// Supported LLM provider backends for `rig-core`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LlmProviderKind {
    /// Deterministic offline mock LLM for reproducible testing & demos.
    Mock,
    /// `OpenAI` or OpenAI-compatible API endpoint.
    OpenAi,
    /// Google Gemini API endpoint.
    Gemini,
    /// Sidrune AI (OpenAI-compatible multi-model gateway).
    Sidrune,
}

impl LlmProviderKind {
    /// Returns the canonical lowercase identifier used in config and metrics labels.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Mock => "mock",
            Self::OpenAi => "openai",
            Self::Gemini => "gemini",
            Self::Sidrune => "sidrune",
        }
    }
}

/// Supported payment gateway backends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PaymentGatewayKind {
    /// Fault-injectable in-memory payment gateway for tests and local demos.
    Mock,
    /// Real HTTP payment gateway client using bearer auth and idempotency keys.
    Http,
}

/// Supported binary attachment storage backends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttachmentStorageKind {
    /// Local filesystem storage suitable for single-node or shared-volume deployments.
    Local,
    /// S3-compatible path-style object storage (AWS S3, Cloudflare R2, `MinIO`, GCS S3-interop).
    S3,
}

/// Errors encountered while loading or validating runtime configuration.
#[derive(Debug, Error)]
pub enum ConfigError {
    /// Required environment variable is missing or empty.
    #[error("missing or empty environment variable: {0}")]
    MissingEnv(&'static str),

    /// Invalid value supplied for an environment variable.
    #[error("invalid value for {key}: {reason}")]
    InvalidValue { key: &'static str, reason: String },

    /// Production security policy violation.
    #[error("insecure configuration for {key}: {reason}")]
    InsecureConfig { key: &'static str, reason: String },
}

/// Default maximum connections for the main PostgreSQL pool.
pub(super) const DEFAULT_DB_MAX_CONNECTIONS: u32 = 20;
/// Default minimum idle connections for the main PostgreSQL pool.
pub(super) const DEFAULT_DB_MIN_CONNECTIONS: u32 = 2;
/// Default maximum connections for the dedicated session-lock PostgreSQL pool.
pub(super) const DEFAULT_DB_SESSION_LOCK_MAX_CONNECTIONS: u32 = 10;
/// Default advisory lock acquisition timeout (milliseconds) for session routing.
pub const DEFAULT_SESSION_LOCK_TIMEOUT_MS: u64 = 5_000;
/// Minimum permitted advisory lock acquisition timeout (milliseconds).
pub const MIN_SESSION_LOCK_TIMEOUT_MS: u64 = 100;
/// Default per-call timeout (seconds) enforced on upstream LLM completion requests.
pub const DEFAULT_LLM_CALL_TIMEOUT_SECS: u64 = 45;
/// Minimum permitted per-call timeout (seconds) for upstream LLM completion requests.
pub const MIN_LLM_CALL_TIMEOUT_SECS: u64 = 5;
/// Maximum permitted per-call timeout (seconds) for upstream LLM completion requests.
pub const MAX_LLM_CALL_TIMEOUT_SECS: u64 = 300;
/// Minimum permitted `LLM_MAX_TOKENS` output cap when configured.
pub const MIN_LLM_MAX_TOKENS: u64 = 128;
/// Maximum permitted `LLM_MAX_TOKENS` output cap when configured.
pub const MAX_LLM_MAX_TOKENS: u64 = 16_384;
/// Default maximum number of historical turns forwarded in an LLM prompt.
pub const DEFAULT_LLM_MAX_HISTORY_TURNS: usize = 12;
/// Minimum permitted `LLM_MAX_HISTORY_TURNS`.
pub const MIN_LLM_MAX_HISTORY_TURNS: usize = 1;
/// Maximum permitted `LLM_MAX_HISTORY_TURNS`.
pub const MAX_LLM_MAX_HISTORY_TURNS: usize = 50;
/// Default maximum characters retained per conversation turn in an LLM prompt.
pub const DEFAULT_LLM_MAX_TURN_CHARS: usize = 2_000;
/// Minimum permitted `LLM_MAX_TURN_CHARS`.
pub const MIN_LLM_MAX_TURN_CHARS: usize = 200;
/// Maximum permitted `LLM_MAX_TURN_CHARS`.
pub const MAX_LLM_MAX_TURN_CHARS: usize = 10_000;
/// Default bind address for the Worker HTTP probe and Prometheus metrics endpoint.
pub(super) const DEFAULT_WORKER_METRICS_BIND_ADDR: &str = "127.0.0.1:9091";

/// PostgreSQL connection pool sizing and session-lock isolation configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DatabasePoolConfig {
    /// Maximum connections in the main business/workflow database pool.
    pub max_connections: u32,
    /// Minimum connections maintained in the main business/workflow database pool.
    pub min_connections: u32,
    /// Maximum connections in the isolated pool dedicated to `PgCustomerSessionLock`.
    pub session_lock_max_connections: u32,
    /// Lock acquisition timeout in milliseconds for `PgCustomerSessionLock`.
    pub session_lock_timeout_ms: u64,
}

impl Default for DatabasePoolConfig {
    fn default() -> Self {
        Self {
            max_connections: DEFAULT_DB_MAX_CONNECTIONS,
            min_connections: DEFAULT_DB_MIN_CONNECTIONS,
            session_lock_max_connections: DEFAULT_DB_SESSION_LOCK_MAX_CONNECTIONS,
            session_lock_timeout_ms: DEFAULT_SESSION_LOCK_TIMEOUT_MS,
        }
    }
}

/// Visibility toggles for non-business operational endpoints.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OperationalEndpointsConfig {
    /// Exposes `/swagger-ui` and `/api-docs/openapi.json`.
    pub swagger_ui: bool,
    /// Exposes `/metrics` Prometheus scrape endpoint.
    pub metrics: bool,
    /// Exposes `/ops` lightweight HITL dashboard.
    pub ops_dashboard: bool,
}

impl OperationalEndpointsConfig {
    /// Returns environment-appropriate defaults (enabled in development, disabled in production).
    pub const fn for_environment(app_env: AppEnvironment) -> Self {
        let enabled = !matches!(app_env, AppEnvironment::Production);
        Self {
            swagger_ui: enabled,
            metrics: enabled,
            ops_dashboard: enabled,
        }
    }

    /// Enables all operational endpoints (convenient for local/test routers).
    pub const fn all_enabled() -> Self {
        Self {
            swagger_ui: true,
            metrics: true,
            ops_dashboard: true,
        }
    }

    /// Disables all operational endpoints (strict production default).
    pub const fn all_disabled() -> Self {
        Self {
            swagger_ui: false,
            metrics: false,
            ops_dashboard: false,
        }
    }
}

/// Default poll interval (seconds) for the notification outbox relay loop.
pub const DEFAULT_NOTIFICATION_OUTBOX_POLL_INTERVAL_SECS: u64 = 5;
/// Default number of due notifications claimed per relay batch.
pub const DEFAULT_NOTIFICATION_OUTBOX_BATCH_SIZE: u64 = 20;
/// Default lease duration (seconds) protecting in-flight notification delivery attempts.
pub const DEFAULT_NOTIFICATION_OUTBOX_LEASE_SECS: i64 = 60;
/// Default initial exponential retry backoff (seconds) after a failed delivery attempt.
pub const DEFAULT_NOTIFICATION_OUTBOX_BASE_BACKOFF_SECS: u64 = 30;
/// Default maximum exponential retry backoff (seconds).
pub const DEFAULT_NOTIFICATION_OUTBOX_MAX_BACKOFF_SECS: u64 = 1_800;
/// Default maximum delivery attempts before dead-lettering a notification.
pub const DEFAULT_NOTIFICATION_OUTBOX_MAX_ATTEMPTS: i32 = domain::DEFAULT_NOTIFICATION_MAX_ATTEMPTS;
/// Default retention period (days) for terminal (`SENT` / `DEAD_LETTER`) outbox records.
pub const DEFAULT_NOTIFICATION_OUTBOX_RETENTION_DAYS: u64 = 30;
/// Default retention period (days) for unlinked orphan evidence attachments (`case_id IS NULL`).
pub const DEFAULT_ORPHAN_ATTACHMENT_RETENTION_DAYS: u64 = 7;
/// Default interval (seconds) between periodic incremental audit hash-chain verification cycles.
pub const DEFAULT_AUDIT_MONITOR_INTERVAL_SECS: u64 = 300;
/// Default maximum audit log entries verified per periodic monitor cycle.
pub const DEFAULT_AUDIT_MONITOR_MAX_ENTRIES_PER_TICK: u64 = 10_000;

/// Configuration for the periodic background audit hash-chain integrity monitor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditMonitorConfig {
    /// Enables periodic incremental hash-chain verification inside `refund-worker`.
    pub enabled: bool,
    /// Seconds between verification cycles (`10..=86_400`).
    pub interval_secs: u64,
    /// Maximum audit entries checked per cycle (`100..=100_000`).
    pub max_entries_per_tick: u64,
}

impl Default for AuditMonitorConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            interval_secs: DEFAULT_AUDIT_MONITOR_INTERVAL_SECS,
            max_entries_per_tick: DEFAULT_AUDIT_MONITOR_MAX_ENTRIES_PER_TICK,
        }
    }
}

/// Optional OpenTelemetry OTLP distributed tracing configuration.
#[derive(Debug, Clone, PartialEq)]
pub struct OtelConfig {
    /// OTLP/HTTP collector endpoint (e.g. `http://otel-collector:4318/v1/traces`).
    /// `None` disables OpenTelemetry span export.
    pub otlp_endpoint: Option<String>,
    /// Optional `service.name` resource attribute override.
    pub service_name: Option<String>,
    /// Trace sampling ratio in `0.0..=1.0`.
    pub sample_ratio: f64,
}

impl Default for OtelConfig {
    fn default() -> Self {
        Self {
            otlp_endpoint: None,
            service_name: None,
            sample_ratio: 1.0,
        }
    }
}

/// Optional TOTP multi-factor authentication configuration for Ops operators.
#[derive(Debug, Clone)]
pub struct MfaConfig {
    /// Active key identifier stamped into newly encrypted `v1:<kid>:<base64>` TOTP secrets.
    pub key_id: String,
    /// Dedicated >=32-byte key encrypting stored TOTP secrets (required in production;
    /// falls back to `JWT_SECRET` in development when unset).
    pub encryption_key: Option<secrecy::SecretString>,
    /// Previous `(kid, key)` pairs kept valid for decryption during zero-downtime key rotation.
    pub previous_encryption_keys: Vec<(String, secrecy::SecretString)>,
    /// Enforces mandatory MFA enrollment for privileged human roles (`ADMIN`, `FINANCE_APPROVER`, `REFUND_REVIEWER`).
    pub require_for_privileged_roles: bool,
}

impl Default for MfaConfig {
    fn default() -> Self {
        Self {
            key_id: crate::totp::DEFAULT_MFA_KEY_ID.to_owned(),
            encryption_key: None,
            previous_encryption_keys: Vec::new(),
            require_for_privileged_roles: false,
        }
    }
}

/// Configuration for the transactional notification outbox and asynchronous relay workers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotificationOutboxConfig {
    /// Enables the notification outbox relay subsystem overall.
    pub enabled: bool,
    /// Enables the background relay loop inside `refund-api`.
    /// Defaults to `false` in production so `refund-worker` owns polling and queue-depth metrics.
    pub api_relay_enabled: bool,
    /// Seconds between relay poll ticks.
    pub poll_interval_secs: u64,
    /// Maximum outbox entries claimed per batch.
    pub batch_size: u64,
    /// Worker claim lease duration in seconds.
    pub lease_secs: i64,
    /// Initial exponential retry backoff in seconds.
    pub base_backoff_secs: u64,
    /// Maximum exponential retry backoff in seconds.
    pub max_backoff_secs: u64,
    /// Maximum failed delivery attempts before transitioning to `DEAD_LETTER`.
    pub max_attempts: i32,
    /// Retention window in days for terminal (`SENT` / `DEAD_LETTER`) outbox rows.
    pub retention_days: u64,
    /// Retention window in days for unlinked orphan case attachments and blobs.
    pub orphan_attachment_retention_days: u64,
}

impl Default for NotificationOutboxConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            api_relay_enabled: true,
            poll_interval_secs: DEFAULT_NOTIFICATION_OUTBOX_POLL_INTERVAL_SECS,
            batch_size: DEFAULT_NOTIFICATION_OUTBOX_BATCH_SIZE,
            lease_secs: DEFAULT_NOTIFICATION_OUTBOX_LEASE_SECS,
            base_backoff_secs: DEFAULT_NOTIFICATION_OUTBOX_BASE_BACKOFF_SECS,
            max_backoff_secs: DEFAULT_NOTIFICATION_OUTBOX_MAX_BACKOFF_SECS,
            max_attempts: DEFAULT_NOTIFICATION_OUTBOX_MAX_ATTEMPTS,
            retention_days: DEFAULT_NOTIFICATION_OUTBOX_RETENTION_DAYS,
            orphan_attachment_retention_days: DEFAULT_ORPHAN_ATTACHMENT_RETENTION_DAYS,
        }
    }
}
