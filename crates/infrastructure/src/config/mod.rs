//! Typed application configuration loaded from environment variables.

mod parse;
mod types;
mod validation;

#[cfg(test)]
mod tests;

use std::env;

use domain::{RefundPolicyConfig, RefundWorkflowTimings};
use secrecy::SecretString;

use parse::{
    env_non_empty, env_or_default, parse_app_env, parse_attachment_storage_provider,
    parse_audit_monitor_config, parse_bool_env, parse_cors_origins, parse_db_pool_config,
    parse_jwt_previous_secrets, parse_llm_provider, parse_llm_tuning, parse_log_file_config,
    parse_log_format, parse_mfa_config, parse_notification_outbox_config,
    parse_operational_endpoints, parse_otel_config, parse_payment_gateway_provider,
    parse_refund_policy, parse_trusted_proxy_cidrs, parse_u16_env, parse_worker_metrics_bind_addr,
    parse_workflow_timings,
};
pub use types::{
    AppEnvironment, AttachmentStorageKind, AuditMonitorConfig, ConfigError,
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

pub(super) const DEV_JWT_DEFAULT: &str = "dev-only-change-in-production-32bytes-min";
pub(super) const DEV_LINE_SECRET_DEFAULT: &str = "dev-line-secret";

/// Centralized configuration shared across API and Temporal Worker binaries.
#[derive(Debug, Clone)]
pub struct AppConfig {
    pub app_env: AppEnvironment,
    pub database_url: SecretString,
    pub run_migrations_on_startup: bool,
    pub db_pool: DatabasePoolConfig,
    pub api_bind_addr: String,
    pub worker_metrics_bind_addr: Option<String>,
    pub metrics_bearer_token: Option<SecretString>,
    pub temporal_enabled: bool,
    pub temporal_target_url: String,
    pub temporal_namespace: String,
    pub temporal_task_queue: String,
    pub jwt_key_id: String,
    pub jwt_secret: SecretString,
    pub jwt_previous_secrets: Vec<(String, SecretString)>,
    pub mfa: MfaConfig,
    pub line_channel_secret: SecretString,
    pub line_channel_access_token: SecretString,
    pub llm_provider: LlmProviderKind,
    pub openai_api_key: Option<SecretString>,
    pub openai_model: String,
    pub gemini_api_key: Option<SecretString>,
    pub gemini_model: String,
    pub sidrune_api_key: Option<SecretString>,
    pub sidrune_base_url: String,
    pub sidrune_model: String,
    pub llm_call_timeout_secs: u64,
    pub llm_max_tokens: Option<u64>,
    pub llm_max_history_turns: usize,
    pub llm_max_turn_chars: usize,
    pub llm_fallback_provider: Option<LlmProviderKind>,
    pub payment_gateway_provider: PaymentGatewayKind,
    pub payment_gateway_base_url: Option<String>,
    pub payment_gateway_api_key: Option<SecretString>,
    pub attachment_storage_provider: AttachmentStorageKind,
    pub attachment_storage_dir: String,
    pub attachment_s3_endpoint: Option<String>,
    pub attachment_s3_bucket: Option<String>,
    pub attachment_s3_region: String,
    pub attachment_s3_access_key_id: Option<SecretString>,
    pub attachment_s3_secret_access_key: Option<SecretString>,
    pub audit_chain_shards: u16,
    pub audit_hmac_key: Option<SecretString>,
    pub audit_monitor: AuditMonitorConfig,
    pub enable_line_simulator: bool,
    pub operational_endpoints: OperationalEndpointsConfig,
    pub refund_policy: RefundPolicyConfig,
    pub workflow_timings: RefundWorkflowTimings,
    pub notification_outbox: NotificationOutboxConfig,
    pub cors_allowed_origins: Vec<String>,
    pub trusted_proxy_cidrs: Vec<TrustedProxyCidr>,
    pub log_format: LogFormat,
    pub log_file: LogFileConfig,
    pub otel: OtelConfig,
}

impl AppConfig {
    /// Loads configuration from `.env` (if present) and process environment variables.
    pub fn from_env() -> Result<Self, ConfigError> {
        let _ = dotenvy::dotenv();
        Self::from_lookup(|key| env::var(key).ok())
    }

    /// Loads configuration from a custom environment variable lookup closure.
    pub fn from_lookup<F>(get: F) -> Result<Self, ConfigError>
    where
        F: Fn(&str) -> Option<String>,
    {
        let app_env = parse_app_env(&get)?;
        let llm_tuning = parse_llm_tuning(&get)?;
        let config = Self {
            app_env,
            database_url: SecretString::from(env_or_default(
                &get,
                "DATABASE_URL",
                "postgres://refund_agent:refund_agent_dev@localhost:5432/refund_agent",
            )),
            run_migrations_on_startup: parse_bool_env(&get, "RUN_MIGRATIONS_ON_STARTUP", true)?,
            db_pool: parse_db_pool_config(&get)?,
            api_bind_addr: env_or_default(&get, "API_BIND_ADDR", "0.0.0.0:3000"),
            worker_metrics_bind_addr: parse_worker_metrics_bind_addr(&get),
            metrics_bearer_token: env_non_empty(&get, "METRICS_BEARER_TOKEN")
                .map(SecretString::from),
            temporal_enabled: parse_bool_env(
                &get,
                "TEMPORAL_ENABLED",
                app_env == AppEnvironment::Production,
            )?,
            temporal_target_url: env_or_default(
                &get,
                "TEMPORAL_TARGET_URL",
                "http://localhost:7233",
            ),
            temporal_namespace: env_or_default(&get, "TEMPORAL_NAMESPACE", "default"),
            temporal_task_queue: env_or_default(
                &get,
                "TEMPORAL_TASK_QUEUE",
                "refund-workflow-queue",
            ),
            jwt_key_id: env_or_default(&get, "JWT_KEY_ID", crate::auth::DEFAULT_JWT_KEY_ID),
            jwt_secret: SecretString::from(env_or_default(&get, "JWT_SECRET", DEV_JWT_DEFAULT)),
            jwt_previous_secrets: parse_jwt_previous_secrets(&get)?,
            mfa: parse_mfa_config(&get)?,
            line_channel_secret: SecretString::from(env_or_default(
                &get,
                "LINE_CHANNEL_SECRET",
                DEV_LINE_SECRET_DEFAULT,
            )),
            line_channel_access_token: SecretString::from(env_or_default(
                &get,
                "LINE_CHANNEL_ACCESS_TOKEN",
                "",
            )),
            llm_provider: parse_llm_provider(&get)?,
            openai_api_key: env_non_empty(&get, "OPENAI_API_KEY").map(SecretString::from),
            openai_model: env_or_default(&get, "OPENAI_MODEL", "gpt-6-luna"),
            gemini_api_key: env_non_empty(&get, "GEMINI_API_KEY").map(SecretString::from),
            gemini_model: env_or_default(&get, "GEMINI_MODEL", "gemini-3.5-flash-lite"),
            sidrune_api_key: env_non_empty(&get, "SIDRUNE_API_KEY").map(SecretString::from),
            sidrune_base_url: env_or_default(
                &get,
                "SIDRUNE_BASE_URL",
                "https://global.sidrune.ai/v1",
            ),
            sidrune_model: env_or_default(&get, "SIDRUNE_MODEL", "gpt-5.4-mini"),
            llm_call_timeout_secs: llm_tuning.call_timeout_secs,
            llm_max_tokens: llm_tuning.max_tokens,
            llm_max_history_turns: llm_tuning.max_history_turns,
            llm_max_turn_chars: llm_tuning.max_turn_chars,
            llm_fallback_provider: llm_tuning.fallback_provider,
            payment_gateway_provider: parse_payment_gateway_provider(&get)?,
            payment_gateway_base_url: env_non_empty(&get, "PAYMENT_GATEWAY_BASE_URL"),
            payment_gateway_api_key: env_non_empty(&get, "PAYMENT_GATEWAY_API_KEY")
                .map(SecretString::from),
            attachment_storage_provider: parse_attachment_storage_provider(&get)?,
            attachment_storage_dir: env_or_default(
                &get,
                "ATTACHMENT_STORAGE_DIR",
                "./data/attachments",
            ),
            attachment_s3_endpoint: env_non_empty(&get, "ATTACHMENT_S3_ENDPOINT"),
            attachment_s3_bucket: env_non_empty(&get, "ATTACHMENT_S3_BUCKET"),
            attachment_s3_region: env_or_default(&get, "ATTACHMENT_S3_REGION", "auto"),
            attachment_s3_access_key_id: env_non_empty(&get, "ATTACHMENT_S3_ACCESS_KEY_ID")
                .map(SecretString::from),
            attachment_s3_secret_access_key: env_non_empty(&get, "ATTACHMENT_S3_SECRET_ACCESS_KEY")
                .map(SecretString::from),
            audit_chain_shards: parse_u16_env(&get, "AUDIT_CHAIN_SHARDS", 1)?,
            audit_hmac_key: env_non_empty(&get, "AUDIT_HMAC_KEY").map(SecretString::from),
            audit_monitor: parse_audit_monitor_config(&get)?,
            enable_line_simulator: parse_bool_env(
                &get,
                "ENABLE_LINE_SIMULATOR",
                app_env != AppEnvironment::Production,
            )?,
            operational_endpoints: parse_operational_endpoints(&get, app_env)?,
            refund_policy: parse_refund_policy(&get)?,
            workflow_timings: parse_workflow_timings(&get)?,
            notification_outbox: parse_notification_outbox_config(&get, app_env)?,
            cors_allowed_origins: parse_cors_origins(&get, app_env),
            trusted_proxy_cidrs: parse_trusted_proxy_cidrs(&get)?,
            log_format: parse_log_format(&get)?,
            log_file: parse_log_file_config(&get)?,
            otel: parse_otel_config(&get)?,
        };
        config.validate()?;
        Ok(config)
    }

    /// Returns the dedicated `MFA_ENCRYPTION_KEY` when configured, falling back to `JWT_SECRET`.
    pub fn effective_mfa_encryption_key(&self) -> &SecretString {
        self.mfa.encryption_key.as_ref().unwrap_or(&self.jwt_secret)
    }
}
