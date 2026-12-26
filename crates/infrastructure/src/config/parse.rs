//! Environment variable parsing helpers for [`super::AppConfig`].

use domain::{RefundPolicyConfig, RefundWorkflowTimings};
use secrecy::SecretString;

use super::types::{
    AppEnvironment, AttachmentStorageKind, AuditMonitorConfig, ConfigError,
    DEFAULT_AUDIT_MONITOR_INTERVAL_SECS, DEFAULT_AUDIT_MONITOR_MAX_ENTRIES_PER_TICK,
    DEFAULT_LOG_MAX_FILES, DEFAULT_NOTIFICATION_OUTBOX_BASE_BACKOFF_SECS,
    DEFAULT_NOTIFICATION_OUTBOX_BATCH_SIZE, DEFAULT_NOTIFICATION_OUTBOX_LEASE_SECS,
    DEFAULT_NOTIFICATION_OUTBOX_MAX_ATTEMPTS, DEFAULT_NOTIFICATION_OUTBOX_MAX_BACKOFF_SECS,
    DEFAULT_NOTIFICATION_OUTBOX_POLL_INTERVAL_SECS, DEFAULT_NOTIFICATION_OUTBOX_RETENTION_DAYS,
    DEFAULT_ORPHAN_ATTACHMENT_RETENTION_DAYS, DEFAULT_WORKER_METRICS_BIND_ADDR, DatabasePoolConfig,
    LlmProviderKind, LogFileConfig, LogFormat, LogRotation, MfaConfig, NotificationOutboxConfig,
    OperationalEndpointsConfig, OtelConfig, PaymentGatewayKind, TrustedProxyCidr,
};

pub(super) fn parse_trusted_proxy_cidrs<F>(get: &F) -> Result<Vec<TrustedProxyCidr>, ConfigError>
where
    F: Fn(&str) -> Option<String>,
{
    env_or_default(get, "TRUSTED_PROXY_CIDRS", "")
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(TrustedProxyCidr::parse)
        .collect()
}

pub(super) struct LlmTuning {
    pub(super) call_timeout_secs: u64,
    pub(super) max_tokens: Option<u64>,
    pub(super) max_history_turns: usize,
    pub(super) max_turn_chars: usize,
    pub(super) fallback_provider: Option<LlmProviderKind>,
}

pub(super) fn parse_llm_tuning<F>(get: &F) -> Result<LlmTuning, ConfigError>
where
    F: Fn(&str) -> Option<String>,
{
    Ok(LlmTuning {
        call_timeout_secs: parse_u64_env(
            get,
            "LLM_CALL_TIMEOUT_SECS",
            super::types::DEFAULT_LLM_CALL_TIMEOUT_SECS,
        )?,
        max_tokens: parse_optional_u64_env(get, "LLM_MAX_TOKENS")?,
        max_history_turns: parse_usize_env(
            get,
            "LLM_MAX_HISTORY_TURNS",
            super::types::DEFAULT_LLM_MAX_HISTORY_TURNS,
        )?,
        max_turn_chars: parse_usize_env(
            get,
            "LLM_MAX_TURN_CHARS",
            super::types::DEFAULT_LLM_MAX_TURN_CHARS,
        )?,
        fallback_provider: parse_optional_llm_provider(get, "LLM_FALLBACK_PROVIDER")?,
    })
}

pub(super) fn parse_cors_origins<F>(get: &F, app_env: AppEnvironment) -> Vec<String>
where
    F: Fn(&str) -> Option<String>,
{
    let default_cors = if app_env == AppEnvironment::Production {
        ""
    } else {
        "http://localhost:3000"
    };
    env_or_default(get, "CORS_ALLOWED_ORIGINS", default_cors)
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

pub(super) fn parse_app_env<F>(get: &F) -> Result<AppEnvironment, ConfigError>
where
    F: Fn(&str) -> Option<String>,
{
    match env_or_default(get, "APP_ENV", "development")
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "development" | "dev" => Ok(AppEnvironment::Development),
        "production" | "prod" => Ok(AppEnvironment::Production),
        other => Err(ConfigError::InvalidValue {
            key: "APP_ENV",
            reason: format!("unsupported environment '{other}', expected development|production"),
        }),
    }
}

pub(super) fn parse_log_format<F>(get: &F) -> Result<LogFormat, ConfigError>
where
    F: Fn(&str) -> Option<String>,
{
    match env_or_default(get, "LOG_FORMAT", "pretty")
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "pretty" => Ok(LogFormat::Pretty),
        "json" => Ok(LogFormat::Json),
        other => Err(ConfigError::InvalidValue {
            key: "LOG_FORMAT",
            reason: format!("unsupported format '{other}', expected pretty|json"),
        }),
    }
}

pub(super) fn parse_log_file_config<F>(get: &F) -> Result<LogFileConfig, ConfigError>
where
    F: Fn(&str) -> Option<String>,
{
    let dir = env_non_empty(get, "LOG_DIR");
    let rotation = parse_log_rotation(get)?;
    let max_files = match parse_usize_env(get, "LOG_MAX_FILES", DEFAULT_LOG_MAX_FILES)? {
        0 => None,
        n => Some(n),
    };

    Ok(LogFileConfig {
        dir,
        rotation,
        max_files,
    })
}

fn parse_log_rotation<F>(get: &F) -> Result<LogRotation, ConfigError>
where
    F: Fn(&str) -> Option<String>,
{
    match env_or_default(get, "LOG_ROTATION", "daily")
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "daily" => Ok(LogRotation::Daily),
        "hourly" => Ok(LogRotation::Hourly),
        "minutely" => Ok(LogRotation::Minutely),
        "never" => Ok(LogRotation::Never),
        other => Err(ConfigError::InvalidValue {
            key: "LOG_ROTATION",
            reason: format!("unsupported rotation '{other}', expected daily|hourly|minutely|never"),
        }),
    }
}

fn parse_llm_provider_str(key: &'static str, raw: &str) -> Result<LlmProviderKind, ConfigError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "mock" => Ok(LlmProviderKind::Mock),
        "openai" => Ok(LlmProviderKind::OpenAi),
        "gemini" => Ok(LlmProviderKind::Gemini),
        "sidrune" | "sidrune-ai" | "sidrune_ai" => Ok(LlmProviderKind::Sidrune),
        other => Err(ConfigError::InvalidValue {
            key,
            reason: format!("unsupported provider '{other}', expected mock|openai|gemini|sidrune"),
        }),
    }
}

pub(super) fn parse_llm_provider<F>(get: &F) -> Result<LlmProviderKind, ConfigError>
where
    F: Fn(&str) -> Option<String>,
{
    let raw = env_or_default(get, "LLM_PROVIDER", "mock");
    parse_llm_provider_str("LLM_PROVIDER", &raw)
}

pub(super) fn parse_optional_llm_provider<F>(
    get: &F,
    key: &'static str,
) -> Result<Option<LlmProviderKind>, ConfigError>
where
    F: Fn(&str) -> Option<String>,
{
    match env_non_empty(get, key) {
        None => Ok(None),
        Some(raw) => parse_llm_provider_str(key, &raw).map(Some),
    }
}

pub(super) fn parse_payment_gateway_provider<F>(get: &F) -> Result<PaymentGatewayKind, ConfigError>
where
    F: Fn(&str) -> Option<String>,
{
    match env_or_default(get, "PAYMENT_GATEWAY_PROVIDER", "mock")
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "mock" => Ok(PaymentGatewayKind::Mock),
        "http" => Ok(PaymentGatewayKind::Http),
        other => Err(ConfigError::InvalidValue {
            key: "PAYMENT_GATEWAY_PROVIDER",
            reason: format!("unsupported provider '{other}', expected mock|http"),
        }),
    }
}

pub(super) fn parse_attachment_storage_provider<F>(
    get: &F,
) -> Result<AttachmentStorageKind, ConfigError>
where
    F: Fn(&str) -> Option<String>,
{
    match env_or_default(get, "ATTACHMENT_STORAGE_PROVIDER", "local")
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "local" => Ok(AttachmentStorageKind::Local),
        "s3" => Ok(AttachmentStorageKind::S3),
        other => Err(ConfigError::InvalidValue {
            key: "ATTACHMENT_STORAGE_PROVIDER",
            reason: format!("unsupported provider '{other}', expected local|s3"),
        }),
    }
}

pub(super) fn env_or_default<F>(get: &F, key: &str, default: &str) -> String
where
    F: Fn(&str) -> Option<String>,
{
    env_non_empty(get, key).unwrap_or_else(|| default.to_owned())
}

pub(super) fn env_non_empty<F>(get: &F, key: &str) -> Option<String>
where
    F: Fn(&str) -> Option<String>,
{
    get(key).and_then(|v| {
        let trimmed = v.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_owned())
        }
    })
}

pub(super) fn parse_bool_env<F>(
    get: &F,
    key: &'static str,
    default: bool,
) -> Result<bool, ConfigError>
where
    F: Fn(&str) -> Option<String>,
{
    match env_non_empty(get, key) {
        None => Ok(default),
        Some(raw) => match raw.trim().to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" => Ok(true),
            "false" | "0" | "no" => Ok(false),
            _ => Err(ConfigError::InvalidValue {
                key,
                reason: format!("invalid boolean '{raw}'"),
            }),
        },
    }
}

pub(super) fn parse_i64_env<F>(get: &F, key: &'static str, default: i64) -> Result<i64, ConfigError>
where
    F: Fn(&str) -> Option<String>,
{
    match env_non_empty(get, key) {
        None => Ok(default),
        Some(raw) => raw.parse::<i64>().map_err(|_| ConfigError::InvalidValue {
            key,
            reason: format!("invalid integer '{raw}'"),
        }),
    }
}

pub(super) fn parse_u32_env<F>(get: &F, key: &'static str, default: u32) -> Result<u32, ConfigError>
where
    F: Fn(&str) -> Option<String>,
{
    match env_non_empty(get, key) {
        None => Ok(default),
        Some(raw) => raw.parse::<u32>().map_err(|_| ConfigError::InvalidValue {
            key,
            reason: format!("invalid unsigned integer '{raw}'"),
        }),
    }
}

pub(super) fn parse_u16_env<F>(get: &F, key: &'static str, default: u16) -> Result<u16, ConfigError>
where
    F: Fn(&str) -> Option<String>,
{
    match env_non_empty(get, key) {
        None => Ok(default),
        Some(raw) => raw.parse::<u16>().map_err(|_| ConfigError::InvalidValue {
            key,
            reason: format!("invalid unsigned integer '{raw}'"),
        }),
    }
}

pub(super) fn parse_u64_env<F>(get: &F, key: &'static str, default: u64) -> Result<u64, ConfigError>
where
    F: Fn(&str) -> Option<String>,
{
    match env_non_empty(get, key) {
        None => Ok(default),
        Some(raw) => raw.parse::<u64>().map_err(|_| ConfigError::InvalidValue {
            key,
            reason: format!("invalid unsigned integer '{raw}'"),
        }),
    }
}

pub(super) fn parse_optional_u64_env<F>(
    get: &F,
    key: &'static str,
) -> Result<Option<u64>, ConfigError>
where
    F: Fn(&str) -> Option<String>,
{
    match env_non_empty(get, key) {
        None => Ok(None),
        Some(raw) => match raw.parse::<u64>().map_err(|_| ConfigError::InvalidValue {
            key,
            reason: format!("invalid unsigned integer '{raw}'"),
        })? {
            0 => Ok(None),
            value => Ok(Some(value)),
        },
    }
}

pub(super) fn parse_usize_env<F>(
    get: &F,
    key: &'static str,
    default: usize,
) -> Result<usize, ConfigError>
where
    F: Fn(&str) -> Option<String>,
{
    match env_non_empty(get, key) {
        None => Ok(default),
        Some(raw) => raw.parse::<usize>().map_err(|_| ConfigError::InvalidValue {
            key,
            reason: format!("invalid unsigned integer '{raw}'"),
        }),
    }
}

pub(super) fn parse_db_pool_config<F>(get: &F) -> Result<DatabasePoolConfig, ConfigError>
where
    F: Fn(&str) -> Option<String>,
{
    let defaults = DatabasePoolConfig::default();
    Ok(DatabasePoolConfig {
        max_connections: parse_u32_env(get, "DB_MAX_CONNECTIONS", defaults.max_connections)?,
        min_connections: parse_u32_env(get, "DB_MIN_CONNECTIONS", defaults.min_connections)?,
        session_lock_max_connections: parse_u32_env(
            get,
            "DB_SESSION_LOCK_MAX_CONNECTIONS",
            defaults.session_lock_max_connections,
        )?,
        session_lock_timeout_ms: parse_u64_env(
            get,
            "SESSION_LOCK_TIMEOUT_MS",
            defaults.session_lock_timeout_ms,
        )?,
    })
}

pub(super) fn parse_worker_metrics_bind_addr<F>(get: &F) -> Option<String>
where
    F: Fn(&str) -> Option<String>,
{
    match env_non_empty(get, "WORKER_METRICS_BIND_ADDR") {
        None => Some(DEFAULT_WORKER_METRICS_BIND_ADDR.to_owned()),
        Some(raw) => match raw.to_ascii_lowercase().as_str() {
            "disabled" | "none" | "off" => None,
            _ => Some(raw),
        },
    }
}

fn parse_keyed_secrets<F>(
    get: &F,
    key: &'static str,
) -> Result<Vec<(String, SecretString)>, ConfigError>
where
    F: Fn(&str) -> Option<String>,
{
    let Some(raw) = env_non_empty(get, key) else {
        return Ok(Vec::new());
    };
    let mut entries = Vec::new();
    for item in raw.split(',') {
        let trimmed = item.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((kid, secret)) = trimmed.split_once('=') else {
            return Err(ConfigError::InvalidValue {
                key,
                reason: "entries must be formatted as 'kid=secret'".to_owned(),
            });
        };
        let kid = kid.trim();
        let secret = secret.trim();
        if kid.is_empty() || secret.is_empty() {
            return Err(ConfigError::InvalidValue {
                key,
                reason: "both kid and secret must be non-empty".to_owned(),
            });
        }
        entries.push((kid.to_owned(), SecretString::from(secret.to_owned())));
    }
    Ok(entries)
}

pub(super) fn parse_jwt_previous_secrets<F>(
    get: &F,
) -> Result<Vec<(String, SecretString)>, ConfigError>
where
    F: Fn(&str) -> Option<String>,
{
    parse_keyed_secrets(get, "JWT_PREVIOUS_SECRETS")
}

pub(super) fn parse_operational_endpoints<F>(
    get: &F,
    app_env: AppEnvironment,
) -> Result<OperationalEndpointsConfig, ConfigError>
where
    F: Fn(&str) -> Option<String>,
{
    let defaults = OperationalEndpointsConfig::for_environment(app_env);
    Ok(OperationalEndpointsConfig {
        swagger_ui: parse_bool_env(get, "ENABLE_SWAGGER_UI", defaults.swagger_ui)?,
        metrics: parse_bool_env(get, "ENABLE_METRICS_ENDPOINT", defaults.metrics)?,
        ops_dashboard: parse_bool_env(get, "ENABLE_OPS_DASHBOARD", defaults.ops_dashboard)?,
    })
}

pub(super) fn parse_refund_policy<F>(get: &F) -> Result<RefundPolicyConfig, ConfigError>
where
    F: Fn(&str) -> Option<String>,
{
    let default_policy = RefundPolicyConfig::default();
    Ok(RefundPolicyConfig {
        refund_window_days: parse_i64_env(
            get,
            "REFUND_WINDOW_DAYS",
            default_policy.refund_window_days,
        )?,
        human_review_threshold_minor: parse_i64_env(
            get,
            "REFUND_HUMAN_REVIEW_THRESHOLD_TWD",
            default_policy.human_review_threshold_minor,
        )?,
        finance_approval_threshold_minor: parse_i64_env(
            get,
            "REFUND_FINANCE_APPROVAL_THRESHOLD_TWD",
            default_policy.finance_approval_threshold_minor,
        )?,
        usd_human_review_threshold_minor: parse_i64_env(
            get,
            "REFUND_HUMAN_REVIEW_THRESHOLD_USD_CENTS",
            default_policy.usd_human_review_threshold_minor,
        )?,
        usd_finance_approval_threshold_minor: parse_i64_env(
            get,
            "REFUND_FINANCE_APPROVAL_THRESHOLD_USD_CENTS",
            default_policy.usd_finance_approval_threshold_minor,
        )?,
        frequent_refund_threshold: parse_u32_env(
            get,
            "REFUND_FREQUENT_THRESHOLD",
            default_policy.frequent_refund_threshold,
        )?,
    })
}

pub(super) fn parse_workflow_timings<F>(get: &F) -> Result<RefundWorkflowTimings, ConfigError>
where
    F: Fn(&str) -> Option<String>,
{
    let defaults = RefundWorkflowTimings::default();
    Ok(RefundWorkflowTimings {
        clarification_timeout_secs: parse_u64_env(
            get,
            "WORKFLOW_CLARIFICATION_TIMEOUT_SECS",
            defaults.clarification_timeout_secs,
        )?,
        approval_sla_secs: parse_u64_env(
            get,
            "WORKFLOW_APPROVAL_SLA_SECS",
            defaults.approval_sla_secs,
        )?,
        escalated_approval_timeout_secs: parse_u64_env(
            get,
            "WORKFLOW_ESCALATED_APPROVAL_TIMEOUT_SECS",
            defaults.escalated_approval_timeout_secs,
        )?,
        reconcile_backoff_secs: parse_u64_env(
            get,
            "WORKFLOW_RECONCILE_BACKOFF_SECS",
            defaults.reconcile_backoff_secs,
        )?,
        max_clarification_turns: parse_u32_env(
            get,
            "WORKFLOW_MAX_CLARIFICATION_TURNS",
            defaults.max_clarification_turns,
        )?,
        max_request_info_rounds: parse_u32_env(
            get,
            "WORKFLOW_MAX_REQUEST_INFO_ROUNDS",
            defaults.max_request_info_rounds,
        )?,
        max_payment_attempts: parse_u32_env(
            get,
            "WORKFLOW_MAX_PAYMENT_ATTEMPTS",
            defaults.max_payment_attempts,
        )?,
    })
}

pub(super) fn parse_notification_outbox_config<F>(
    get: &F,
    app_env: AppEnvironment,
) -> Result<NotificationOutboxConfig, ConfigError>
where
    F: Fn(&str) -> Option<String>,
{
    let max_attempts_i64 = parse_i64_env(
        get,
        "NOTIFICATION_OUTBOX_MAX_ATTEMPTS",
        i64::from(DEFAULT_NOTIFICATION_OUTBOX_MAX_ATTEMPTS),
    )?;
    let max_attempts = i32::try_from(max_attempts_i64).map_err(|_| ConfigError::InvalidValue {
        key: "NOTIFICATION_OUTBOX_MAX_ATTEMPTS",
        reason: "must fit in signed 32-bit integer".to_owned(),
    })?;
    Ok(NotificationOutboxConfig {
        enabled: parse_bool_env(get, "NOTIFICATION_OUTBOX_ENABLED", true)?,
        api_relay_enabled: parse_bool_env(
            get,
            "NOTIFICATION_OUTBOX_API_RELAY_ENABLED",
            app_env != AppEnvironment::Production,
        )?,
        poll_interval_secs: parse_u64_env(
            get,
            "NOTIFICATION_OUTBOX_POLL_INTERVAL_SECS",
            DEFAULT_NOTIFICATION_OUTBOX_POLL_INTERVAL_SECS,
        )?,
        batch_size: parse_u64_env(
            get,
            "NOTIFICATION_OUTBOX_BATCH_SIZE",
            DEFAULT_NOTIFICATION_OUTBOX_BATCH_SIZE,
        )?,
        lease_secs: parse_i64_env(
            get,
            "NOTIFICATION_OUTBOX_LEASE_SECS",
            DEFAULT_NOTIFICATION_OUTBOX_LEASE_SECS,
        )?,
        base_backoff_secs: parse_u64_env(
            get,
            "NOTIFICATION_OUTBOX_BASE_BACKOFF_SECS",
            DEFAULT_NOTIFICATION_OUTBOX_BASE_BACKOFF_SECS,
        )?,
        max_backoff_secs: parse_u64_env(
            get,
            "NOTIFICATION_OUTBOX_MAX_BACKOFF_SECS",
            DEFAULT_NOTIFICATION_OUTBOX_MAX_BACKOFF_SECS,
        )?,
        max_attempts,
        retention_days: parse_u64_env(
            get,
            "NOTIFICATION_OUTBOX_RETENTION_DAYS",
            DEFAULT_NOTIFICATION_OUTBOX_RETENTION_DAYS,
        )?,
        orphan_attachment_retention_days: parse_u64_env(
            get,
            "ORPHAN_ATTACHMENT_RETENTION_DAYS",
            DEFAULT_ORPHAN_ATTACHMENT_RETENTION_DAYS,
        )?,
    })
}

pub(super) fn parse_audit_monitor_config<F>(get: &F) -> Result<AuditMonitorConfig, ConfigError>
where
    F: Fn(&str) -> Option<String>,
{
    Ok(AuditMonitorConfig {
        enabled: parse_bool_env(get, "AUDIT_MONITOR_ENABLED", true)?,
        interval_secs: parse_u64_env(
            get,
            "AUDIT_MONITOR_INTERVAL_SECS",
            DEFAULT_AUDIT_MONITOR_INTERVAL_SECS,
        )?,
        max_entries_per_tick: parse_u64_env(
            get,
            "AUDIT_MONITOR_MAX_ENTRIES_PER_TICK",
            DEFAULT_AUDIT_MONITOR_MAX_ENTRIES_PER_TICK,
        )?,
    })
}

pub(super) fn parse_mfa_config<F>(get: &F) -> Result<MfaConfig, ConfigError>
where
    F: Fn(&str) -> Option<String>,
{
    Ok(MfaConfig {
        key_id: env_or_default(get, "MFA_KEY_ID", crate::totp::DEFAULT_MFA_KEY_ID),
        encryption_key: env_non_empty(get, "MFA_ENCRYPTION_KEY").map(SecretString::from),
        previous_encryption_keys: parse_keyed_secrets(get, "MFA_PREVIOUS_ENCRYPTION_KEYS")?,
        require_for_privileged_roles: parse_bool_env(
            get,
            "REQUIRE_MFA_FOR_PRIVILEGED_ROLES",
            false,
        )?,
    })
}

pub(super) fn parse_otel_config<F>(get: &F) -> Result<OtelConfig, ConfigError>
where
    F: Fn(&str) -> Option<String>,
{
    let sample_ratio = match env_non_empty(get, "OTEL_TRACE_SAMPLE_RATIO") {
        None => 1.0,
        Some(raw) => raw.parse::<f64>().map_err(|_| ConfigError::InvalidValue {
            key: "OTEL_TRACE_SAMPLE_RATIO",
            reason: format!("invalid floating-point number '{raw}'"),
        })?,
    };
    Ok(OtelConfig {
        otlp_endpoint: env_non_empty(get, "OTEL_EXPORTER_OTLP_ENDPOINT"),
        service_name: env_non_empty(get, "OTEL_SERVICE_NAME"),
        sample_ratio,
    })
}
