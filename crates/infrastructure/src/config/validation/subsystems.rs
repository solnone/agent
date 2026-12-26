//! Subsystem-specific configuration validation helpers.

use domain::{RefundPolicyConfig, RefundWorkflowTimings};
use secrecy::ExposeSecret;

use crate::config::types::{
    AuditMonitorConfig, ConfigError, DatabasePoolConfig, LogFileConfig,
    MIN_SESSION_LOCK_TIMEOUT_MS, MfaConfig, NotificationOutboxConfig, OtelConfig,
};

use super::{ensure_range, validate_rotated_secret_entries};

pub(super) fn validate_log_file(log_file: &LogFileConfig) -> Result<(), ConfigError> {
    if log_file.max_files == Some(0) {
        return Err(ConfigError::InvalidValue {
            key: "LOG_MAX_FILES",
            reason: "must be greater than 0 when specified (use None for unlimited)".to_owned(),
        });
    }
    Ok(())
}

pub(super) fn validate_db_pool(pool: &DatabasePoolConfig) -> Result<(), ConfigError> {
    if pool.max_connections == 0 {
        return Err(ConfigError::InvalidValue {
            key: "DB_MAX_CONNECTIONS",
            reason: "must be greater than 0".to_owned(),
        });
    }
    if pool.min_connections > pool.max_connections {
        return Err(ConfigError::InvalidValue {
            key: "DB_MIN_CONNECTIONS",
            reason: "must be <= DB_MAX_CONNECTIONS".to_owned(),
        });
    }
    if pool.session_lock_max_connections == 0 {
        return Err(ConfigError::InvalidValue {
            key: "DB_SESSION_LOCK_MAX_CONNECTIONS",
            reason: "must be greater than 0".to_owned(),
        });
    }
    if pool.session_lock_timeout_ms < MIN_SESSION_LOCK_TIMEOUT_MS {
        return Err(ConfigError::InvalidValue {
            key: "SESSION_LOCK_TIMEOUT_MS",
            reason: format!("must be at least {MIN_SESSION_LOCK_TIMEOUT_MS}"),
        });
    }
    Ok(())
}

pub(super) fn validate_refund_policy(policy: &RefundPolicyConfig) -> Result<(), ConfigError> {
    if policy.refund_window_days <= 0 {
        return Err(ConfigError::InvalidValue {
            key: "REFUND_WINDOW_DAYS",
            reason: "must be greater than 0".to_owned(),
        });
    }
    if policy.human_review_threshold_minor <= 0 {
        return Err(ConfigError::InvalidValue {
            key: "REFUND_HUMAN_REVIEW_THRESHOLD_TWD",
            reason: "must be greater than 0".to_owned(),
        });
    }
    if policy.finance_approval_threshold_minor < policy.human_review_threshold_minor {
        return Err(ConfigError::InvalidValue {
            key: "REFUND_FINANCE_APPROVAL_THRESHOLD_TWD",
            reason: "must be >= REFUND_HUMAN_REVIEW_THRESHOLD_TWD".to_owned(),
        });
    }
    if policy.usd_human_review_threshold_minor <= 0 {
        return Err(ConfigError::InvalidValue {
            key: "REFUND_HUMAN_REVIEW_THRESHOLD_USD_CENTS",
            reason: "must be greater than 0".to_owned(),
        });
    }
    if policy.usd_finance_approval_threshold_minor < policy.usd_human_review_threshold_minor {
        return Err(ConfigError::InvalidValue {
            key: "REFUND_FINANCE_APPROVAL_THRESHOLD_USD_CENTS",
            reason: "must be >= REFUND_HUMAN_REVIEW_THRESHOLD_USD_CENTS".to_owned(),
        });
    }
    if policy.frequent_refund_threshold == 0 {
        return Err(ConfigError::InvalidValue {
            key: "REFUND_FREQUENT_THRESHOLD",
            reason: "must be greater than 0".to_owned(),
        });
    }
    Ok(())
}

pub(super) fn validate_workflow_timings(
    timings: &RefundWorkflowTimings,
) -> Result<(), ConfigError> {
    const MAX_WORKFLOW_WAIT_SECS: u64 = 604_800; // 7 days

    for (key, value, min, max) in [
        (
            "WORKFLOW_CLARIFICATION_TIMEOUT_SECS",
            timings.clarification_timeout_secs,
            1,
            MAX_WORKFLOW_WAIT_SECS,
        ),
        (
            "WORKFLOW_APPROVAL_SLA_SECS",
            timings.approval_sla_secs,
            1,
            MAX_WORKFLOW_WAIT_SECS,
        ),
        (
            "WORKFLOW_ESCALATED_APPROVAL_TIMEOUT_SECS",
            timings.escalated_approval_timeout_secs,
            1,
            MAX_WORKFLOW_WAIT_SECS,
        ),
        (
            "WORKFLOW_RECONCILE_BACKOFF_SECS",
            timings.reconcile_backoff_secs,
            1,
            3_600,
        ),
    ] {
        ensure_range(key, value, min, max)?;
    }

    for (key, value, min, max) in [
        (
            "WORKFLOW_MAX_CLARIFICATION_TURNS",
            timings.max_clarification_turns,
            1,
            50,
        ),
        (
            "WORKFLOW_MAX_REQUEST_INFO_ROUNDS",
            timings.max_request_info_rounds,
            1,
            20,
        ),
        (
            "WORKFLOW_MAX_PAYMENT_ATTEMPTS",
            timings.max_payment_attempts,
            1,
            10,
        ),
    ] {
        ensure_range(key, value, min, max)?;
    }
    Ok(())
}

pub(super) fn validate_notification_outbox(
    cfg: &NotificationOutboxConfig,
) -> Result<(), ConfigError> {
    ensure_range(
        "NOTIFICATION_OUTBOX_POLL_INTERVAL_SECS",
        cfg.poll_interval_secs,
        1,
        3_600,
    )?;
    ensure_range("NOTIFICATION_OUTBOX_BATCH_SIZE", cfg.batch_size, 1, 500)?;
    ensure_range("NOTIFICATION_OUTBOX_LEASE_SECS", cfg.lease_secs, 30, 3_600)?;
    ensure_range(
        "NOTIFICATION_OUTBOX_BASE_BACKOFF_SECS",
        cfg.base_backoff_secs,
        1,
        3_600,
    )?;
    if !(cfg.base_backoff_secs..=86_400).contains(&cfg.max_backoff_secs) {
        return Err(ConfigError::InvalidValue {
            key: "NOTIFICATION_OUTBOX_MAX_BACKOFF_SECS",
            reason: "must be between NOTIFICATION_OUTBOX_BASE_BACKOFF_SECS and 86400".to_owned(),
        });
    }
    ensure_range("NOTIFICATION_OUTBOX_MAX_ATTEMPTS", cfg.max_attempts, 1, 100)?;
    ensure_range(
        "NOTIFICATION_OUTBOX_RETENTION_DAYS",
        cfg.retention_days,
        1,
        3_650,
    )?;
    ensure_range(
        "ORPHAN_ATTACHMENT_RETENTION_DAYS",
        cfg.orphan_attachment_retention_days,
        1,
        365,
    )?;
    Ok(())
}

pub(super) fn validate_audit_monitor(cfg: &AuditMonitorConfig) -> Result<(), ConfigError> {
    ensure_range("AUDIT_MONITOR_INTERVAL_SECS", cfg.interval_secs, 10, 86_400)?;
    ensure_range(
        "AUDIT_MONITOR_MAX_ENTRIES_PER_TICK",
        cfg.max_entries_per_tick,
        100,
        100_000,
    )?;
    Ok(())
}

pub(super) fn validate_mfa_config(cfg: &MfaConfig) -> Result<(), ConfigError> {
    let trimmed_kid = cfg.key_id.trim();
    if let Err(err) = crate::totp::validate_mfa_key_id(trimmed_kid) {
        return Err(ConfigError::InvalidValue {
            key: "MFA_KEY_ID",
            reason: err.to_string(),
        });
    }
    if let Some(key) = &cfg.encryption_key
        && key.expose_secret().len() < crate::totp::MIN_MFA_ENCRYPTION_KEY_LEN
    {
        return Err(ConfigError::InsecureConfig {
            key: "MFA_ENCRYPTION_KEY",
            reason: format!(
                "must be at least {} bytes",
                crate::totp::MIN_MFA_ENCRYPTION_KEY_LEN
            ),
        });
    }
    validate_rotated_secret_entries(
        trimmed_kid,
        &cfg.previous_encryption_keys,
        "MFA_PREVIOUS_ENCRYPTION_KEYS",
        "mfa",
        crate::totp::MIN_MFA_ENCRYPTION_KEY_LEN,
        |kid| crate::totp::validate_mfa_key_id(kid).map_err(|err| err.to_string()),
    )?;
    Ok(())
}

pub(super) fn validate_otel_config(cfg: &OtelConfig) -> Result<(), ConfigError> {
    if let Some(endpoint) = cfg.otlp_endpoint.as_deref()
        && !endpoint.starts_with("http://")
        && !endpoint.starts_with("https://")
    {
        return Err(ConfigError::InvalidValue {
            key: "OTEL_EXPORTER_OTLP_ENDPOINT",
            reason: "must start with http:// or https://".to_owned(),
        });
    }
    if !cfg.sample_ratio.is_finite() || !(0.0..=1.0).contains(&cfg.sample_ratio) {
        return Err(ConfigError::InvalidValue {
            key: "OTEL_TRACE_SAMPLE_RATIO",
            reason: "must be a finite number between 0.0 and 1.0".to_owned(),
        });
    }
    Ok(())
}
