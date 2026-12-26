//! Security and invariant validation for [`AppConfig`].

use std::collections::HashSet;
use std::net::SocketAddr;

use domain::{RefundPolicyConfig, RefundWorkflowTimings};
use secrecy::ExposeSecret;

use crate::auth::MIN_JWT_SECRET_LEN;

use super::{
    AppConfig, DEV_JWT_DEFAULT, DEV_LINE_SECRET_DEFAULT,
    types::{
        AppEnvironment, AttachmentStorageKind, AuditMonitorConfig, ConfigError, DatabasePoolConfig,
        LlmProviderKind, LogFileConfig, MAX_LLM_CALL_TIMEOUT_SECS, MAX_LLM_MAX_HISTORY_TURNS,
        MAX_LLM_MAX_TOKENS, MAX_LLM_MAX_TURN_CHARS, MIN_LLM_CALL_TIMEOUT_SECS,
        MIN_LLM_MAX_HISTORY_TURNS, MIN_LLM_MAX_TOKENS, MIN_LLM_MAX_TURN_CHARS,
        MIN_SESSION_LOCK_TIMEOUT_MS, MfaConfig, NotificationOutboxConfig, OtelConfig,
        PaymentGatewayKind,
    },
};

impl AppConfig {
    /// Enforces baseline secret length and strict production security invariants.
    pub fn validate(&self) -> Result<(), ConfigError> {
        validate_refund_policy(&self.refund_policy)?;
        validate_workflow_timings(&self.workflow_timings)?;
        validate_db_pool(&self.db_pool)?;
        validate_log_file(&self.log_file)?;
        validate_notification_outbox(&self.notification_outbox)?;
        validate_audit_monitor(&self.audit_monitor)?;
        validate_otel_config(&self.otel)?;
        self.validate_llm_config()?;
        if self.api_bind_addr.parse::<SocketAddr>().is_err() {
            return Err(ConfigError::InvalidValue {
                key: "API_BIND_ADDR",
                reason: format!("invalid socket address '{}'", self.api_bind_addr),
            });
        }
        if let Some(addr) = self.worker_metrics_bind_addr.as_deref()
            && addr.parse::<SocketAddr>().is_err()
        {
            return Err(ConfigError::InvalidValue {
                key: "WORKER_METRICS_BIND_ADDR",
                reason: format!("invalid socket address '{addr}'"),
            });
        }
        if self.audit_chain_shards == 0
            || self.audit_chain_shards > crate::audit::MAX_AUDIT_CHAIN_SHARDS
        {
            return Err(ConfigError::InvalidValue {
                key: "AUDIT_CHAIN_SHARDS",
                reason: format!(
                    "must be between 1 and {}",
                    crate::audit::MAX_AUDIT_CHAIN_SHARDS
                ),
            });
        }

        self.validate_security_keys()?;
        self.validate_payment_gateway()?;
        self.validate_attachment_storage()?;

        if self.app_env == AppEnvironment::Production {
            self.validate_production()?;
        }

        Ok(())
    }

    fn validate_security_keys(&self) -> Result<(), ConfigError> {
        if self.jwt_key_id.trim().is_empty() {
            return Err(ConfigError::InvalidValue {
                key: "JWT_KEY_ID",
                reason: "must not be empty".to_owned(),
            });
        }
        if self.jwt_secret.expose_secret().len() < MIN_JWT_SECRET_LEN {
            return Err(ConfigError::InsecureConfig {
                key: "JWT_SECRET",
                reason: format!("must be at least {MIN_JWT_SECRET_LEN} bytes"),
            });
        }
        let mut seen_kids = HashSet::with_capacity(self.jwt_previous_secrets.len() + 1);
        seen_kids.insert(self.jwt_key_id.trim());
        for (kid, secret) in &self.jwt_previous_secrets {
            let trimmed_kid = kid.trim();
            if trimmed_kid.is_empty() {
                return Err(ConfigError::InvalidValue {
                    key: "JWT_PREVIOUS_SECRETS",
                    reason: "key id must not be empty".to_owned(),
                });
            }
            if !seen_kids.insert(trimmed_kid) {
                return Err(ConfigError::InvalidValue {
                    key: "JWT_PREVIOUS_SECRETS",
                    reason: format!("duplicate jwt key id '{trimmed_kid}'"),
                });
            }
            if secret.expose_secret().len() < MIN_JWT_SECRET_LEN {
                return Err(ConfigError::InsecureConfig {
                    key: "JWT_PREVIOUS_SECRETS",
                    reason: format!(
                        "secret for key '{trimmed_kid}' must be at least {MIN_JWT_SECRET_LEN} bytes"
                    ),
                });
            }
        }
        validate_mfa_config(&self.mfa)?;
        if let Some(key) = &self.audit_hmac_key
            && key.expose_secret().len() < crate::audit::MIN_AUDIT_HMAC_KEY_LEN
        {
            return Err(ConfigError::InsecureConfig {
                key: "AUDIT_HMAC_KEY",
                reason: format!(
                    "must be at least {} bytes",
                    crate::audit::MIN_AUDIT_HMAC_KEY_LEN
                ),
            });
        }
        if let Some(token) = &self.metrics_bearer_token
            && token.expose_secret().len() < crate::auth::MIN_METRICS_TOKEN_LEN
        {
            return Err(ConfigError::InsecureConfig {
                key: "METRICS_BEARER_TOKEN",
                reason: format!(
                    "must be at least {} bytes",
                    crate::auth::MIN_METRICS_TOKEN_LEN
                ),
            });
        }
        Ok(())
    }

    fn validate_llm_config(&self) -> Result<(), ConfigError> {
        if !(MIN_LLM_CALL_TIMEOUT_SECS..=MAX_LLM_CALL_TIMEOUT_SECS)
            .contains(&self.llm_call_timeout_secs)
        {
            return Err(ConfigError::InvalidValue {
                key: "LLM_CALL_TIMEOUT_SECS",
                reason: format!(
                    "must be between {MIN_LLM_CALL_TIMEOUT_SECS} and {MAX_LLM_CALL_TIMEOUT_SECS}"
                ),
            });
        }
        if let Some(max_tokens) = self.llm_max_tokens
            && !(MIN_LLM_MAX_TOKENS..=MAX_LLM_MAX_TOKENS).contains(&max_tokens)
        {
            return Err(ConfigError::InvalidValue {
                key: "LLM_MAX_TOKENS",
                reason: format!("must be between {MIN_LLM_MAX_TOKENS} and {MAX_LLM_MAX_TOKENS}"),
            });
        }
        if !(MIN_LLM_MAX_HISTORY_TURNS..=MAX_LLM_MAX_HISTORY_TURNS)
            .contains(&self.llm_max_history_turns)
        {
            return Err(ConfigError::InvalidValue {
                key: "LLM_MAX_HISTORY_TURNS",
                reason: format!(
                    "must be between {MIN_LLM_MAX_HISTORY_TURNS} and {MAX_LLM_MAX_HISTORY_TURNS}"
                ),
            });
        }
        if !(MIN_LLM_MAX_TURN_CHARS..=MAX_LLM_MAX_TURN_CHARS).contains(&self.llm_max_turn_chars) {
            return Err(ConfigError::InvalidValue {
                key: "LLM_MAX_TURN_CHARS",
                reason: format!(
                    "must be between {MIN_LLM_MAX_TURN_CHARS} and {MAX_LLM_MAX_TURN_CHARS}"
                ),
            });
        }
        if self.llm_fallback_provider == Some(self.llm_provider) {
            return Err(ConfigError::InvalidValue {
                key: "LLM_FALLBACK_PROVIDER",
                reason: "must differ from LLM_PROVIDER".to_owned(),
            });
        }
        if self.llm_provider == LlmProviderKind::Sidrune
            || self.llm_fallback_provider == Some(LlmProviderKind::Sidrune)
        {
            self.validate_service_url("SIDRUNE_BASE_URL", Some(&self.sidrune_base_url))?;
        }
        Ok(())
    }

    fn validate_payment_gateway(&self) -> Result<(), ConfigError> {
        if self.payment_gateway_provider != PaymentGatewayKind::Http {
            return Ok(());
        }
        self.validate_service_url(
            "PAYMENT_GATEWAY_BASE_URL",
            self.payment_gateway_base_url.as_deref(),
        )?;
        if self.payment_gateway_api_key.is_none() {
            return Err(ConfigError::MissingEnv("PAYMENT_GATEWAY_API_KEY"));
        }
        Ok(())
    }

    fn validate_attachment_storage(&self) -> Result<(), ConfigError> {
        if self.attachment_storage_provider != AttachmentStorageKind::S3 {
            return Ok(());
        }
        self.validate_service_url(
            "ATTACHMENT_S3_ENDPOINT",
            self.attachment_s3_endpoint.as_deref(),
        )?;
        if self.attachment_s3_bucket.is_none() {
            return Err(ConfigError::MissingEnv("ATTACHMENT_S3_BUCKET"));
        }
        if self.attachment_s3_access_key_id.is_none() {
            return Err(ConfigError::MissingEnv("ATTACHMENT_S3_ACCESS_KEY_ID"));
        }
        if self.attachment_s3_secret_access_key.is_none() {
            return Err(ConfigError::MissingEnv("ATTACHMENT_S3_SECRET_ACCESS_KEY"));
        }
        Ok(())
    }

    fn validate_service_url(
        &self,
        key: &'static str,
        url: Option<&str>,
    ) -> Result<(), ConfigError> {
        match url {
            Some(u) if u.starts_with("https://") => Ok(()),
            Some(u) if u.starts_with("http://") => {
                if self.app_env == AppEnvironment::Production {
                    return Err(ConfigError::InsecureConfig {
                        key,
                        reason: "must use https:// in production".to_owned(),
                    });
                }
                Ok(())
            }
            Some(_) => Err(ConfigError::InvalidValue {
                key,
                reason: "must start with http:// or https://".to_owned(),
            }),
            None => Err(ConfigError::MissingEnv(key)),
        }
    }

    fn validate_production(&self) -> Result<(), ConfigError> {
        if self.jwt_secret.expose_secret() == DEV_JWT_DEFAULT {
            return Err(ConfigError::InsecureConfig {
                key: "JWT_SECRET",
                reason: "default development JWT secret is forbidden in production".to_owned(),
            });
        }
        if self
            .jwt_previous_secrets
            .iter()
            .any(|(_, secret)| secret.expose_secret() == DEV_JWT_DEFAULT)
        {
            return Err(ConfigError::InsecureConfig {
                key: "JWT_PREVIOUS_SECRETS",
                reason: "default development JWT secret is forbidden in production".to_owned(),
            });
        }
        let line_secret = self.line_channel_secret.expose_secret();
        if line_secret.trim().is_empty() || line_secret == DEV_LINE_SECRET_DEFAULT {
            return Err(ConfigError::InsecureConfig {
                key: "LINE_CHANNEL_SECRET",
                reason: "non-default LINE_CHANNEL_SECRET is required in production".to_owned(),
            });
        }
        if self.enable_line_simulator {
            return Err(ConfigError::InsecureConfig {
                key: "ENABLE_LINE_SIMULATOR",
                reason: "LINE simulator endpoint must be disabled in production".to_owned(),
            });
        }
        if !self.temporal_enabled {
            return Err(ConfigError::InsecureConfig {
                key: "TEMPORAL_ENABLED",
                reason: "TEMPORAL_ENABLED must be true in production".to_owned(),
            });
        }
        if self.llm_provider == LlmProviderKind::Mock {
            return Err(ConfigError::InsecureConfig {
                key: "LLM_PROVIDER",
                reason: "mock LLM provider is forbidden in production".to_owned(),
            });
        }
        if self.llm_fallback_provider == Some(LlmProviderKind::Mock) {
            return Err(ConfigError::InsecureConfig {
                key: "LLM_FALLBACK_PROVIDER",
                reason: "mock fallback LLM provider is forbidden in production".to_owned(),
            });
        }
        if self.payment_gateway_provider == PaymentGatewayKind::Mock {
            return Err(ConfigError::InsecureConfig {
                key: "PAYMENT_GATEWAY_PROVIDER",
                reason: "mock payment gateway is forbidden in production".to_owned(),
            });
        }
        if self
            .line_channel_access_token
            .expose_secret()
            .trim()
            .is_empty()
        {
            return Err(ConfigError::MissingEnv("LINE_CHANNEL_ACCESS_TOKEN"));
        }
        if self.database_url.expose_secret()
            == "postgres://refund_agent:refund_agent_dev@localhost:5432/refund_agent"
        {
            return Err(ConfigError::InsecureConfig {
                key: "DATABASE_URL",
                reason: "default development DATABASE_URL is forbidden in production".to_owned(),
            });
        }
        let non_loopback_worker_metrics = self
            .worker_metrics_bind_addr
            .as_deref()
            .and_then(|addr| addr.parse::<SocketAddr>().ok())
            .is_some_and(|addr| !addr.ip().is_loopback());
        if (self.operational_endpoints.metrics || non_loopback_worker_metrics)
            && self.metrics_bearer_token.is_none()
        {
            return Err(ConfigError::InsecureConfig {
                key: "METRICS_BEARER_TOKEN",
                reason: "METRICS_BEARER_TOKEN is required when ENABLE_METRICS_ENDPOINT=true or WORKER_METRICS_BIND_ADDR is non-loopback in production".to_owned(),
            });
        }
        if self.audit_hmac_key.is_none() {
            return Err(ConfigError::MissingEnv("AUDIT_HMAC_KEY"));
        }
        self.validate_production_mfa_keys()?;
        self.validate_production_llm_credentials()
    }

    fn validate_production_mfa_keys(&self) -> Result<(), ConfigError> {
        let mfa_key = self
            .mfa
            .encryption_key
            .as_ref()
            .ok_or(ConfigError::MissingEnv("MFA_ENCRYPTION_KEY"))?;
        if mfa_key.expose_secret() == DEV_JWT_DEFAULT {
            return Err(ConfigError::InsecureConfig {
                key: "MFA_ENCRYPTION_KEY",
                reason: "default development secret is forbidden in production".to_owned(),
            });
        }
        if mfa_key.expose_secret() == self.jwt_secret.expose_secret() {
            return Err(ConfigError::InsecureConfig {
                key: "MFA_ENCRYPTION_KEY",
                reason: "must differ from JWT_SECRET in production".to_owned(),
            });
        }
        if self
            .mfa
            .previous_encryption_keys
            .iter()
            .any(|(_, secret)| secret.expose_secret() == DEV_JWT_DEFAULT)
        {
            return Err(ConfigError::InsecureConfig {
                key: "MFA_PREVIOUS_ENCRYPTION_KEYS",
                reason: "default development secret is forbidden in production".to_owned(),
            });
        }
        Ok(())
    }

    fn validate_production_llm_credentials(&self) -> Result<(), ConfigError> {
        self.validate_provider_credentials(self.llm_provider)?;
        if let Some(fallback) = self.llm_fallback_provider {
            self.validate_provider_credentials(fallback)?;
        }
        Ok(())
    }

    fn validate_provider_credentials(&self, provider: LlmProviderKind) -> Result<(), ConfigError> {
        match provider {
            LlmProviderKind::OpenAi if self.openai_api_key.is_none() => {
                Err(ConfigError::MissingEnv("OPENAI_API_KEY"))
            }
            LlmProviderKind::Gemini if self.gemini_api_key.is_none() => {
                Err(ConfigError::MissingEnv("GEMINI_API_KEY"))
            }
            LlmProviderKind::Sidrune if self.sidrune_api_key.is_none() => {
                Err(ConfigError::MissingEnv("SIDRUNE_API_KEY"))
            }
            _ => Ok(()),
        }
    }
}

fn validate_log_file(log_file: &LogFileConfig) -> Result<(), ConfigError> {
    if log_file.max_files == Some(0) {
        return Err(ConfigError::InvalidValue {
            key: "LOG_MAX_FILES",
            reason: "must be greater than 0 when specified (use None for unlimited)".to_owned(),
        });
    }
    Ok(())
}

fn validate_db_pool(pool: &DatabasePoolConfig) -> Result<(), ConfigError> {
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

fn validate_refund_policy(policy: &RefundPolicyConfig) -> Result<(), ConfigError> {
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

fn validate_workflow_timings(timings: &RefundWorkflowTimings) -> Result<(), ConfigError> {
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
        if !(min..=max).contains(&value) {
            return Err(ConfigError::InvalidValue {
                key,
                reason: format!("must be between {min} and {max}"),
            });
        }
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
        if !(min..=max).contains(&value) {
            return Err(ConfigError::InvalidValue {
                key,
                reason: format!("must be between {min} and {max}"),
            });
        }
    }
    Ok(())
}

fn validate_notification_outbox(cfg: &NotificationOutboxConfig) -> Result<(), ConfigError> {
    if !(1..=3_600).contains(&cfg.poll_interval_secs) {
        return Err(ConfigError::InvalidValue {
            key: "NOTIFICATION_OUTBOX_POLL_INTERVAL_SECS",
            reason: "must be between 1 and 3600".to_owned(),
        });
    }
    if !(1..=500).contains(&cfg.batch_size) {
        return Err(ConfigError::InvalidValue {
            key: "NOTIFICATION_OUTBOX_BATCH_SIZE",
            reason: "must be between 1 and 500".to_owned(),
        });
    }
    if !(30..=3_600).contains(&cfg.lease_secs) {
        return Err(ConfigError::InvalidValue {
            key: "NOTIFICATION_OUTBOX_LEASE_SECS",
            reason: "must be between 30 and 3600".to_owned(),
        });
    }
    if !(1..=3_600).contains(&cfg.base_backoff_secs) {
        return Err(ConfigError::InvalidValue {
            key: "NOTIFICATION_OUTBOX_BASE_BACKOFF_SECS",
            reason: "must be between 1 and 3600".to_owned(),
        });
    }
    if !(cfg.base_backoff_secs..=86_400).contains(&cfg.max_backoff_secs) {
        return Err(ConfigError::InvalidValue {
            key: "NOTIFICATION_OUTBOX_MAX_BACKOFF_SECS",
            reason: "must be between NOTIFICATION_OUTBOX_BASE_BACKOFF_SECS and 86400".to_owned(),
        });
    }
    if !(1..=100).contains(&cfg.max_attempts) {
        return Err(ConfigError::InvalidValue {
            key: "NOTIFICATION_OUTBOX_MAX_ATTEMPTS",
            reason: "must be between 1 and 100".to_owned(),
        });
    }
    if !(1..=3_650).contains(&cfg.retention_days) {
        return Err(ConfigError::InvalidValue {
            key: "NOTIFICATION_OUTBOX_RETENTION_DAYS",
            reason: "must be between 1 and 3650".to_owned(),
        });
    }
    if !(1..=365).contains(&cfg.orphan_attachment_retention_days) {
        return Err(ConfigError::InvalidValue {
            key: "ORPHAN_ATTACHMENT_RETENTION_DAYS",
            reason: "must be between 1 and 365".to_owned(),
        });
    }
    Ok(())
}

fn validate_audit_monitor(cfg: &AuditMonitorConfig) -> Result<(), ConfigError> {
    if !(10..=86_400).contains(&cfg.interval_secs) {
        return Err(ConfigError::InvalidValue {
            key: "AUDIT_MONITOR_INTERVAL_SECS",
            reason: "must be between 10 and 86400".to_owned(),
        });
    }
    if !(100..=100_000).contains(&cfg.max_entries_per_tick) {
        return Err(ConfigError::InvalidValue {
            key: "AUDIT_MONITOR_MAX_ENTRIES_PER_TICK",
            reason: "must be between 100 and 100000".to_owned(),
        });
    }
    Ok(())
}

fn validate_mfa_config(cfg: &MfaConfig) -> Result<(), ConfigError> {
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
    let mut seen_kids = HashSet::with_capacity(cfg.previous_encryption_keys.len() + 1);
    seen_kids.insert(trimmed_kid);
    for (kid, secret) in &cfg.previous_encryption_keys {
        let prev_kid = kid.trim();
        if let Err(err) = crate::totp::validate_mfa_key_id(prev_kid) {
            return Err(ConfigError::InvalidValue {
                key: "MFA_PREVIOUS_ENCRYPTION_KEYS",
                reason: err.to_string(),
            });
        }
        if !seen_kids.insert(prev_kid) {
            return Err(ConfigError::InvalidValue {
                key: "MFA_PREVIOUS_ENCRYPTION_KEYS",
                reason: format!("duplicate mfa key id '{prev_kid}'"),
            });
        }
        if secret.expose_secret().len() < crate::totp::MIN_MFA_ENCRYPTION_KEY_LEN {
            return Err(ConfigError::InsecureConfig {
                key: "MFA_PREVIOUS_ENCRYPTION_KEYS",
                reason: format!(
                    "secret for key '{prev_kid}' must be at least {} bytes",
                    crate::totp::MIN_MFA_ENCRYPTION_KEY_LEN
                ),
            });
        }
    }
    Ok(())
}

fn validate_otel_config(cfg: &OtelConfig) -> Result<(), ConfigError> {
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
