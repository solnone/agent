//! Security and invariant validation for [`AppConfig`].

mod production;
mod subsystems;

use std::{fmt::Display, net::SocketAddr};

use secrecy::{ExposeSecret, SecretString};

use crate::auth::MIN_JWT_SECRET_LEN;

use super::{
    AppConfig,
    types::{
        AppEnvironment, AttachmentStorageKind, ConfigError, LlmProviderKind,
        MAX_LLM_CALL_TIMEOUT_SECS, MAX_LLM_MAX_HISTORY_TURNS, MAX_LLM_MAX_TOKENS,
        MAX_LLM_MAX_TURN_CHARS, MIN_LLM_CALL_TIMEOUT_SECS, MIN_LLM_MAX_HISTORY_TURNS,
        MIN_LLM_MAX_TOKENS, MIN_LLM_MAX_TURN_CHARS, PaymentGatewayKind,
    },
};

use subsystems::{
    validate_audit_monitor, validate_db_pool, validate_log_file, validate_mfa_config,
    validate_notification_outbox, validate_otel_config, validate_refund_policy,
    validate_workflow_timings,
};

pub(super) fn ensure_range<T: Copy + PartialOrd + Display>(
    key: &'static str,
    value: T,
    min: T,
    max: T,
) -> Result<(), ConfigError> {
    if value < min || value > max {
        return Err(ConfigError::InvalidValue {
            key,
            reason: format!("must be between {min} and {max}"),
        });
    }
    Ok(())
}

pub(super) fn ensure_socket_addr(key: &'static str, addr: &str) -> Result<(), ConfigError> {
    if addr.parse::<SocketAddr>().is_err() {
        return Err(ConfigError::InvalidValue {
            key,
            reason: format!("invalid socket address '{addr}'"),
        });
    }
    Ok(())
}

pub(super) fn validate_rotated_secret_entries(
    primary_kid: &str,
    previous: &[(String, SecretString)],
    prev_env_key: &'static str,
    kind_label: &str,
    min_len: usize,
    validate_kid: impl Fn(&str) -> Result<(), String>,
) -> Result<(), ConfigError> {
    crate::internal::normalize_rotated_keys(
        primary_kid,
        previous.iter().cloned(),
        |trimmed_kid, secret| {
            if let Err(reason) = validate_kid(trimmed_kid) {
                return Err(ConfigError::InvalidValue {
                    key: prev_env_key,
                    reason,
                });
            }
            if secret.expose_secret().len() < min_len {
                return Err(ConfigError::InsecureConfig {
                    key: prev_env_key,
                    reason: format!(
                        "secret for key '{trimmed_kid}' must be at least {min_len} bytes"
                    ),
                });
            }
            Ok(())
        },
        |dup| ConfigError::InvalidValue {
            key: prev_env_key,
            reason: format!("duplicate {kind_label} key id '{dup}'"),
        },
    )?;
    Ok(())
}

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
        ensure_socket_addr("API_BIND_ADDR", &self.api_bind_addr)?;
        if let Some(addr) = self.worker_metrics_bind_addr.as_deref() {
            ensure_socket_addr("WORKER_METRICS_BIND_ADDR", addr)?;
        }
        ensure_range(
            "AUDIT_CHAIN_SHARDS",
            self.audit_chain_shards,
            1,
            crate::audit::MAX_AUDIT_CHAIN_SHARDS,
        )?;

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
        validate_rotated_secret_entries(
            &self.jwt_key_id,
            &self.jwt_previous_secrets,
            "JWT_PREVIOUS_SECRETS",
            "jwt",
            MIN_JWT_SECRET_LEN,
            |kid| {
                if kid.is_empty() {
                    Err("key id must not be empty".to_owned())
                } else {
                    Ok(())
                }
            },
        )?;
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
        ensure_range(
            "LLM_CALL_TIMEOUT_SECS",
            self.llm_call_timeout_secs,
            MIN_LLM_CALL_TIMEOUT_SECS,
            MAX_LLM_CALL_TIMEOUT_SECS,
        )?;
        if let Some(max_tokens) = self.llm_max_tokens {
            ensure_range(
                "LLM_MAX_TOKENS",
                max_tokens,
                MIN_LLM_MAX_TOKENS,
                MAX_LLM_MAX_TOKENS,
            )?;
        }
        ensure_range(
            "LLM_MAX_HISTORY_TURNS",
            self.llm_max_history_turns,
            MIN_LLM_MAX_HISTORY_TURNS,
            MAX_LLM_MAX_HISTORY_TURNS,
        )?;
        ensure_range(
            "LLM_MAX_TURN_CHARS",
            self.llm_max_turn_chars,
            MIN_LLM_MAX_TURN_CHARS,
            MAX_LLM_MAX_TURN_CHARS,
        )?;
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
        let endpoint = self
            .attachment_s3_endpoint
            .as_deref()
            .ok_or(ConfigError::MissingEnv("ATTACHMENT_S3_ENDPOINT"))?;
        let bucket = self
            .attachment_s3_bucket
            .as_deref()
            .ok_or(ConfigError::MissingEnv("ATTACHMENT_S3_BUCKET"))?;
        let access_key = self
            .attachment_s3_access_key_id
            .as_ref()
            .ok_or(ConfigError::MissingEnv("ATTACHMENT_S3_ACCESS_KEY_ID"))?;
        let secret_key = self
            .attachment_s3_secret_access_key
            .as_ref()
            .ok_or(ConfigError::MissingEnv("ATTACHMENT_S3_SECRET_ACCESS_KEY"))?;
        self.validate_service_url("ATTACHMENT_S3_ENDPOINT", Some(endpoint))?;
        crate::storage::validate_s3_config_fields(
            endpoint,
            bucket,
            &self.attachment_s3_region,
            access_key,
            secret_key,
        )?;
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
}
