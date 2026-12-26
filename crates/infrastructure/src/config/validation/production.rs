//! Production-only security invariants enforced when `APP_ENV=production`.

use std::net::SocketAddr;

use secrecy::ExposeSecret;

use crate::config::{
    AppConfig, DEV_JWT_DEFAULT, DEV_LINE_SECRET_DEFAULT,
    types::{ConfigError, LlmProviderKind, PaymentGatewayKind},
};

impl AppConfig {
    pub(super) fn validate_production(&self) -> Result<(), ConfigError> {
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
