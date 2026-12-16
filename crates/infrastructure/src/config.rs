//! Typed application configuration loaded from environment variables.

use std::env;

use secrecy::{ExposeSecret, SecretString};
use thiserror::Error;

use crate::auth::MIN_JWT_SECRET_LEN;

const DEV_JWT_DEFAULT: &str = "dev-only-change-in-production-32bytes-min";
const DEV_LINE_SECRET_DEFAULT: &str = "dev-line-secret";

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

/// Centralized configuration shared across API and Temporal Worker binaries.
#[derive(Debug, Clone)]
pub struct AppConfig {
    pub app_env: AppEnvironment,
    pub database_url: SecretString,
    pub api_bind_addr: String,
    pub temporal_enabled: bool,
    pub temporal_target_url: String,
    pub temporal_namespace: String,
    pub temporal_task_queue: String,
    pub jwt_secret: SecretString,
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
    pub enable_line_simulator: bool,
    pub cors_allowed_origins: Vec<String>,
    pub log_format: LogFormat,
}

impl AppConfig {
    /// Loads configuration from `.env` (if present) and process environment variables.
    pub fn from_env() -> Result<Self, ConfigError> {
        let _ = dotenvy::dotenv();

        let app_env = match env_or_default("APP_ENV", "development")
            .to_ascii_lowercase()
            .as_str()
        {
            "development" | "dev" => AppEnvironment::Development,
            "production" | "prod" => AppEnvironment::Production,
            other => {
                return Err(ConfigError::InvalidValue {
                    key: "APP_ENV",
                    reason: format!(
                        "unsupported environment '{other}', expected development|production"
                    ),
                });
            }
        };

        let database_url = SecretString::from(env_or_default(
            "DATABASE_URL",
            "postgres://refund_agent:refund_agent_dev@localhost:5432/refund_agent",
        ));
        let api_bind_addr = env_or_default("API_BIND_ADDR", "0.0.0.0:3000");
        let temporal_enabled =
            parse_bool_env("TEMPORAL_ENABLED", app_env == AppEnvironment::Production)?;
        let temporal_target_url = env_or_default("TEMPORAL_TARGET_URL", "http://localhost:7233");
        let temporal_namespace = env_or_default("TEMPORAL_NAMESPACE", "default");
        let temporal_task_queue = env_or_default("TEMPORAL_TASK_QUEUE", "refund-workflow-queue");

        let jwt_secret = SecretString::from(env_or_default("JWT_SECRET", DEV_JWT_DEFAULT));
        let line_channel_secret = SecretString::from(env_or_default(
            "LINE_CHANNEL_SECRET",
            DEV_LINE_SECRET_DEFAULT,
        ));
        let line_channel_access_token =
            SecretString::from(env_or_default("LINE_CHANNEL_ACCESS_TOKEN", ""));

        let llm_provider = parse_llm_provider()?;

        let openai_api_key = env_non_empty("OPENAI_API_KEY").map(SecretString::from);
        let openai_model = env_or_default("OPENAI_MODEL", "gpt-4o-mini");
        let gemini_api_key = env_non_empty("GEMINI_API_KEY").map(SecretString::from);
        let gemini_model = env_or_default("GEMINI_MODEL", "gemini-2.5-flash");
        let sidrune_api_key = env_non_empty("SIDRUNE_API_KEY").map(SecretString::from);
        let sidrune_base_url = env_or_default("SIDRUNE_BASE_URL", "https://global.sidrune.ai/v1");
        let sidrune_model = env_or_default("SIDRUNE_MODEL", "gpt-4o-mini");

        let enable_line_simulator = parse_bool_env("ENABLE_LINE_SIMULATOR", true)?;
        let cors_allowed_origins: Vec<String> =
            env_or_default("CORS_ALLOWED_ORIGINS", "http://localhost:3000")
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect();

        let log_format = match env_or_default("LOG_FORMAT", "pretty")
            .to_ascii_lowercase()
            .as_str()
        {
            "pretty" => LogFormat::Pretty,
            "json" => LogFormat::Json,
            other => {
                return Err(ConfigError::InvalidValue {
                    key: "LOG_FORMAT",
                    reason: format!("unsupported format '{other}', expected pretty|json"),
                });
            }
        };

        let config = Self {
            app_env,
            database_url,
            api_bind_addr,
            temporal_enabled,
            temporal_target_url,
            temporal_namespace,
            temporal_task_queue,
            jwt_secret,
            line_channel_secret,
            line_channel_access_token,
            llm_provider,
            openai_api_key,
            openai_model,
            gemini_api_key,
            gemini_model,
            sidrune_api_key,
            sidrune_base_url,
            sidrune_model,
            enable_line_simulator,
            cors_allowed_origins,
            log_format,
        };
        config.validate()?;
        Ok(config)
    }

    /// Enforces baseline secret length and strict production security invariants.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.jwt_secret.expose_secret().len() < MIN_JWT_SECRET_LEN {
            return Err(ConfigError::InsecureConfig {
                key: "JWT_SECRET",
                reason: format!("must be at least {MIN_JWT_SECRET_LEN} bytes"),
            });
        }

        if self.app_env == AppEnvironment::Production {
            if self.jwt_secret.expose_secret() == DEV_JWT_DEFAULT {
                return Err(ConfigError::InsecureConfig {
                    key: "JWT_SECRET",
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
            match self.llm_provider {
                LlmProviderKind::OpenAi if self.openai_api_key.is_none() => {
                    return Err(ConfigError::MissingEnv("OPENAI_API_KEY"));
                }
                LlmProviderKind::Gemini if self.gemini_api_key.is_none() => {
                    return Err(ConfigError::MissingEnv("GEMINI_API_KEY"));
                }
                LlmProviderKind::Sidrune if self.sidrune_api_key.is_none() => {
                    return Err(ConfigError::MissingEnv("SIDRUNE_API_KEY"));
                }
                _ => {}
            }
        }

        Ok(())
    }
}

fn parse_llm_provider() -> Result<LlmProviderKind, ConfigError> {
    match env_or_default("LLM_PROVIDER", "mock")
        .to_ascii_lowercase()
        .as_str()
    {
        "mock" => Ok(LlmProviderKind::Mock),
        "openai" => Ok(LlmProviderKind::OpenAi),
        "gemini" => Ok(LlmProviderKind::Gemini),
        "sidrune" | "sidrune-ai" | "sidrune_ai" => Ok(LlmProviderKind::Sidrune),
        other => Err(ConfigError::InvalidValue {
            key: "LLM_PROVIDER",
            reason: format!("unsupported provider '{other}', expected mock|openai|gemini|sidrune"),
        }),
    }
}

fn env_or_default(key: &str, default: &str) -> String {
    env_non_empty(key).unwrap_or_else(|| default.to_owned())
}

fn env_non_empty(key: &str) -> Option<String> {
    env::var(key).ok().filter(|v| !v.trim().is_empty())
}

fn parse_bool_env(key: &'static str, default: bool) -> Result<bool, ConfigError> {
    match env_non_empty(key) {
        None => Ok(default),
        Some(raw) => match raw.to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" => Ok(true),
            "false" | "0" | "no" => Ok(false),
            _ => Err(ConfigError::InvalidValue {
                key,
                reason: format!("invalid boolean '{raw}'"),
            }),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_loads_without_missing_env() {
        let cfg = AppConfig::from_env().unwrap();
        assert_eq!(cfg.app_env, AppEnvironment::Development);
    }

    #[test]
    fn production_config_rejects_default_secrets_and_simulator() {
        let mut cfg = AppConfig::from_env().unwrap();
        cfg.app_env = AppEnvironment::Production;

        // Default JWT secret rejected
        assert!(matches!(
            cfg.validate(),
            Err(ConfigError::InsecureConfig {
                key: "JWT_SECRET",
                ..
            })
        ));

        // Strong JWT secret, but default LINE secret rejected
        cfg.jwt_secret = SecretString::from("prod-strong-jwt-secret-key-with-more-than-32-bytes");
        assert!(matches!(
            cfg.validate(),
            Err(ConfigError::InsecureConfig {
                key: "LINE_CHANNEL_SECRET",
                ..
            })
        ));

        // Strong LINE secret, but simulator enabled rejected
        cfg.line_channel_secret = SecretString::from("real-line-channel-secret");
        assert!(matches!(
            cfg.validate(),
            Err(ConfigError::InsecureConfig {
                key: "ENABLE_LINE_SIMULATOR",
                ..
            })
        ));

        // Simulator disabled -> valid
        cfg.enable_line_simulator = false;
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn production_config_requires_sidrune_api_key_when_selected() {
        let mut cfg = AppConfig::from_env().unwrap();
        cfg.app_env = AppEnvironment::Production;
        cfg.jwt_secret = SecretString::from("prod-strong-jwt-secret-key-with-more-than-32-bytes");
        cfg.line_channel_secret = SecretString::from("real-line-channel-secret");
        cfg.enable_line_simulator = false;
        cfg.llm_provider = LlmProviderKind::Sidrune;
        cfg.sidrune_api_key = None;

        assert!(matches!(
            cfg.validate(),
            Err(ConfigError::MissingEnv("SIDRUNE_API_KEY"))
        ));

        cfg.sidrune_api_key = Some(SecretString::from("sk-sidrune-test"));
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn config_validate_rejects_short_jwt_in_dev_and_missing_provider_keys_in_prod() {
        let mut cfg = AppConfig::from_env().unwrap();
        cfg.app_env = AppEnvironment::Development;
        cfg.jwt_secret = SecretString::from("short-key");
        assert!(matches!(
            cfg.validate(),
            Err(ConfigError::InsecureConfig {
                key: "JWT_SECRET",
                ..
            })
        ));

        cfg.app_env = AppEnvironment::Production;
        cfg.jwt_secret = SecretString::from("prod-strong-jwt-secret-key-with-more-than-32-bytes");
        cfg.enable_line_simulator = false;
        cfg.line_channel_secret = SecretString::from("   ");
        assert!(matches!(
            cfg.validate(),
            Err(ConfigError::InsecureConfig {
                key: "LINE_CHANNEL_SECRET",
                ..
            })
        ));

        cfg.line_channel_secret = SecretString::from("real-line-channel-secret");
        cfg.llm_provider = LlmProviderKind::OpenAi;
        cfg.openai_api_key = None;
        assert!(matches!(
            cfg.validate(),
            Err(ConfigError::MissingEnv("OPENAI_API_KEY"))
        ));

        cfg.openai_api_key = Some(SecretString::from("sk-openai"));
        assert!(cfg.validate().is_ok());

        cfg.llm_provider = LlmProviderKind::Gemini;
        cfg.gemini_api_key = None;
        assert!(matches!(
            cfg.validate(),
            Err(ConfigError::MissingEnv("GEMINI_API_KEY"))
        ));

        cfg.gemini_api_key = Some(SecretString::from("gemini-key"));
        assert!(cfg.validate().is_ok());
    }
}
