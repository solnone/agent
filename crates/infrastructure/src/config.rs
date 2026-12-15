//! Typed application configuration loaded from environment variables.

use std::env;

use secrecy::SecretString;
use thiserror::Error;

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
}

/// Centralized configuration shared across API and Temporal Worker binaries.
#[derive(Debug, Clone)]
pub struct AppConfig {
    pub database_url: SecretString,
    pub api_bind_addr: String,
    pub temporal_target_url: String,
    pub temporal_namespace: String,
    pub temporal_task_queue: String,
    pub jwt_secret: SecretString,
    pub line_channel_secret: SecretString,
    pub line_channel_access_token: SecretString,
    pub llm_provider: LlmProviderKind,
    pub openai_api_key: Option<SecretString>,
    pub gemini_api_key: Option<SecretString>,
    pub enable_line_simulator: bool,
    pub log_format: LogFormat,
}

impl AppConfig {
    /// Loads configuration from `.env` (if present) and process environment variables.
    pub fn from_env() -> Result<Self, ConfigError> {
        let _ = dotenvy::dotenv();

        let database_url = SecretString::from(env_or_default(
            "DATABASE_URL",
            "postgres://refund_agent:refund_agent_dev@localhost:5432/refund_agent",
        ));
        let api_bind_addr = env_or_default("API_BIND_ADDR", "0.0.0.0:3000");
        let temporal_target_url = env_or_default("TEMPORAL_TARGET_URL", "http://localhost:7233");
        let temporal_namespace = env_or_default("TEMPORAL_NAMESPACE", "default");
        let temporal_task_queue = env_or_default("TEMPORAL_TASK_QUEUE", "refund-workflow-queue");

        let jwt_secret = SecretString::from(env_or_default(
            "JWT_SECRET",
            "dev-only-change-in-production-32bytes-min",
        ));
        let line_channel_secret =
            SecretString::from(env_or_default("LINE_CHANNEL_SECRET", "dev-line-secret"));
        let line_channel_access_token =
            SecretString::from(env_or_default("LINE_CHANNEL_ACCESS_TOKEN", ""));

        let llm_provider = match env_or_default("LLM_PROVIDER", "mock")
            .to_ascii_lowercase()
            .as_str()
        {
            "mock" => LlmProviderKind::Mock,
            "openai" => LlmProviderKind::OpenAi,
            "gemini" => LlmProviderKind::Gemini,
            other => {
                return Err(ConfigError::InvalidValue {
                    key: "LLM_PROVIDER",
                    reason: format!("unsupported provider '{other}', expected mock|openai|gemini"),
                });
            }
        };

        let openai_api_key = env_non_empty("OPENAI_API_KEY").map(SecretString::from);
        let gemini_api_key = env_non_empty("GEMINI_API_KEY").map(SecretString::from);

        let enable_line_simulator = parse_bool_env("ENABLE_LINE_SIMULATOR", true)?;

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

        Ok(Self {
            database_url,
            api_bind_addr,
            temporal_target_url,
            temporal_namespace,
            temporal_task_queue,
            jwt_secret,
            line_channel_secret,
            line_channel_access_token,
            llm_provider,
            openai_api_key,
            gemini_api_key,
            enable_line_simulator,
            log_format,
        })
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
        let cfg = AppConfig::from_env();
        assert!(cfg.is_ok());
    }
}
