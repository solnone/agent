//! Typed application configuration loaded from environment variables.

use std::{env, net::IpAddr};

use domain::RefundPolicyConfig;
use secrecy::{ExposeSecret, SecretString};
use thiserror::Error;

use crate::auth::MIN_JWT_SECRET_LEN;

const DEV_JWT_DEFAULT: &str = "dev-only-change-in-production-32bytes-min";
const DEV_LINE_SECRET_DEFAULT: &str = "dev-line-secret";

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

/// Supported payment gateway backends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PaymentGatewayKind {
    /// Fault-injectable in-memory payment gateway for tests and local demos.
    Mock,
    /// Real HTTP payment gateway client using bearer auth and idempotency keys.
    Http,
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
    pub payment_gateway_provider: PaymentGatewayKind,
    pub payment_gateway_base_url: Option<String>,
    pub payment_gateway_api_key: Option<SecretString>,
    pub attachment_storage_dir: String,
    pub audit_chain_shards: u16,
    pub audit_hmac_key: Option<SecretString>,
    pub enable_line_simulator: bool,
    pub allow_prod_mocks: bool,
    pub operational_endpoints: OperationalEndpointsConfig,
    pub refund_policy: RefundPolicyConfig,
    pub cors_allowed_origins: Vec<String>,
    pub trusted_proxy_cidrs: Vec<TrustedProxyCidr>,
    pub log_format: LogFormat,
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
        let database_url = SecretString::from(env_or_default(
            &get,
            "DATABASE_URL",
            "postgres://refund_agent:refund_agent_dev@localhost:5432/refund_agent",
        ));
        let api_bind_addr = env_or_default(&get, "API_BIND_ADDR", "0.0.0.0:3000");
        let temporal_enabled = parse_bool_env(
            &get,
            "TEMPORAL_ENABLED",
            app_env == AppEnvironment::Production,
        )?;
        let temporal_target_url =
            env_or_default(&get, "TEMPORAL_TARGET_URL", "http://localhost:7233");
        let temporal_namespace = env_or_default(&get, "TEMPORAL_NAMESPACE", "default");
        let temporal_task_queue =
            env_or_default(&get, "TEMPORAL_TASK_QUEUE", "refund-workflow-queue");

        let jwt_secret = SecretString::from(env_or_default(&get, "JWT_SECRET", DEV_JWT_DEFAULT));
        let line_channel_secret = SecretString::from(env_or_default(
            &get,
            "LINE_CHANNEL_SECRET",
            DEV_LINE_SECRET_DEFAULT,
        ));
        let line_channel_access_token =
            SecretString::from(env_or_default(&get, "LINE_CHANNEL_ACCESS_TOKEN", ""));

        let llm_provider = parse_llm_provider(&get)?;
        let openai_api_key = env_non_empty(&get, "OPENAI_API_KEY").map(SecretString::from);
        let openai_model = env_or_default(&get, "OPENAI_MODEL", "gpt-6-luna");
        let gemini_api_key = env_non_empty(&get, "GEMINI_API_KEY").map(SecretString::from);
        let gemini_model = env_or_default(&get, "GEMINI_MODEL", "gemini-3.5-flash-lite");
        let sidrune_api_key = env_non_empty(&get, "SIDRUNE_API_KEY").map(SecretString::from);
        let sidrune_base_url =
            env_or_default(&get, "SIDRUNE_BASE_URL", "https://global.sidrune.ai/v1");
        let sidrune_model = env_or_default(&get, "SIDRUNE_MODEL", "gpt-5.4-mini");
        let payment_gateway_provider = parse_payment_gateway_provider(&get)?;
        let payment_gateway_base_url = env_non_empty(&get, "PAYMENT_GATEWAY_BASE_URL");
        let payment_gateway_api_key =
            env_non_empty(&get, "PAYMENT_GATEWAY_API_KEY").map(SecretString::from);
        let attachment_storage_dir =
            env_or_default(&get, "ATTACHMENT_STORAGE_DIR", "./data/attachments");
        let audit_chain_shards = parse_u16_env(&get, "AUDIT_CHAIN_SHARDS", 1)?;
        let audit_hmac_key = env_non_empty(&get, "AUDIT_HMAC_KEY").map(SecretString::from);

        let enable_line_simulator = parse_bool_env(
            &get,
            "ENABLE_LINE_SIMULATOR",
            app_env != AppEnvironment::Production,
        )?;
        let allow_prod_mocks = parse_bool_env(&get, "ALLOW_PROD_MOCKS", false)?;
        let operational_endpoints = parse_operational_endpoints(&get, app_env)?;
        let refund_policy = parse_refund_policy(&get)?;
        let cors_allowed_origins = parse_cors_origins(&get, app_env);
        let trusted_proxy_cidrs = env_or_default(&get, "TRUSTED_PROXY_CIDRS", "")
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(TrustedProxyCidr::parse)
            .collect::<Result<Vec<_>, _>>()?;
        let log_format = parse_log_format(&get)?;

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
            payment_gateway_provider,
            payment_gateway_base_url,
            payment_gateway_api_key,
            attachment_storage_dir,
            audit_chain_shards,
            audit_hmac_key,
            enable_line_simulator,
            allow_prod_mocks,
            operational_endpoints,
            refund_policy,
            cors_allowed_origins,
            trusted_proxy_cidrs,
            log_format,
        };
        config.validate()?;
        Ok(config)
    }

    /// Enforces baseline secret length and strict production security invariants.
    pub fn validate(&self) -> Result<(), ConfigError> {
        validate_refund_policy(&self.refund_policy)?;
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

        if self.jwt_secret.expose_secret().len() < MIN_JWT_SECRET_LEN {
            return Err(ConfigError::InsecureConfig {
                key: "JWT_SECRET",
                reason: format!("must be at least {MIN_JWT_SECRET_LEN} bytes"),
            });
        }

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

        self.validate_payment_gateway()?;

        if self.app_env == AppEnvironment::Production {
            self.validate_production()?;
        }

        Ok(())
    }

    fn validate_payment_gateway(&self) -> Result<(), ConfigError> {
        if self.payment_gateway_provider != PaymentGatewayKind::Http {
            return Ok(());
        }
        match self.payment_gateway_base_url.as_deref() {
            Some(url) if url.starts_with("https://") => {}
            Some(url) if url.starts_with("http://") => {
                if self.app_env == AppEnvironment::Production && !self.allow_prod_mocks {
                    return Err(ConfigError::InsecureConfig {
                        key: "PAYMENT_GATEWAY_BASE_URL",
                        reason: "must use https:// in production (set ALLOW_PROD_MOCKS=true to override)".to_owned(),
                    });
                }
            }
            Some(_) => {
                return Err(ConfigError::InvalidValue {
                    key: "PAYMENT_GATEWAY_BASE_URL",
                    reason: "must start with http:// or https://".to_owned(),
                });
            }
            None => return Err(ConfigError::MissingEnv("PAYMENT_GATEWAY_BASE_URL")),
        }
        if self.payment_gateway_api_key.is_none() {
            return Err(ConfigError::MissingEnv("PAYMENT_GATEWAY_API_KEY"));
        }
        Ok(())
    }

    fn validate_production(&self) -> Result<(), ConfigError> {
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
        if !self.allow_prod_mocks {
            if !self.temporal_enabled {
                return Err(ConfigError::InsecureConfig {
                    key: "TEMPORAL_ENABLED",
                    reason: "TEMPORAL_ENABLED must be true in production (set ALLOW_PROD_MOCKS=true to override)".to_owned(),
                });
            }
            if self.llm_provider == LlmProviderKind::Mock {
                return Err(ConfigError::InsecureConfig {
                    key: "LLM_PROVIDER",
                    reason: "mock LLM provider is forbidden in production (set ALLOW_PROD_MOCKS=true to override)".to_owned(),
                });
            }
            if self.payment_gateway_provider == PaymentGatewayKind::Mock {
                return Err(ConfigError::InsecureConfig {
                    key: "PAYMENT_GATEWAY_PROVIDER",
                    reason: "mock payment gateway is forbidden in production (set ALLOW_PROD_MOCKS=true to override)".to_owned(),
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
        }
        self.validate_production_llm_credentials()
    }

    fn validate_production_llm_credentials(&self) -> Result<(), ConfigError> {
        match self.llm_provider {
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

fn parse_cors_origins<F>(get: &F, app_env: AppEnvironment) -> Vec<String>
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

fn parse_app_env<F>(get: &F) -> Result<AppEnvironment, ConfigError>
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

fn parse_log_format<F>(get: &F) -> Result<LogFormat, ConfigError>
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

fn parse_llm_provider<F>(get: &F) -> Result<LlmProviderKind, ConfigError>
where
    F: Fn(&str) -> Option<String>,
{
    match env_or_default(get, "LLM_PROVIDER", "mock")
        .trim()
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

fn parse_payment_gateway_provider<F>(get: &F) -> Result<PaymentGatewayKind, ConfigError>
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

fn env_or_default<F>(get: &F, key: &str, default: &str) -> String
where
    F: Fn(&str) -> Option<String>,
{
    env_non_empty(get, key).unwrap_or_else(|| default.to_owned())
}

fn env_non_empty<F>(get: &F, key: &str) -> Option<String>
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

fn parse_bool_env<F>(get: &F, key: &'static str, default: bool) -> Result<bool, ConfigError>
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

fn parse_i64_env<F>(get: &F, key: &'static str, default: i64) -> Result<i64, ConfigError>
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

fn parse_u32_env<F>(get: &F, key: &'static str, default: u32) -> Result<u32, ConfigError>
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

fn parse_u16_env<F>(get: &F, key: &'static str, default: u16) -> Result<u16, ConfigError>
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

fn parse_operational_endpoints<F>(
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

fn parse_refund_policy<F>(get: &F) -> Result<RefundPolicyConfig, ConfigError>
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

#[cfg(test)]
mod tests {
    use super::*;

    fn default_test_config() -> AppConfig {
        AppConfig::from_lookup(|_| None).unwrap()
    }

    #[test]
    fn default_config_loads_without_missing_env() {
        let cfg = default_test_config();
        assert_eq!(cfg.app_env, AppEnvironment::Development);
        assert!(cfg.enable_line_simulator);
    }

    #[test]
    fn production_config_defaults_simulator_off_and_rejects_default_secrets() {
        let prod_cfg = AppConfig::from_lookup(|key| match key {
            "APP_ENV" => Some(" production ".to_owned()),
            "JWT_SECRET" => Some("prod-strong-jwt-secret-key-with-more-than-32-bytes".to_owned()),
            "LINE_CHANNEL_SECRET" => Some("real-line-channel-secret".to_owned()),
            "LINE_CHANNEL_ACCESS_TOKEN" => Some("real-line-access-token".to_owned()),
            "LLM_PROVIDER" => Some("openai".to_owned()),
            "OPENAI_API_KEY" => Some("sk-prod-test".to_owned()),
            "PAYMENT_GATEWAY_PROVIDER" => Some("http".to_owned()),
            "PAYMENT_GATEWAY_BASE_URL" => Some("https://psp.example.com".to_owned()),
            "PAYMENT_GATEWAY_API_KEY" => Some("sk-psp-test".to_owned()),
            "TEMPORAL_ENABLED" => Some(" true ".to_owned()),
            _ => None,
        })
        .unwrap();
        assert_eq!(prod_cfg.app_env, AppEnvironment::Production);
        assert!(!prod_cfg.enable_line_simulator);
        assert!(prod_cfg.temporal_enabled);
    }

    #[test]
    fn production_config_rejects_default_secrets_and_simulator() {
        let mut cfg = default_test_config();
        cfg.app_env = AppEnvironment::Production;
        cfg.allow_prod_mocks = true;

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

        // Simulator disabled -> valid when ALLOW_PROD_MOCKS=true
        cfg.enable_line_simulator = false;
        assert!(cfg.validate().is_ok());

        // Without ALLOW_PROD_MOCKS, production rejects disabled Temporal, mock LLM, mock payment gateway, and empty LINE token
        cfg.allow_prod_mocks = false;
        assert!(matches!(
            cfg.validate(),
            Err(ConfigError::InsecureConfig {
                key: "TEMPORAL_ENABLED",
                ..
            })
        ));

        cfg.temporal_enabled = true;
        assert!(matches!(
            cfg.validate(),
            Err(ConfigError::InsecureConfig {
                key: "LLM_PROVIDER",
                ..
            })
        ));

        cfg.llm_provider = LlmProviderKind::OpenAi;
        cfg.openai_api_key = Some(SecretString::from("sk-prod"));
        assert!(matches!(
            cfg.validate(),
            Err(ConfigError::InsecureConfig {
                key: "PAYMENT_GATEWAY_PROVIDER",
                ..
            })
        ));

        cfg.payment_gateway_provider = PaymentGatewayKind::Http;
        cfg.payment_gateway_base_url = Some("https://psp.example.com".to_owned());
        cfg.payment_gateway_api_key = Some(SecretString::from("sk-psp"));
        assert!(matches!(
            cfg.validate(),
            Err(ConfigError::MissingEnv("LINE_CHANNEL_ACCESS_TOKEN"))
        ));

        cfg.line_channel_access_token = SecretString::from("real-line-access-token");
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn production_config_rejects_temporal_disabled_unless_prod_mocks_allowed() {
        let base_lookup = |allow_prod_mocks: Option<&str>| {
            let allow = allow_prod_mocks.map(str::to_owned);
            AppConfig::from_lookup(move |key| match key {
                "APP_ENV" => Some("production".to_owned()),
                "JWT_SECRET" => {
                    Some("prod-strong-jwt-secret-key-with-more-than-32-bytes".to_owned())
                }
                "LINE_CHANNEL_SECRET" => Some("real-line-channel-secret".to_owned()),
                "LINE_CHANNEL_ACCESS_TOKEN" => Some("real-line-access-token".to_owned()),
                "LLM_PROVIDER" => Some("openai".to_owned()),
                "OPENAI_API_KEY" => Some("sk-prod-test".to_owned()),
                "PAYMENT_GATEWAY_PROVIDER" => Some("http".to_owned()),
                "PAYMENT_GATEWAY_BASE_URL" => Some("https://psp.example.com".to_owned()),
                "PAYMENT_GATEWAY_API_KEY" => Some("sk-psp-test".to_owned()),
                "TEMPORAL_ENABLED" => Some("false".to_owned()),
                "ALLOW_PROD_MOCKS" => allow.clone(),
                _ => None,
            })
        };

        assert!(matches!(
            base_lookup(None),
            Err(ConfigError::InsecureConfig {
                key: "TEMPORAL_ENABLED",
                ..
            })
        ));
        let overridden = base_lookup(Some("true")).unwrap();
        assert!(!overridden.temporal_enabled);
        assert!(overridden.allow_prod_mocks);
    }

    #[test]
    fn production_config_requires_sidrune_api_key_when_selected() {
        let mut cfg = default_test_config();
        cfg.app_env = AppEnvironment::Production;
        cfg.allow_prod_mocks = true;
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
        let mut cfg = default_test_config();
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
        cfg.allow_prod_mocks = true;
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

    #[test]
    fn production_defaults_disable_ops_swagger_and_metrics_endpoints() {
        let prod_cfg = AppConfig::from_lookup(|key| match key {
            "APP_ENV" => Some("production".to_owned()),
            "ALLOW_PROD_MOCKS" => Some("true".to_owned()),
            "JWT_SECRET" => Some("prod-strong-jwt-secret-key-with-more-than-32-bytes".to_owned()),
            "LINE_CHANNEL_SECRET" => Some("real-line-channel-secret".to_owned()),
            _ => None,
        })
        .unwrap();
        assert_eq!(
            prod_cfg.operational_endpoints,
            OperationalEndpointsConfig::all_disabled()
        );
    }

    #[test]
    fn refund_policy_can_be_configured_and_validated_via_env() {
        let cfg = AppConfig::from_lookup(|key| match key {
            "REFUND_WINDOW_DAYS" => Some("30".to_owned()),
            "REFUND_HUMAN_REVIEW_THRESHOLD_TWD" => Some("5000".to_owned()),
            "REFUND_FINANCE_APPROVAL_THRESHOLD_TWD" => Some("25000".to_owned()),
            "REFUND_HUMAN_REVIEW_THRESHOLD_USD_CENTS" => Some("15000".to_owned()),
            "REFUND_FINANCE_APPROVAL_THRESHOLD_USD_CENTS" => Some("80000".to_owned()),
            "REFUND_FREQUENT_THRESHOLD" => Some("5".to_owned()),
            _ => None,
        })
        .unwrap();
        assert_eq!(cfg.refund_policy.refund_window_days, 30);
        assert_eq!(cfg.refund_policy.human_review_threshold_minor, 5000);
        assert_eq!(cfg.refund_policy.finance_approval_threshold_minor, 25000);
        assert_eq!(cfg.refund_policy.usd_human_review_threshold_minor, 15000);
        assert_eq!(
            cfg.refund_policy.usd_finance_approval_threshold_minor,
            80000
        );
        assert_eq!(cfg.refund_policy.frequent_refund_threshold, 5);

        let invalid = AppConfig::from_lookup(|key| match key {
            "REFUND_HUMAN_REVIEW_THRESHOLD_TWD" => Some("10000".to_owned()),
            "REFUND_FINANCE_APPROVAL_THRESHOLD_TWD" => Some("5000".to_owned()),
            _ => None,
        });
        assert!(matches!(
            invalid,
            Err(ConfigError::InvalidValue {
                key: "REFUND_FINANCE_APPROVAL_THRESHOLD_TWD",
                ..
            })
        ));
    }

    #[test]
    fn audit_chain_shards_validates_bounds() {
        let default_cfg = AppConfig::from_lookup(|_| None).unwrap();
        assert_eq!(default_cfg.audit_chain_shards, 1);

        let custom_cfg = AppConfig::from_lookup(|key| match key {
            "AUDIT_CHAIN_SHARDS" => Some("8".to_owned()),
            _ => None,
        })
        .unwrap();
        assert_eq!(custom_cfg.audit_chain_shards, 8);

        for invalid_value in ["0", "65"] {
            let err = AppConfig::from_lookup(|key| match key {
                "AUDIT_CHAIN_SHARDS" => Some(invalid_value.to_owned()),
                _ => None,
            });
            assert!(matches!(
                err,
                Err(ConfigError::InvalidValue {
                    key: "AUDIT_CHAIN_SHARDS",
                    ..
                })
            ));
        }
    }

    #[test]
    fn trusted_proxy_cidrs_parse_and_match_ipv4_and_ipv6() {
        let cfg = AppConfig::from_lookup(|key| match key {
            "TRUSTED_PROXY_CIDRS" => Some("10.0.0.0/8, 127.0.0.1, fd00::/8".to_owned()),
            _ => None,
        })
        .unwrap();
        assert_eq!(cfg.trusted_proxy_cidrs.len(), 3);
        assert!(cfg.trusted_proxy_cidrs[0].contains("10.20.30.40".parse().unwrap()));
        assert!(cfg.trusted_proxy_cidrs[0].contains("::ffff:10.20.30.40".parse().unwrap()));
        assert!(!cfg.trusted_proxy_cidrs[0].contains("192.168.1.1".parse().unwrap()));
        assert!(cfg.trusted_proxy_cidrs[1].contains("127.0.0.1".parse().unwrap()));
        assert!(!cfg.trusted_proxy_cidrs[1].contains("127.0.0.2".parse().unwrap()));
        assert!(cfg.trusted_proxy_cidrs[2].contains("fd12::1".parse().unwrap()));
        assert!(!cfg.trusted_proxy_cidrs[2].contains("2001:db8::1".parse().unwrap()));

        // /0 matches all addresses in its family, /128 matches single IPv6.
        let any_v4 = TrustedProxyCidr::parse("0.0.0.0/0").unwrap();
        assert!(any_v4.contains("203.0.113.9".parse().unwrap()));
        let exact_v6 = TrustedProxyCidr::parse("::1/128").unwrap();
        assert!(exact_v6.contains("::1".parse().unwrap()));
        assert!(!exact_v6.contains("::2".parse().unwrap()));

        for bad in ["10.0.0.0/33", "fd00::/129", "not-an-ip/24"] {
            let invalid = AppConfig::from_lookup(|key| match key {
                "TRUSTED_PROXY_CIDRS" => Some(bad.to_owned()),
                _ => None,
            });
            assert!(
                matches!(
                    invalid,
                    Err(ConfigError::InvalidValue {
                        key: "TRUSTED_PROXY_CIDRS",
                        ..
                    })
                ),
                "expected invalid CIDR error for {bad}"
            );
        }
    }

    #[test]
    fn audit_hmac_key_validates_minimum_length() {
        let too_short = AppConfig::from_lookup(|key| match key {
            "AUDIT_HMAC_KEY" => Some("short-key".to_owned()),
            _ => None,
        });
        assert!(matches!(
            too_short,
            Err(ConfigError::InsecureConfig {
                key: "AUDIT_HMAC_KEY",
                ..
            })
        ));

        let valid = AppConfig::from_lookup(|key| match key {
            "AUDIT_HMAC_KEY" => Some("audit-hmac-secret-key-at-least-32-bytes-long".to_owned()),
            _ => None,
        })
        .unwrap();
        assert!(valid.audit_hmac_key.is_some());
    }

    #[test]
    fn production_requires_https_gateway_and_empty_default_cors() {
        let dev = AppConfig::from_lookup(|_| None).unwrap();
        assert_eq!(dev.cors_allowed_origins, vec!["http://localhost:3000"]);

        let prod_lookup = |gw_url: &str, allow_mocks: Option<&str>| {
            let url = gw_url.to_owned();
            let allow = allow_mocks.map(str::to_owned);
            AppConfig::from_lookup(move |key| match key {
                "APP_ENV" => Some("production".to_owned()),
                "JWT_SECRET" => {
                    Some("prod-strong-jwt-secret-key-with-more-than-32-bytes".to_owned())
                }
                "LINE_CHANNEL_SECRET" => Some("real-line-channel-secret".to_owned()),
                "LINE_CHANNEL_ACCESS_TOKEN" => Some("real-line-access-token".to_owned()),
                "LLM_PROVIDER" => Some("openai".to_owned()),
                "OPENAI_API_KEY" => Some("sk-prod-test".to_owned()),
                "PAYMENT_GATEWAY_PROVIDER" => Some("http".to_owned()),
                "PAYMENT_GATEWAY_BASE_URL" => Some(url.clone()),
                "PAYMENT_GATEWAY_API_KEY" => Some("sk-psp-test".to_owned()),
                "ALLOW_PROD_MOCKS" => allow.clone(),
                _ => None,
            })
        };

        assert!(matches!(
            prod_lookup("http://psp.example.com", None),
            Err(ConfigError::InsecureConfig {
                key: "PAYMENT_GATEWAY_BASE_URL",
                ..
            })
        ));
        let overridden = prod_lookup("http://psp.example.com", Some("true")).unwrap();
        assert_eq!(overridden.cors_allowed_origins, Vec::<String>::new());

        let secure = prod_lookup("https://psp.example.com", None).unwrap();
        assert_eq!(secure.cors_allowed_origins, Vec::<String>::new());
    }
}
