//! Configuration-driven construction of `RefundAgent` providers and failover wrappers.

use std::{sync::Arc, time::Duration};

use domain::{AuditLogRepository, OrderRepository, RefundCaseRepository, RefundPolicyConfig};
use infrastructure::{AppConfig, LlmProviderKind};
use secrecy::SecretString;

use crate::{error::AgentError, mock_agent::MockRefundAgent};

use super::{FallbackRefundAgent, RefundAgent, RigRefundAgent};

fn apply_rig_tuning(agent: RigRefundAgent, config: &AppConfig) -> RigRefundAgent {
    agent
        .with_call_timeout(Duration::from_secs(config.llm_call_timeout_secs))
        .with_max_tokens(config.llm_max_tokens)
        .with_context_limits(config.llm_max_history_turns, config.llm_max_turn_chars)
}

fn build_provider_agent(
    provider: LlmProviderKind,
    config: &AppConfig,
    orders: Arc<dyn OrderRepository>,
    cases: Arc<dyn RefundCaseRepository>,
    audit_logs: Arc<dyn AuditLogRepository>,
    policy: RefundPolicyConfig,
) -> Result<Arc<dyn RefundAgent>, AgentError> {
    if config.app_env == infrastructure::AppEnvironment::Production
        && provider == LlmProviderKind::Mock
    {
        return Err(AgentError::Configuration(
            "mock LLM provider is forbidden in production".to_owned(),
        ));
    }
    match provider {
        LlmProviderKind::Mock => Ok(Arc::new(MockRefundAgent::new(
            orders, cases, audit_logs, policy,
        ))),
        LlmProviderKind::OpenAi => {
            let api_key = require_api_key(config.openai_api_key.as_ref(), "OPENAI_API_KEY")?;
            let agent = RigRefundAgent::from_openai(
                api_key,
                &config.openai_model,
                orders,
                cases,
                audit_logs,
                policy,
            );
            Ok(Arc::new(apply_rig_tuning(agent, config)))
        }
        LlmProviderKind::Gemini => {
            let api_key = require_api_key(config.gemini_api_key.as_ref(), "GEMINI_API_KEY")?;
            let agent = RigRefundAgent::from_gemini(
                api_key,
                &config.gemini_model,
                orders,
                cases,
                audit_logs,
                policy,
            );
            Ok(Arc::new(apply_rig_tuning(agent, config)))
        }
        LlmProviderKind::Sidrune => {
            let api_key = require_api_key(config.sidrune_api_key.as_ref(), "SIDRUNE_API_KEY")?;
            let agent = RigRefundAgent::from_sidrune(
                api_key,
                &config.sidrune_base_url,
                &config.sidrune_model,
                orders,
                cases,
                audit_logs,
                policy,
            );
            Ok(Arc::new(apply_rig_tuning(agent, config)))
        }
    }
}

/// Builds the configured `RefundAgent` implementation from `AppConfig`.
pub fn build_refund_agent(
    config: &AppConfig,
    orders: Arc<dyn OrderRepository>,
    cases: Arc<dyn RefundCaseRepository>,
    audit_logs: Arc<dyn AuditLogRepository>,
    policy: RefundPolicyConfig,
) -> Result<Arc<dyn RefundAgent>, AgentError> {
    let primary = build_provider_agent(
        config.llm_provider,
        config,
        Arc::clone(&orders),
        Arc::clone(&cases),
        Arc::clone(&audit_logs),
        policy.clone(),
    )?;

    let Some(fallback_kind) = config.llm_fallback_provider else {
        return Ok(primary);
    };
    if fallback_kind == config.llm_provider {
        return Err(AgentError::Configuration(
            "LLM_FALLBACK_PROVIDER must differ from LLM_PROVIDER".to_owned(),
        ));
    }
    let fallback = build_provider_agent(fallback_kind, config, orders, cases, audit_logs, policy)?;
    Ok(Arc::new(FallbackRefundAgent::new(
        primary,
        fallback,
        config.llm_provider.as_str(),
        fallback_kind.as_str(),
    )))
}

fn require_api_key<'a>(
    key: Option<&'a SecretString>,
    env_name: &str,
) -> Result<&'a SecretString, AgentError> {
    key.ok_or_else(|| AgentError::Configuration(format!("missing {env_name}")))
}
