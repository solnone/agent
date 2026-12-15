//! Activity error classification mapping Role 1 / Role 3 errors into Temporal retry semantics.

use agent::AgentError;
use domain::{DomainError, GatewayError};
use temporalio_sdk::{ApplicationFailure, activities::ActivityError};

pub(super) fn non_retryable(msg: impl Into<String>) -> ActivityError {
    ActivityError::application(ApplicationFailure::non_retryable(anyhow::anyhow!(
        msg.into()
    )))
}

pub(super) fn map_agent_error(err: AgentError) -> ActivityError {
    match err {
        AgentError::Provider(msg) => {
            ActivityError::from(anyhow::anyhow!("transient LLM provider error: {msg}"))
        }
        AgentError::Configuration(msg)
        | AgentError::ToolExecution(msg)
        | AgentError::InvalidOutput(msg) => non_retryable(msg),
        AgentError::Domain(domain_err) => map_domain_error(domain_err),
    }
}

pub(super) fn map_gateway_query_error(err: GatewayError) -> ActivityError {
    match err {
        GatewayError::TimeoutUnknownOutcome(msg) | GatewayError::TransientUnavailable(msg) => {
            ActivityError::from(anyhow::anyhow!("transient gateway query failure: {msg}"))
        }
        GatewayError::PermanentDecline(msg) => non_retryable(msg),
    }
}

pub(super) fn map_domain_error(err: DomainError) -> ActivityError {
    match err {
        DomainError::Infrastructure(msg) | DomainError::IdempotencyInProgress { key: msg, .. } => {
            ActivityError::from(anyhow::anyhow!("transient infrastructure error: {msg}"))
        }
        other => non_retryable(other.to_string()),
    }
}
