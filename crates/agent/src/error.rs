//! Error types emitted by the LLM Agent role.

use domain::DomainError;
use thiserror::Error;

/// Errors returned during agent configuration, tool invocation, or model completion.
#[derive(Debug, Error)]
pub enum AgentError {
    /// Missing or invalid LLM provider configuration.
    #[error("agent configuration error: {0}")]
    Configuration(String),

    /// Upstream LLM provider request failed.
    #[error("LLM provider error: {0}")]
    Provider(String),

    /// Configured LLM model was not found or has been deprecated/removed upstream (HTTP 404).
    #[error("LLM model not found ({provider}/{model}): {detail}")]
    ModelNotFound {
        provider: &'static str,
        model: String,
        detail: String,
    },

    /// Upstream LLM provider rejected authentication or authorization (HTTP 401/403).
    #[error("LLM authentication error ({provider}): {detail}")]
    Authentication {
        provider: &'static str,
        detail: String,
    },

    /// Read-only tool execution failed.
    #[error("tool execution error: {0}")]
    ToolExecution(String),

    /// Model returned invalid or unparseable structured output.
    #[error("invalid model output: {0}")]
    InvalidOutput(String),

    /// Underlying domain or persistence port error.
    #[error(transparent)]
    Domain(#[from] DomainError),
}

impl AgentError {
    /// Credential or model configuration failures that must not be masked by a fallback reply.
    pub fn is_fatal_provider_error(&self) -> bool {
        matches!(
            self,
            Self::Authentication { .. } | Self::ModelNotFound { .. }
        )
    }
}
