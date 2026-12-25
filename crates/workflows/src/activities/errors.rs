//! Activity error classification mapping Role 1 / Role 3 errors into Temporal retry semantics.

use agent::AgentError;
use domain::{DomainError, GatewayError};
use infrastructure::RefundExecutionError;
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
        AgentError::ModelNotFound { .. } | AgentError::Authentication { .. } => {
            non_retryable(err.to_string())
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
        DomainError::Infrastructure(msg)
        | DomainError::OptimisticLockConflict(msg)
        | DomainError::IdempotencyInProgress { key: msg, .. } => {
            ActivityError::from(anyhow::anyhow!("transient infrastructure error: {msg}"))
        }
        other => non_retryable(other.to_string()),
    }
}

pub(super) fn map_refund_execution_error(err: RefundExecutionError) -> ActivityError {
    match err {
        RefundExecutionError::Domain(domain_err) => map_domain_error(domain_err),
        RefundExecutionError::Gateway(gw_err) => map_gateway_query_error(gw_err),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_non_retryable(err: ActivityError, expected: bool) {
        let ActivityError::Application(app) = err else {
            panic!("expected ActivityError::Application, got {err:?}");
        };
        assert_eq!(app.is_non_retryable(), expected);
    }

    #[test]
    fn map_agent_error_classifies_retryable_vs_non_retryable() {
        assert_non_retryable(
            map_agent_error(AgentError::Provider("rate limit".to_owned())),
            false,
        );
        assert_non_retryable(
            map_agent_error(AgentError::ModelNotFound {
                provider: "openai",
                model: "retired-model".to_owned(),
                detail: "HTTP 404".to_owned(),
            }),
            true,
        );
        assert_non_retryable(
            map_agent_error(AgentError::Authentication {
                provider: "openai",
                detail: "HTTP 401".to_owned(),
            }),
            true,
        );
        assert_non_retryable(
            map_agent_error(AgentError::Configuration("missing key".to_owned())),
            true,
        );
        assert_non_retryable(
            map_agent_error(AgentError::ToolExecution("bad args".to_owned())),
            true,
        );
        assert_non_retryable(
            map_agent_error(AgentError::InvalidOutput("bad json".to_owned())),
            true,
        );
        assert_non_retryable(
            map_agent_error(AgentError::Domain(DomainError::Infrastructure(
                "db down".to_owned(),
            ))),
            false,
        );
        assert_non_retryable(
            map_agent_error(AgentError::Domain(DomainError::Validation(
                "invalid".to_owned(),
            ))),
            true,
        );
    }

    #[test]
    fn map_gateway_query_error_classifies_retryable_vs_non_retryable() {
        assert_non_retryable(
            map_gateway_query_error(GatewayError::TimeoutUnknownOutcome("timeout".to_owned())),
            false,
        );
        assert_non_retryable(
            map_gateway_query_error(GatewayError::TransientUnavailable("503".to_owned())),
            false,
        );
        assert_non_retryable(
            map_gateway_query_error(GatewayError::PermanentDecline("declined".to_owned())),
            true,
        );
    }

    #[test]
    fn map_domain_error_classifies_retryable_vs_non_retryable() {
        assert_non_retryable(
            map_domain_error(DomainError::Infrastructure("connection reset".to_owned())),
            false,
        );
        assert_non_retryable(
            map_domain_error(DomainError::OptimisticLockConflict(
                "stale version".to_owned(),
            )),
            false,
        );
        assert_non_retryable(
            map_domain_error(DomainError::IdempotencyInProgress {
                scope: "s".to_owned(),
                key: "k".to_owned(),
            }),
            false,
        );
        for err in [
            DomainError::NotFound("missing".to_owned()),
            DomainError::Conflict("conflict".to_owned()),
            DomainError::Forbidden("forbidden".to_owned()),
            DomainError::Validation("invalid".to_owned()),
            DomainError::InvalidStateTransition {
                from: "A".to_owned(),
                to: "B".to_owned(),
            },
            DomainError::IdempotencyPayloadMismatch {
                scope: "s".to_owned(),
                key: "k".to_owned(),
            },
        ] {
            assert_non_retryable(map_domain_error(err), true);
        }
    }
}
