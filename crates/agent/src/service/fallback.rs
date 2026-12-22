//! Composite failover agent with cooldown circuit breaker across LLM providers.

use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use async_trait::async_trait;
use tracing::{error, warn};

use crate::{
    error::AgentError,
    intent::{AgentAnalysisInput, AgentAnalysisOutput, AgentProgressCallback},
};

use super::{RefundAgent, report_progress};

const DEFAULT_FAILOVER_BREAKER_THRESHOLD: u32 = 3;
const DEFAULT_FAILOVER_BREAKER_COOLDOWN: Duration = Duration::from_secs(60);
const DEFAULT_MODEL_NOT_FOUND_COOLDOWN: Duration = Duration::from_secs(300);

#[derive(Debug, Default)]
struct CircuitBreakerState {
    consecutive_failures: u32,
    open_until: Option<Instant>,
}

/// Composite `RefundAgent` that fails over to a secondary provider on transient
/// [`AgentError::Provider`] failures (timeouts, 5xx, rate limits) with a cooldown circuit breaker.
pub struct FallbackRefundAgent {
    primary: Arc<dyn RefundAgent>,
    fallback: Arc<dyn RefundAgent>,
    primary_name: &'static str,
    fallback_name: &'static str,
    breaker_threshold: u32,
    breaker_cooldown: Duration,
    model_not_found_cooldown: Duration,
    breaker: std::sync::Mutex<CircuitBreakerState>,
}

impl FallbackRefundAgent {
    /// Constructs a failover agent pairing a primary and fallback provider.
    pub fn new(
        primary: Arc<dyn RefundAgent>,
        fallback: Arc<dyn RefundAgent>,
        primary_name: &'static str,
        fallback_name: &'static str,
    ) -> Self {
        Self {
            primary,
            fallback,
            primary_name,
            fallback_name,
            breaker_threshold: DEFAULT_FAILOVER_BREAKER_THRESHOLD,
            breaker_cooldown: DEFAULT_FAILOVER_BREAKER_COOLDOWN,
            model_not_found_cooldown: DEFAULT_MODEL_NOT_FOUND_COOLDOWN,
            breaker: std::sync::Mutex::new(CircuitBreakerState::default()),
        }
    }

    /// Overrides the consecutive provider-failure threshold and bypass cooldown duration.
    #[must_use]
    pub fn with_circuit_breaker(mut self, failure_threshold: u32, cooldown: Duration) -> Self {
        self.breaker_threshold = failure_threshold.max(1);
        self.breaker_cooldown = cooldown;
        self.model_not_found_cooldown = cooldown;
        self
    }

    fn is_circuit_open(&self) -> bool {
        self.breaker
            .lock()
            .ok()
            .and_then(|guard| guard.open_until)
            .is_some_and(|until| Instant::now() < until)
    }

    fn record_primary_success(&self) {
        if let Ok(mut guard) = self.breaker.lock() {
            guard.consecutive_failures = 0;
            guard.open_until = None;
        }
    }

    fn record_primary_provider_failure(&self) -> bool {
        let Ok(mut guard) = self.breaker.lock() else {
            return false;
        };
        guard.consecutive_failures = guard.consecutive_failures.saturating_add(1);
        if guard.consecutive_failures >= self.breaker_threshold {
            guard.open_until = Some(Instant::now() + self.breaker_cooldown);
            true
        } else {
            false
        }
    }

    fn trip_circuit_immediately(&self, cooldown: Duration) {
        if let Ok(mut guard) = self.breaker.lock() {
            guard.consecutive_failures = self.breaker_threshold;
            guard.open_until = Some(Instant::now() + cooldown);
        }
    }

    async fn failover_to_fallback(
        &self,
        input: AgentAnalysisInput,
        on_progress: Option<AgentProgressCallback>,
        progress_stage: &str,
    ) -> Result<AgentAnalysisOutput, AgentError> {
        metrics::counter!(
            "llm_provider_failover_total",
            "primary" => self.primary_name,
            "fallback" => self.fallback_name
        )
        .increment(1);
        report_progress(on_progress.as_ref(), progress_stage, 0);
        self.fallback
            .analyze_with_progress(input, on_progress)
            .await
    }
}

#[async_trait]
impl RefundAgent for FallbackRefundAgent {
    async fn analyze(&self, input: AgentAnalysisInput) -> Result<AgentAnalysisOutput, AgentError> {
        self.analyze_with_progress(input, None).await
    }

    async fn analyze_with_progress(
        &self,
        input: AgentAnalysisInput,
        on_progress: Option<AgentProgressCallback>,
    ) -> Result<AgentAnalysisOutput, AgentError> {
        if self.is_circuit_open() {
            warn!(
                primary = self.primary_name,
                fallback = self.fallback_name,
                "primary LLM circuit breaker is open; routing directly to fallback provider"
            );
            metrics::counter!(
                "llm_provider_circuit_bypass_total",
                "primary" => self.primary_name,
                "fallback" => self.fallback_name
            )
            .increment(1);
            report_progress(on_progress.as_ref(), "fallback provider (circuit open)", 0);
            return self
                .fallback
                .analyze_with_progress(input, on_progress)
                .await;
        }

        match self
            .primary
            .analyze_with_progress(input.clone(), on_progress.clone())
            .await
        {
            Ok(output) => {
                self.record_primary_success();
                Ok(output)
            }
            Err(err @ AgentError::ModelNotFound { .. }) => {
                let cooldown = self.model_not_found_cooldown;
                self.trip_circuit_immediately(cooldown);
                error!(
                    primary = self.primary_name,
                    fallback = self.fallback_name,
                    cooldown_secs = cooldown.as_secs_f64(),
                    error = %err,
                    "primary LLM model not found (404); tripping circuit breaker immediately and failing over"
                );
                metrics::counter!(
                    "llm_provider_circuit_opened_total",
                    "primary" => self.primary_name
                )
                .increment(1);
                self.failover_to_fallback(input, on_progress, "fallback provider (model not found)")
                    .await
            }
            Err(AgentError::Provider(err_msg)) => {
                if self.record_primary_provider_failure() {
                    warn!(
                        primary = self.primary_name,
                        fallback = self.fallback_name,
                        cooldown_secs = self.breaker_cooldown.as_secs_f64(),
                        "primary LLM circuit breaker opened"
                    );
                    metrics::counter!(
                        "llm_provider_circuit_opened_total",
                        "primary" => self.primary_name
                    )
                    .increment(1);
                }
                warn!(
                    primary = self.primary_name,
                    fallback = self.fallback_name,
                    error = %err_msg,
                    "primary LLM provider failed; failing over to fallback provider"
                );
                self.failover_to_fallback(input, on_progress, "fallback provider")
                    .await
            }
            Err(other) => Err(other),
        }
    }
}
