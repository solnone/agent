//! Composite failover agent with cooldown half-open circuit breaker across LLM providers.

use std::{
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use async_trait::async_trait;
use tracing::{error, warn};

use crate::{
    error::AgentError,
    intent::{AgentAnalysisInput, AgentAnalysisOutput, AgentProgressCallback},
};

use super::{
    MAX_TOTAL_ANALYSIS_BUDGET_SECS, PRIMARY_FAILOVER_BUDGET_SECS, RefundAgent, report_progress,
};

const DEFAULT_FAILOVER_BREAKER_THRESHOLD: u32 = 3;
const DEFAULT_FAILOVER_BREAKER_COOLDOWN: Duration = Duration::from_secs(60);
const DEFAULT_MODEL_NOT_FOUND_COOLDOWN: Duration = Duration::from_secs(300);

#[derive(Debug, Clone, Copy)]
enum CircuitBreakerState {
    Closed { consecutive_failures: u32 },
    Open { open_until: Instant },
    HalfOpen { probe_in_flight: bool },
}

impl Default for CircuitBreakerState {
    fn default() -> Self {
        Self::Closed {
            consecutive_failures: 0,
        }
    }
}

/// RAII guard ensuring a cancelled/dropped half-open probe releases `probe_in_flight`.
struct HalfOpenProbeGuard<'a> {
    breaker: &'a Mutex<CircuitBreakerState>,
    active: bool,
}

impl HalfOpenProbeGuard<'_> {
    fn disarm(&mut self) {
        self.active = false;
    }
}

impl Drop for HalfOpenProbeGuard<'_> {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        if let Ok(mut guard) = self.breaker.lock()
            && matches!(*guard, CircuitBreakerState::HalfOpen { .. })
        {
            *guard = CircuitBreakerState::HalfOpen {
                probe_in_flight: false,
            };
        }
    }
}

enum PermitOutcome<'a> {
    Allow(Option<HalfOpenProbeGuard<'a>>),
    Bypass,
}

/// Composite `RefundAgent` that fails over to a secondary provider on transient
/// [`AgentError::Provider`], [`AgentError::ModelNotFound`], and [`AgentError::Authentication`]
/// failures with a single-probe half-open cooldown circuit breaker.
pub struct FallbackRefundAgent {
    primary: Arc<dyn RefundAgent>,
    fallback: Arc<dyn RefundAgent>,
    primary_name: &'static str,
    fallback_name: &'static str,
    breaker_threshold: u32,
    breaker_cooldown: Duration,
    model_not_found_cooldown: Duration,
    total_budget: Duration,
    primary_budget: Duration,
    breaker: Mutex<CircuitBreakerState>,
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
            total_budget: Duration::from_secs(MAX_TOTAL_ANALYSIS_BUDGET_SECS),
            primary_budget: Duration::from_secs(PRIMARY_FAILOVER_BUDGET_SECS),
            breaker: Mutex::new(CircuitBreakerState::default()),
        }
    }

    /// Overrides the shared end-to-end analysis budget and primary-attempt cap before failover.
    #[must_use]
    pub fn with_budgets(mut self, total_budget: Duration, primary_budget: Duration) -> Self {
        let total = total_budget.max(Duration::from_millis(1));
        self.total_budget = total;
        self.primary_budget = primary_budget.max(Duration::from_millis(1)).min(total);
        self
    }

    /// Overrides the consecutive provider-failure threshold and transient bypass cooldown duration.
    #[must_use]
    pub fn with_circuit_breaker(mut self, failure_threshold: u32, cooldown: Duration) -> Self {
        self.breaker_threshold = failure_threshold.max(1);
        self.breaker_cooldown = cooldown;
        self
    }

    /// Overrides the longer cooldown used when the primary model is missing or unauthenticated.
    #[must_use]
    pub fn with_model_not_found_cooldown(mut self, cooldown: Duration) -> Self {
        self.model_not_found_cooldown = cooldown;
        self
    }

    fn try_acquire_primary(&self) -> PermitOutcome<'_> {
        let mut guard = self
            .breaker
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let now = Instant::now();
        match *guard {
            CircuitBreakerState::Closed { .. } => PermitOutcome::Allow(None),
            CircuitBreakerState::Open { open_until } if now < open_until => PermitOutcome::Bypass,
            CircuitBreakerState::HalfOpen {
                probe_in_flight: true,
            } => PermitOutcome::Bypass,
            CircuitBreakerState::Open { .. }
            | CircuitBreakerState::HalfOpen {
                probe_in_flight: false,
            } => {
                *guard = CircuitBreakerState::HalfOpen {
                    probe_in_flight: true,
                };
                PermitOutcome::Allow(Some(HalfOpenProbeGuard {
                    breaker: &self.breaker,
                    active: true,
                }))
            }
        }
    }

    fn record_primary_success(&self) {
        let mut guard = self
            .breaker
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = CircuitBreakerState::Closed {
            consecutive_failures: 0,
        };
    }

    fn record_primary_provider_failure(&self) -> bool {
        let mut guard = self
            .breaker
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match *guard {
            CircuitBreakerState::Closed {
                consecutive_failures,
            } => {
                let next = consecutive_failures.saturating_add(1);
                if next >= self.breaker_threshold {
                    *guard = CircuitBreakerState::Open {
                        open_until: Instant::now() + self.breaker_cooldown,
                    };
                    true
                } else {
                    *guard = CircuitBreakerState::Closed {
                        consecutive_failures: next,
                    };
                    false
                }
            }
            CircuitBreakerState::HalfOpen { .. } => {
                *guard = CircuitBreakerState::Open {
                    open_until: Instant::now() + self.breaker_cooldown,
                };
                true
            }
            CircuitBreakerState::Open { .. } => false,
        }
    }

    fn trip_circuit_immediately(&self, cooldown: Duration) -> bool {
        let mut guard = self
            .breaker
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let was_open = matches!(*guard, CircuitBreakerState::Open { .. });
        *guard = CircuitBreakerState::Open {
            open_until: Instant::now() + cooldown,
        };
        !was_open
    }

    async fn failover_to_fallback(
        &self,
        input: AgentAnalysisInput,
        on_progress: Option<AgentProgressCallback>,
        progress_stage: &str,
        overall_deadline: Instant,
    ) -> Result<AgentAnalysisOutput, AgentError> {
        metrics::counter!(
            "llm_provider_failover_total",
            "primary" => self.primary_name,
            "fallback" => self.fallback_name
        )
        .increment(1);
        report_progress(on_progress.as_ref(), progress_stage, 0);
        self.fallback
            .analyze_with_deadline(input, on_progress, Some(overall_deadline))
            .await
    }
}

#[async_trait]
impl RefundAgent for FallbackRefundAgent {
    async fn analyze(&self, input: AgentAnalysisInput) -> Result<AgentAnalysisOutput, AgentError> {
        self.analyze_with_deadline(input, None, None).await
    }

    async fn analyze_with_progress(
        &self,
        input: AgentAnalysisInput,
        on_progress: Option<AgentProgressCallback>,
    ) -> Result<AgentAnalysisOutput, AgentError> {
        self.analyze_with_deadline(input, on_progress, None).await
    }

    async fn analyze_with_deadline(
        &self,
        input: AgentAnalysisInput,
        on_progress: Option<AgentProgressCallback>,
        deadline: Option<Instant>,
    ) -> Result<AgentAnalysisOutput, AgentError> {
        let now = Instant::now();
        let own_deadline = now + self.total_budget;
        let overall_deadline = deadline.map_or(own_deadline, |d| d.min(own_deadline));

        let mut probe_guard = match self.try_acquire_primary() {
            PermitOutcome::Allow(guard) => guard,
            PermitOutcome::Bypass => {
                warn!(
                    primary = self.primary_name,
                    fallback = self.fallback_name,
                    "primary LLM circuit breaker is open or probing; routing directly to fallback provider"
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
                    .analyze_with_deadline(input, on_progress, Some(overall_deadline))
                    .await;
            }
        };

        let primary_deadline = (now + self.primary_budget).min(overall_deadline);
        let result = self
            .primary
            .analyze_with_deadline(input.clone(), on_progress.clone(), Some(primary_deadline))
            .await;

        if let Some(guard) = probe_guard.as_mut() {
            guard.disarm();
        }

        match result {
            Ok(output) => {
                self.record_primary_success();
                Ok(output)
            }
            Err(err @ (AgentError::ModelNotFound { .. } | AgentError::Authentication { .. })) => {
                let cooldown = self.model_not_found_cooldown;
                let tripped = self.trip_circuit_immediately(cooldown);
                let stage = if matches!(err, AgentError::Authentication { .. }) {
                    error!(
                        primary = self.primary_name,
                        fallback = self.fallback_name,
                        cooldown_secs = cooldown.as_secs_f64(),
                        error = %err,
                        "primary LLM authentication failed (401/403); tripping circuit breaker immediately and failing over"
                    );
                    "fallback provider (auth error)"
                } else {
                    error!(
                        primary = self.primary_name,
                        fallback = self.fallback_name,
                        cooldown_secs = cooldown.as_secs_f64(),
                        error = %err,
                        "primary LLM model not found (404); tripping circuit breaker immediately and failing over"
                    );
                    "fallback provider (model not found)"
                };
                if tripped {
                    metrics::counter!(
                        "llm_provider_circuit_opened_total",
                        "primary" => self.primary_name
                    )
                    .increment(1);
                }
                self.failover_to_fallback(input, on_progress, stage, overall_deadline)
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
                self.failover_to_fallback(input, on_progress, "fallback provider", overall_deadline)
                    .await
            }
            Err(other) => {
                // Non-provider errors leave breaker state closed on a successful half-open reach.
                if probe_guard.is_some() {
                    self.record_primary_success();
                }
                Err(other)
            }
        }
    }
}
