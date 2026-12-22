//! LLM token usage accumulation and Prometheus metrics reporting.

use rig_core::completion::Usage;
use serde::{Deserialize, Serialize};

/// Aggregated token consumption across all upstream LLM calls in one analysis pass.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LlmUsageSummary {
    pub provider: String,
    pub model: String,
    pub calls: u32,
    pub usage_reported_calls: u32,
    pub input_tokens: u64,
    pub output_tokens: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cached_input_tokens: Option<u64>,
    pub total_tokens: u64,
}

/// Returns `true` when the provider reported at least one core token counter.
pub(crate) const fn has_token_counts(usage: &Usage) -> bool {
    usage.input_tokens.is_some() || usage.output_tokens.is_some() || usage.total_tokens.is_some()
}

/// Returns `total_tokens` when reported, or the saturating sum of reported input/output counts.
pub(crate) fn effective_total_tokens(usage: &Usage) -> Option<u64> {
    usage
        .total_tokens
        .or_else(|| match (usage.input_tokens, usage.output_tokens) {
            (None, None) => None,
            (input, output) => Some(input.unwrap_or(0).saturating_add(output.unwrap_or(0))),
        })
}

/// Converts a token count to `f64` for Prometheus histograms without lossy `u64 as f64` casts.
fn tokens_to_f64(tokens: u64) -> f64 {
    f64::from(u32::try_from(tokens).unwrap_or(u32::MAX))
}

/// Accumulates token counts across multi-turn tool calls and optional structured finalization.
pub(crate) struct LlmUsageAccumulator {
    provider: &'static str,
    model: String,
    calls: u32,
    usage_reported_calls: u32,
    input_tokens: u64,
    output_tokens: u64,
    cached_input_tokens: Option<u64>,
    total_tokens: u64,
}

impl LlmUsageAccumulator {
    pub(crate) fn new(provider: &'static str, model: impl Into<String>) -> Self {
        Self {
            provider,
            model: model.into(),
            calls: 0,
            usage_reported_calls: 0,
            input_tokens: 0,
            output_tokens: 0,
            cached_input_tokens: None,
            total_tokens: 0,
        }
    }

    pub(crate) fn record(&mut self, usage: &Usage) {
        self.calls = self.calls.saturating_add(1);
        if has_token_counts(usage) {
            self.usage_reported_calls = self.usage_reported_calls.saturating_add(1);
        }
        if let Some(input) = usage.input_tokens {
            self.input_tokens = self.input_tokens.saturating_add(input);
        }
        if let Some(output) = usage.output_tokens {
            self.output_tokens = self.output_tokens.saturating_add(output);
        }
        if let Some(cached) = usage.cached_input_tokens {
            self.cached_input_tokens =
                Some(self.cached_input_tokens.unwrap_or(0).saturating_add(cached));
        }
        if let Some(total) = effective_total_tokens(usage) {
            self.total_tokens = self.total_tokens.saturating_add(total);
        }
    }

    pub(crate) fn finish(self) -> Option<LlmUsageSummary> {
        if self.calls == 0 {
            return None;
        }
        Some(LlmUsageSummary {
            provider: self.provider.to_owned(),
            model: self.model,
            calls: self.calls,
            usage_reported_calls: self.usage_reported_calls,
            input_tokens: self.input_tokens,
            output_tokens: self.output_tokens,
            cached_input_tokens: self.cached_input_tokens,
            total_tokens: self.total_tokens,
        })
    }
}

/// Emits low-cardinality Prometheus token counters/histograms for one successful LLM call.
pub(crate) fn record_call_usage_metrics(
    provider: &'static str,
    model: &str,
    stage: &'static str,
    usage: &Usage,
) {
    if !has_token_counts(usage) {
        metrics::counter!(
            "llm_usage_missing_total",
            "provider" => provider,
            "model" => model.to_owned(),
            "stage" => stage
        )
        .increment(1);
        return;
    }

    if let Some(input) = usage.input_tokens {
        metrics::counter!(
            "llm_tokens_total",
            "provider" => provider,
            "model" => model.to_owned(),
            "stage" => stage,
            "token_type" => "input"
        )
        .increment(input);
        metrics::histogram!(
            "llm_call_tokens",
            "provider" => provider,
            "stage" => stage,
            "token_type" => "input"
        )
        .record(tokens_to_f64(input));
    }

    if let Some(output) = usage.output_tokens {
        metrics::counter!(
            "llm_tokens_total",
            "provider" => provider,
            "model" => model.to_owned(),
            "stage" => stage,
            "token_type" => "output"
        )
        .increment(output);
        metrics::histogram!(
            "llm_call_tokens",
            "provider" => provider,
            "stage" => stage,
            "token_type" => "output"
        )
        .record(tokens_to_f64(output));
    }

    if let Some(cached) = usage.cached_input_tokens
        && cached > 0
    {
        metrics::counter!(
            "llm_tokens_total",
            "provider" => provider,
            "model" => model.to_owned(),
            "stage" => stage,
            "token_type" => "cached_input"
        )
        .increment(cached);
    }
}
