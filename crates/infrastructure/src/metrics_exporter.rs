//! Shared Prometheus recorder configuration with explicit histogram buckets.
//!
//! Ensures `metrics::histogram!` calls export `*_bucket` series required by
//! `histogram_quantile(...)` queries in Grafana dashboards and Prometheus alerts.

use metrics_exporter_prometheus::{BuildError, Matcher, PrometheusBuilder, PrometheusHandle};

/// Standard `Content-Type` header for Prometheus text exposition format 0.0.4.
pub const PROMETHEUS_CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

/// Latency histogram buckets (seconds) covering fast API calls through long LLM runs.
pub const DURATION_HISTOGRAM_BUCKETS: [f64; 14] = [
    0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0, 60.0, 120.0,
];

/// Token-count histogram buckets covering typical single-turn and multi-turn LLM calls.
pub const LLM_TOKEN_HISTOGRAM_BUCKETS: [f64; 9] = [
    64.0, 256.0, 512.0, 1024.0, 2048.0, 4096.0, 8192.0, 16384.0, 32768.0,
];

/// Builds a [`PrometheusBuilder`] configured with explicit buckets for latency and LLM token histograms.
pub fn build_prometheus_builder() -> Result<PrometheusBuilder, BuildError> {
    PrometheusBuilder::new()
        .set_buckets_for_metric(
            Matcher::Suffix("_duration_seconds".to_owned()),
            &DURATION_HISTOGRAM_BUCKETS,
        )?
        .set_buckets_for_metric(
            Matcher::Full("llm_call_tokens".to_owned()),
            &LLM_TOKEN_HISTOGRAM_BUCKETS,
        )
}

/// Installs the global Prometheus recorder with explicit histogram buckets.
pub fn install_prometheus_recorder() -> Result<PrometheusHandle, BuildError> {
    build_prometheus_builder()?.install_recorder()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn prometheus_builder_exports_bucket_series_for_duration_and_token_histograms() {
        let recorder = build_prometheus_builder().unwrap().build_recorder();
        let handle = recorder.handle();
        let _guard = metrics::set_default_local_recorder(&recorder);

        metrics::histogram!("http_request_duration_seconds").record(0.12);
        metrics::histogram!("payment_gateway_duration_seconds").record(0.45);
        metrics::histogram!("llm_call_duration_seconds").record(1.8);
        metrics::histogram!("llm_call_tokens").record(512.0);

        let rendered = handle.render();
        for metric in [
            "http_request_duration_seconds_bucket{",
            "payment_gateway_duration_seconds_bucket{",
            "llm_call_duration_seconds_bucket{",
            "llm_call_tokens_bucket{",
        ] {
            assert!(
                rendered.contains(metric),
                "expected Prometheus output to contain '{metric}', got:\n{rendered}"
            );
        }
    }
}
