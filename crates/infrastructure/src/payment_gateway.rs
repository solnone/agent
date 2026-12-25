//! Payment gateway adapter with injectable timeout and failure modes for reconciliation testing.

use std::{
    collections::{HashMap, VecDeque},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use domain::{
    GatewayError, GatewayQueryResult, GatewayRefundRequest, GatewayRefundResponse, PaymentGateway,
};
use reqwest::{Client, StatusCode, Url};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::config::{AppConfig, ConfigError, PaymentGatewayKind};

/// Scriptable fault behaviors for simulating real-world payment gateway failure modes.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub enum FaultMode {
    /// Normal immediate success.
    #[default]
    Normal,
    /// Gateway commits the refund internally, then times out before sending HTTP response.
    TimeoutAfterCommit,
    /// Network timeout before request reaches the gateway ledger.
    TimeoutBeforeCommit,
    /// Transient HTTP 503 unavailability.
    Transient503,
    /// Permanent business/bank decline.
    HardDecline(String),
}

#[derive(Debug, Clone)]
struct CommittedRefund {
    provider_tx_id: String,
    amount_minor: i64,
    settled_at: DateTime<Utc>,
}

#[derive(Debug, Default)]
struct MockGatewayState {
    default_mode: FaultMode,
    scripted_faults: VecDeque<FaultMode>,
    committed: HashMap<String, CommittedRefund>,
    declined: HashMap<String, String>,
    total_execute_calls: usize,
}

fn commit_refund(
    committed: &mut HashMap<String, CommittedRefund>,
    provider_idempotency_key: String,
    amount_minor: i64,
) -> GatewayRefundResponse {
    let provider_tx_id = format!("pgw-tx-{}", Uuid::new_v4());
    let settled_at = Utc::now();
    committed.insert(
        provider_idempotency_key,
        CommittedRefund {
            provider_tx_id: provider_tx_id.clone(),
            amount_minor,
            settled_at,
        },
    );
    GatewayRefundResponse {
        provider_tx_id,
        settled_at,
    }
}

/// Fault-injecting payment gateway double verifying idempotency and timeout reconciliation.
#[derive(Debug, Default, Clone)]
pub struct MockPaymentGateway {
    state: Arc<Mutex<MockGatewayState>>,
}

impl MockPaymentGateway {
    /// Creates a new gateway defaulting to `FaultMode::Normal`.
    pub fn new() -> Self {
        Self::default()
    }

    /// Enqueues a one-shot fault mode for the next `execute_refund` invocation.
    pub fn enqueue_fault(&self, mode: FaultMode) {
        if let Ok(mut guard) = self.state.lock() {
            guard.scripted_faults.push_back(mode);
        }
    }

    /// Returns the total number of distinct refunds committed on the gateway ledger.
    pub fn committed_refund_count(&self) -> usize {
        self.state.lock().map_or(0, |guard| guard.committed.len())
    }

    /// Returns total `execute_refund` invocations received.
    pub fn total_execute_calls(&self) -> usize {
        self.state
            .lock()
            .map_or(0, |guard| guard.total_execute_calls)
    }
}

#[async_trait]
impl PaymentGateway for MockPaymentGateway {
    async fn execute_refund(
        &self,
        req: GatewayRefundRequest,
    ) -> Result<GatewayRefundResponse, GatewayError> {
        let mut guard = self.state.lock().map_err(|err| {
            GatewayError::TransientUnavailable(format!("gateway lock poisoned: {err}"))
        })?;
        guard.total_execute_calls += 1;

        if let Some(existing) = guard.committed.get(&req.provider_idempotency_key) {
            return Ok(GatewayRefundResponse {
                provider_tx_id: existing.provider_tx_id.clone(),
                settled_at: existing.settled_at,
            });
        }

        if let Some(reason) = guard.declined.get(&req.provider_idempotency_key) {
            return Err(GatewayError::PermanentDecline(reason.clone()));
        }

        let mode = guard
            .scripted_faults
            .pop_front()
            .unwrap_or_else(|| guard.default_mode.clone());

        match mode {
            FaultMode::Normal => Ok(commit_refund(
                &mut guard.committed,
                req.provider_idempotency_key,
                req.amount.minor(),
            )),
            FaultMode::TimeoutAfterCommit => {
                commit_refund(
                    &mut guard.committed,
                    req.provider_idempotency_key,
                    req.amount.minor(),
                );
                Err(GatewayError::TimeoutUnknownOutcome(
                    "gateway timed out after committing refund".to_owned(),
                ))
            }
            FaultMode::TimeoutBeforeCommit => Err(GatewayError::TimeoutUnknownOutcome(
                "network connection timed out before reaching gateway".to_owned(),
            )),
            FaultMode::Transient503 => Err(GatewayError::TransientUnavailable(
                "gateway returned HTTP 503 Service Unavailable".to_owned(),
            )),
            FaultMode::HardDecline(reason) => {
                guard
                    .declined
                    .insert(req.provider_idempotency_key, reason.clone());
                Err(GatewayError::PermanentDecline(reason))
            }
        }
    }

    async fn query_refund_by_idempotency_key(
        &self,
        provider_idempotency_key: &str,
    ) -> Result<GatewayQueryResult, GatewayError> {
        let guard = self.state.lock().map_err(|err| {
            GatewayError::TransientUnavailable(format!("gateway lock poisoned: {err}"))
        })?;

        if let Some(committed) = guard.committed.get(provider_idempotency_key) {
            return Ok(GatewayQueryResult::FoundSucceeded {
                provider_tx_id: committed.provider_tx_id.clone(),
                amount_minor: committed.amount_minor,
            });
        }

        if let Some(reason) = guard.declined.get(provider_idempotency_key) {
            return Ok(GatewayQueryResult::FoundFailed {
                reason: reason.clone(),
            });
        }

        Ok(GatewayQueryResult::NotFound)
    }
}

#[derive(Serialize)]
struct HttpRefundPayload<'a> {
    order_no: &'a str,
    amount_minor: i64,
    currency: &'a str,
    reason: &'a str,
}

#[derive(Deserialize)]
struct HttpRefundResponseBody {
    provider_tx_id: String,
    settled_at: DateTime<Utc>,
}

#[derive(Deserialize)]
struct HttpRefundQueryBody {
    status: String,
    provider_tx_id: Option<String>,
    amount_minor: Option<i64>,
    reason: Option<String>,
}

/// Production HTTP payment gateway adapter using bearer authentication and `Idempotency-Key`.
#[derive(Clone)]
pub struct HttpPaymentGateway {
    client: Client,
    base_url: String,
    api_key: SecretString,
}

impl HttpPaymentGateway {
    /// Constructs an `HttpPaymentGateway` targeting `base_url` with a 10-second request timeout.
    pub fn new(base_url: impl Into<String>, api_key: SecretString) -> Result<Self, ConfigError> {
        let base = base_url.into().trim().trim_end_matches('/').to_owned();
        if !(base.starts_with("http://") || base.starts_with("https://")) {
            return Err(ConfigError::InvalidValue {
                key: "PAYMENT_GATEWAY_BASE_URL",
                reason: "must start with http:// or https://".to_owned(),
            });
        }
        if api_key.expose_secret().trim().is_empty() {
            return Err(ConfigError::MissingEnv("PAYMENT_GATEWAY_API_KEY"));
        }
        let client = Client::builder()
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|err| ConfigError::InvalidValue {
                key: "PAYMENT_GATEWAY_BASE_URL",
                reason: format!("failed to build HTTP client: {err}"),
            })?;
        Ok(Self {
            client,
            base_url: base,
            api_key,
        })
    }
}

#[async_trait]
impl PaymentGateway for HttpPaymentGateway {
    #[tracing::instrument(skip_all, fields(order_no = %req.order_no, idempotency_key = %req.provider_idempotency_key))]
    async fn execute_refund(
        &self,
        req: GatewayRefundRequest,
    ) -> Result<GatewayRefundResponse, GatewayError> {
        let started = Instant::now();
        let result = self.execute_refund_http(req).await;
        record_gateway_metrics("execute", started, &result);
        result
    }

    #[tracing::instrument(skip_all, fields(idempotency_key = %provider_idempotency_key))]
    async fn query_refund_by_idempotency_key(
        &self,
        provider_idempotency_key: &str,
    ) -> Result<GatewayQueryResult, GatewayError> {
        let started = Instant::now();
        let result = self.query_refund_http(provider_idempotency_key).await;
        record_gateway_metrics("query", started, &result);
        result
    }
}

fn record_gateway_metrics<T>(
    operation: &'static str,
    started: Instant,
    result: &Result<T, GatewayError>,
) {
    let outcome = match result {
        Ok(_) => "ok",
        Err(GatewayError::TimeoutUnknownOutcome(_)) => "timeout",
        Err(GatewayError::TransientUnavailable(_)) => "transient",
        Err(GatewayError::PermanentDecline(_)) => "declined",
    };
    metrics::counter!(
        "payment_gateway_requests_total",
        "operation" => operation,
        "outcome" => outcome
    )
    .increment(1);
    metrics::histogram!(
        "payment_gateway_duration_seconds",
        "operation" => operation,
        "outcome" => outcome
    )
    .record(started.elapsed().as_secs_f64());
}

impl HttpPaymentGateway {
    async fn execute_refund_http(
        &self,
        req: GatewayRefundRequest,
    ) -> Result<GatewayRefundResponse, GatewayError> {
        let url = format!("{}/v1/refunds", self.base_url);
        let payload = HttpRefundPayload {
            order_no: &req.order_no,
            amount_minor: req.amount.minor(),
            currency: req.amount.currency().as_str(),
            reason: &req.reason,
        };

        let req = crate::telemetry::inject_current_trace_headers(
            self.client
                .post(&url)
                .bearer_auth(self.api_key.expose_secret())
                .header("Idempotency-Key", &req.provider_idempotency_key)
                .json(&payload),
        );
        let resp = req.send().await.map_err(|err| {
            GatewayError::TimeoutUnknownOutcome(format!(
                "payment gateway request failed or timed out: {err}"
            ))
        })?;

        let status = resp.status();
        if status.is_success() {
            let body: HttpRefundResponseBody = resp.json().await.map_err(|err| {
                GatewayError::TimeoutUnknownOutcome(format!(
                    "invalid gateway success response body: {err}"
                ))
            })?;
            if body.provider_tx_id.trim().is_empty() {
                return Err(GatewayError::TimeoutUnknownOutcome(
                    "gateway reported success without a transaction ID".to_owned(),
                ));
            }
            return Ok(GatewayRefundResponse {
                provider_tx_id: body.provider_tx_id,
                settled_at: body.settled_at,
            });
        }

        let err_text = resp.text().await.unwrap_or_default();
        if status.is_server_error()
            || matches!(status, StatusCode::REQUEST_TIMEOUT | StatusCode::CONFLICT)
        {
            return Err(GatewayError::TimeoutUnknownOutcome(format!(
                "payment gateway returned HTTP {status}: {err_text}"
            )));
        }
        if matches!(
            status,
            StatusCode::TOO_MANY_REQUESTS | StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN
        ) {
            return Err(GatewayError::TransientUnavailable(format!(
                "payment gateway returned HTTP {status}: {err_text}"
            )));
        }
        Err(GatewayError::PermanentDecline(format!(
            "payment gateway declined refund ({status}): {err_text}"
        )))
    }

    async fn query_refund_http(
        &self,
        provider_idempotency_key: &str,
    ) -> Result<GatewayQueryResult, GatewayError> {
        let key = provider_idempotency_key.trim();
        if key.is_empty() {
            return Err(GatewayError::PermanentDecline(
                "provider_idempotency_key must not be empty".to_owned(),
            ));
        }
        let url = build_query_refund_url(&self.base_url, key)?;
        let req = crate::telemetry::inject_current_trace_headers(
            self.client
                .get(url)
                .bearer_auth(self.api_key.expose_secret()),
        );
        let resp = req.send().await.map_err(|err| {
            GatewayError::TimeoutUnknownOutcome(format!(
                "payment gateway query failed or timed out: {err}"
            ))
        })?;

        let status = resp.status();
        if status == StatusCode::NOT_FOUND {
            return Err(GatewayError::TransientUnavailable(
                "gateway returned HTTP 404 without confirming the refund outcome".to_owned(),
            ));
        }
        if status.is_server_error()
            || matches!(
                status,
                StatusCode::TOO_MANY_REQUESTS | StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN
            )
        {
            let err_text = resp.text().await.unwrap_or_default();
            return Err(GatewayError::TransientUnavailable(format!(
                "payment gateway query returned HTTP {status}: {err_text}"
            )));
        }
        if !status.is_success() {
            let err_text = resp.text().await.unwrap_or_default();
            return Err(GatewayError::PermanentDecline(format!(
                "payment gateway query rejected ({status}): {err_text}"
            )));
        }

        let body: HttpRefundQueryBody = resp.json().await.map_err(|err| {
            GatewayError::TransientUnavailable(format!("invalid gateway query JSON: {err}"))
        })?;
        match body.status.trim().to_ascii_uppercase().as_str() {
            "SUCCEEDED" => match (body.provider_tx_id, body.amount_minor) {
                (Some(provider_tx_id), Some(amount_minor))
                    if !provider_tx_id.trim().is_empty() && amount_minor > 0 =>
                {
                    Ok(GatewayQueryResult::FoundSucceeded {
                        provider_tx_id,
                        amount_minor,
                    })
                }
                _ => Err(GatewayError::TransientUnavailable(
                    "gateway reported success without a valid transaction ID and amount".to_owned(),
                )),
            },
            "FAILED" => Ok(GatewayQueryResult::FoundFailed {
                reason: body
                    .reason
                    .unwrap_or_else(|| "gateway reported failed refund".to_owned()),
            }),
            "NOT_FOUND" => Ok(GatewayQueryResult::NotFound),
            "PENDING" => Err(GatewayError::TransientUnavailable(
                "refund is still pending at the gateway".to_owned(),
            )),
            other => Err(GatewayQueryResultParseError(other).into()),
        }
    }
}

fn build_query_refund_url(base_url: &str, idempotency_key: &str) -> Result<Url, GatewayError> {
    let mut url = Url::parse(base_url)
        .map_err(|err| GatewayError::TransientUnavailable(format!("invalid gateway URL: {err}")))?;
    url.path_segments_mut()
        .map_err(|()| {
            GatewayError::TransientUnavailable(
                "gateway base URL cannot accept path segments".to_owned(),
            )
        })?
        .pop_if_empty()
        .extend(["v1", "refunds", "by-idempotency-key", idempotency_key]);
    Ok(url)
}

struct GatewayQueryResultParseError<'a>(&'a str);

impl From<GatewayQueryResultParseError<'_>> for GatewayError {
    fn from(err: GatewayQueryResultParseError<'_>) -> Self {
        Self::TransientUnavailable(format!("unknown gateway query status '{}'", err.0))
    }
}

/// Builds the configured [`PaymentGateway`] adapter from [`AppConfig`].
pub fn build_payment_gateway(config: &AppConfig) -> Result<Arc<dyn PaymentGateway>, ConfigError> {
    if config.app_env == crate::config::AppEnvironment::Production
        && config.payment_gateway_provider == PaymentGatewayKind::Mock
    {
        return Err(ConfigError::InsecureConfig {
            key: "PAYMENT_GATEWAY_PROVIDER",
            reason: "mock payment gateway is forbidden in production".to_owned(),
        });
    }
    match config.payment_gateway_provider {
        PaymentGatewayKind::Mock => Ok(Arc::new(MockPaymentGateway::new())),
        PaymentGatewayKind::Http => {
            let base_url = config
                .payment_gateway_base_url
                .as_deref()
                .ok_or(ConfigError::MissingEnv("PAYMENT_GATEWAY_BASE_URL"))?;
            let api_key = config
                .payment_gateway_api_key
                .clone()
                .ok_or(ConfigError::MissingEnv("PAYMENT_GATEWAY_API_KEY"))?;
            Ok(Arc::new(HttpPaymentGateway::new(base_url, api_key)?))
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn query_refund_url_encodes_special_key_characters_as_single_segment() {
        let url =
            build_query_refund_url("https://pay.example.com/api", "key/../admin?x=1#frag").unwrap();
        assert_eq!(
            url.as_str(),
            "https://pay.example.com/api/v1/refunds/by-idempotency-key/key%2F..%2Fadmin%3Fx=1%23frag"
        );
    }
}
