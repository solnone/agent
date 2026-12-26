//! Pluggable rate limiters protecting authentication and LINE webhook ingress.

use std::{sync::Arc, time::Duration};

use axum::http::StatusCode;
use domain::{RateLimitDecision, RateLimitStore};
use infrastructure::InMemoryRateLimitStore;
use tracing::error;

use crate::error::ApiError;

const DEFAULT_LOGIN_MAX_ATTEMPTS: u32 = 30;
const DEFAULT_LOGIN_WINDOW_SECS: u64 = 60;
const ACCOUNT_RATE_LIMIT_MULTIPLIER: u32 = 2;
const IP_RATE_LIMIT_MULTIPLIER: u32 = 3;

const DEFAULT_WEBHOOK_MAX_EVENTS: u32 = 20;
const DEFAULT_WEBHOOK_WINDOW_SECS: u64 = 60;

const DEFAULT_MFA_MAX_ATTEMPTS: u32 = 10;
const DEFAULT_MFA_WINDOW_SECS: u64 = 60;
const MFA_IP_RATE_LIMIT_MULTIPLIER: u32 = 3;

const STORE_UNAVAILABLE_RETRY_AFTER_SECS: u64 = 5;

/// Failure reason returned by rate limiters when a request cannot proceed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RateLimitError {
    /// Caller exceeded the configured attempt budget and should retry after `retry_after_secs`.
    Limited { retry_after_secs: u64 },
    /// Backing rate-limit store failed; ingress fails closed to preserve abuse protection.
    StoreUnavailable,
}

impl RateLimitError {
    /// Maps this failure to a client-safe HTTP error for login endpoints.
    pub fn into_api_error(self, trace_id: &str) -> ApiError {
        self.into_http_error(
            trace_id,
            "too many login attempts; please retry later",
            "authentication service temporarily unavailable; please retry later",
        )
    }

    /// Maps this failure to a client-safe HTTP error for webhook/simulator endpoints.
    pub fn into_webhook_api_error(self, trace_id: &str) -> ApiError {
        self.into_http_error(
            trace_id,
            "too many LINE messages; please retry later",
            "webhook rate-limit service temporarily unavailable; please retry later",
        )
    }

    /// Maps this failure to a client-safe HTTP error for MFA verification/disable endpoints.
    pub fn into_mfa_api_error(self, trace_id: &str) -> ApiError {
        self.into_http_error(
            trace_id,
            "too many MFA attempts; please retry later",
            "authentication service temporarily unavailable; please retry later",
        )
    }

    fn into_http_error(
        self,
        trace_id: &str,
        limited_message: &'static str,
        unavailable_message: &'static str,
    ) -> ApiError {
        match self {
            Self::Limited { retry_after_secs } => ApiError::new(
                StatusCode::TOO_MANY_REQUESTS,
                "RATE_LIMITED",
                limited_message,
            )
            .with_trace_id(trace_id)
            .with_retry_after(retry_after_secs),
            Self::StoreUnavailable => ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "RATE_LIMIT_UNAVAILABLE",
                unavailable_message,
            )
            .with_trace_id(trace_id)
            .with_retry_after(STORE_UNAVAILABLE_RETRY_AFTER_SECS),
        }
    }
}

async fn evaluate_buckets(
    store: &dyn RateLimitStore,
    buckets: &[(&str, u32)],
    window_secs: u64,
) -> Result<(), RateLimitError> {
    match store.check_and_record_many(buckets, window_secs).await {
        Ok(RateLimitDecision::Allowed) => Ok(()),
        Ok(RateLimitDecision::Limited { retry_after_secs }) => {
            Err(RateLimitError::Limited { retry_after_secs })
        }
        Err(err) => {
            error!(error = %err, "rate-limit store unavailable; failing closed");
            Err(RateLimitError::StoreUnavailable)
        }
    }
}

#[derive(Clone)]
struct FixedWindowLimiter {
    store: Arc<dyn RateLimitStore>,
    max_requests: u32,
    window_secs: u64,
}

impl FixedWindowLimiter {
    fn new(store: Arc<dyn RateLimitStore>, max_requests: u32, window: Duration) -> Self {
        Self {
            store,
            max_requests: max_requests.max(1),
            window_secs: window.as_secs().max(1),
        }
    }

    async fn evaluate(&self, buckets: &[(&str, u32)]) -> Result<(), RateLimitError> {
        evaluate_buckets(self.store.as_ref(), buckets, self.window_secs).await
    }
}

/// Pluggable fixed-window rate limiter protecting login endpoints against brute-force attempts.
///
/// Uses `InMemoryRateLimitStore` in tests and `PgRateLimitStore` in multi-replica production.
#[derive(Clone)]
pub struct LoginRateLimiter {
    inner: FixedWindowLimiter,
}

impl Default for LoginRateLimiter {
    fn default() -> Self {
        Self::with_default_limits(Arc::new(InMemoryRateLimitStore::new()))
    }
}

impl LoginRateLimiter {
    /// Creates an in-memory [`LoginRateLimiter`] allowing `max_attempts` per `window`.
    pub fn new(max_attempts: u32, window: Duration) -> Self {
        Self::with_store(
            Arc::new(InMemoryRateLimitStore::new()),
            max_attempts,
            window,
        )
    }

    /// Creates a [`LoginRateLimiter`] backed by a shared [`RateLimitStore`] using default limits.
    pub fn with_default_limits(store: Arc<dyn RateLimitStore>) -> Self {
        Self::with_store(
            store,
            DEFAULT_LOGIN_MAX_ATTEMPTS,
            Duration::from_secs(DEFAULT_LOGIN_WINDOW_SECS),
        )
    }

    /// Creates a [`LoginRateLimiter`] backed by a shared [`RateLimitStore`].
    pub fn with_store(store: Arc<dyn RateLimitStore>, max_attempts: u32, window: Duration) -> Self {
        Self {
            inner: FixedWindowLimiter::new(store, max_attempts, window),
        }
    }

    /// Records an attempt for `key`; returns [`RateLimitError`] when limited or store fails.
    #[cfg(test)]
    pub async fn check_and_record(&self, key: &str) -> Result<(), RateLimitError> {
        self.inner.evaluate(&[(key, self.inner.max_requests)]).await
    }

    /// Applies composite rate limiting on `(client_ip, email_hash)`, `email_hash`
    /// (`2 * max_attempts`), and `client_ip` (`3 * max_attempts`) without incrementing
    /// any bucket when a request is rejected.
    pub async fn check_and_record_login(
        &self,
        client_ip: &str,
        email: &str,
    ) -> Result<(), RateLimitError> {
        let ip = client_ip.trim();
        let normalized_email = email.trim().to_ascii_lowercase();
        let email_hash = infrastructure::sha256_hex(normalized_email.as_bytes());
        let pair_key = format!("pair:{ip}:{email_hash}");
        let acct_key = format!("acct:{email_hash}");
        let ip_key = format!("ip:{ip}");
        let acct_limit = self
            .inner
            .max_requests
            .saturating_mul(ACCOUNT_RATE_LIMIT_MULTIPLIER);
        let ip_limit = self
            .inner
            .max_requests
            .saturating_mul(IP_RATE_LIMIT_MULTIPLIER);

        self.inner
            .evaluate(&[
                (&pair_key, self.inner.max_requests),
                (&acct_key, acct_limit),
                (&ip_key, ip_limit),
            ])
            .await
    }
}

/// Pluggable fixed-window rate limiter protecting LINE webhook/simulator ingress per customer.
#[derive(Clone)]
pub struct CustomerWebhookRateLimiter {
    inner: FixedWindowLimiter,
}

impl Default for CustomerWebhookRateLimiter {
    fn default() -> Self {
        Self::with_default_limits(Arc::new(InMemoryRateLimitStore::new()))
    }
}

impl CustomerWebhookRateLimiter {
    /// Creates an in-memory [`CustomerWebhookRateLimiter`] allowing `max_events` per `window`.
    pub fn new(max_events: u32, window: Duration) -> Self {
        Self::with_store(Arc::new(InMemoryRateLimitStore::new()), max_events, window)
    }

    /// Creates a [`CustomerWebhookRateLimiter`] backed by a shared [`RateLimitStore`] using defaults.
    pub fn with_default_limits(store: Arc<dyn RateLimitStore>) -> Self {
        Self::with_store(
            store,
            DEFAULT_WEBHOOK_MAX_EVENTS,
            Duration::from_secs(DEFAULT_WEBHOOK_WINDOW_SECS),
        )
    }

    /// Creates a [`CustomerWebhookRateLimiter`] backed by a shared [`RateLimitStore`].
    pub fn with_store(store: Arc<dyn RateLimitStore>, max_events: u32, window: Duration) -> Self {
        Self {
            inner: FixedWindowLimiter::new(store, max_events, window),
        }
    }

    /// Checks and records one inbound message event for `customer_line_id`.
    pub async fn check_and_record_customer(
        &self,
        customer_line_id: &str,
    ) -> Result<(), RateLimitError> {
        let key = format!("webhook:customer:{}", customer_line_id.trim());
        self.inner
            .evaluate(&[(&key, self.inner.max_requests)])
            .await
    }
}

/// Pluggable fixed-window rate limiter protecting TOTP MFA verification and disable endpoints.
#[derive(Clone)]
pub struct MfaRateLimiter {
    inner: FixedWindowLimiter,
}

impl Default for MfaRateLimiter {
    fn default() -> Self {
        Self::with_default_limits(Arc::new(InMemoryRateLimitStore::new()))
    }
}

impl MfaRateLimiter {
    /// Creates an in-memory [`MfaRateLimiter`] allowing `max_attempts` per `window`.
    pub fn new(max_attempts: u32, window: Duration) -> Self {
        Self::with_store(
            Arc::new(InMemoryRateLimitStore::new()),
            max_attempts,
            window,
        )
    }

    /// Creates an [`MfaRateLimiter`] backed by a shared [`RateLimitStore`] using default limits.
    pub fn with_default_limits(store: Arc<dyn RateLimitStore>) -> Self {
        Self::with_store(
            store,
            DEFAULT_MFA_MAX_ATTEMPTS,
            Duration::from_secs(DEFAULT_MFA_WINDOW_SECS),
        )
    }

    /// Creates an [`MfaRateLimiter`] backed by a shared [`RateLimitStore`].
    pub fn with_store(store: Arc<dyn RateLimitStore>, max_attempts: u32, window: Duration) -> Self {
        Self {
            inner: FixedWindowLimiter::new(store, max_attempts, window),
        }
    }

    /// Applies composite rate limiting on `user_id` (`max_attempts`) and `client_ip`
    /// (`3 * max_attempts`) without incrementing any bucket when a request is rejected.
    pub async fn check_and_record_mfa(
        &self,
        client_ip: &str,
        user_id: uuid::Uuid,
    ) -> Result<(), RateLimitError> {
        let user_key = format!("mfa:user:{user_id}");
        let ip_key = format!("mfa:ip:{}", client_ip.trim());
        let ip_limit = self
            .inner
            .max_requests
            .saturating_mul(MFA_IP_RATE_LIMIT_MULTIPLIER);

        self.inner
            .evaluate(&[(&user_key, self.inner.max_requests), (&ip_key, ip_limit)])
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FailingRateLimitStore;

    #[async_trait::async_trait]
    impl RateLimitStore for FailingRateLimitStore {
        async fn check_and_record_many(
            &self,
            _buckets: &[(&str, u32)],
            _window_secs: u64,
        ) -> Result<RateLimitDecision, domain::DomainError> {
            Err(domain::DomainError::Infrastructure(
                "db connection lost".to_owned(),
            ))
        }

        async fn purge_expired(
            &self,
            _now: chrono::DateTime<chrono::Utc>,
            _batch_limit: u64,
        ) -> Result<u64, domain::DomainError> {
            Ok(0)
        }
    }

    #[tokio::test]
    async fn login_rate_limiter_blocks_after_max_attempts() {
        let limiter = LoginRateLimiter::new(2, Duration::from_secs(60));
        assert!(limiter.check_and_record("user@example.com").await.is_ok());
        assert!(limiter.check_and_record("user@example.com").await.is_ok());
        assert!(matches!(
            limiter.check_and_record("user@example.com").await,
            Err(RateLimitError::Limited { .. })
        ));
        assert!(limiter.check_and_record("other@example.com").await.is_ok());
    }

    #[tokio::test]
    async fn login_rate_limiter_fails_closed_when_store_is_unavailable() {
        let limiter = LoginRateLimiter::with_default_limits(Arc::new(FailingRateLimitStore));
        assert_eq!(
            limiter
                .check_and_record_login("10.0.0.1", "alice@example.com")
                .await,
            Err(RateLimitError::StoreUnavailable)
        );
        let api_err = RateLimitError::StoreUnavailable.into_api_error("trace-rl");
        assert_eq!(api_err.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(api_err.code, "RATE_LIMIT_UNAVAILABLE");
        assert_eq!(
            api_err.retry_after_secs,
            Some(STORE_UNAVAILABLE_RETRY_AFTER_SECS)
        );
    }

    #[tokio::test]
    async fn login_rate_limiter_composite_isolates_ips_and_blocks_ip_stuffing() {
        let limiter = LoginRateLimiter::new(2, Duration::from_secs(60));

        // 2 attempts for (10.0.0.1, alice@example.com) pass, 3rd is blocked.
        assert!(
            limiter
                .check_and_record_login("10.0.0.1", "alice@example.com")
                .await
                .is_ok()
        );
        assert!(
            limiter
                .check_and_record_login("10.0.0.1", "alice@example.com")
                .await
                .is_ok()
        );
        assert!(matches!(
            limiter
                .check_and_record_login("10.0.0.1", "alice@example.com")
                .await,
            Err(RateLimitError::Limited { .. })
        ));

        // Same email from a different IP is unaffected.
        assert!(
            limiter
                .check_and_record_login("10.0.0.2", "alice@example.com")
                .await
                .is_ok()
        );

        // Credential stuffing from 10.0.0.3 hits ip limit (2 * 3 = 6 total).
        for email in ["u1@example.com", "u2@example.com", "u3@example.com"] {
            assert!(
                limiter
                    .check_and_record_login("10.0.0.3", email)
                    .await
                    .is_ok()
            );
            assert!(
                limiter
                    .check_and_record_login("10.0.0.3", email)
                    .await
                    .is_ok()
            );
        }
        assert!(matches!(
            limiter
                .check_and_record_login("10.0.0.3", "u4@example.com")
                .await,
            Err(RateLimitError::Limited { .. })
        ));
    }

    #[tokio::test]
    async fn login_rate_limiter_blocks_distributed_multi_ip_account_attack() {
        let limiter = LoginRateLimiter::new(2, Duration::from_secs(60));
        // Account limit is 2 * 2 = 4 across distinct IPs.
        for ip in ["10.1.0.1", "10.1.0.2", "10.1.0.3", "10.1.0.4"] {
            assert!(
                limiter
                    .check_and_record_login(ip, "victim@example.com")
                    .await
                    .is_ok()
            );
        }
        assert!(matches!(
            limiter
                .check_and_record_login("10.1.0.5", "victim@example.com")
                .await,
            Err(RateLimitError::Limited { .. })
        ));
    }

    #[tokio::test]
    async fn webhook_rate_limiter_isolates_customers_and_fails_closed() {
        let limiter = CustomerWebhookRateLimiter::new(2, Duration::from_secs(60));
        assert!(limiter.check_and_record_customer("U-CUST-A").await.is_ok());
        assert!(limiter.check_and_record_customer("U-CUST-A").await.is_ok());
        assert!(matches!(
            limiter.check_and_record_customer("U-CUST-A").await,
            Err(RateLimitError::Limited { .. })
        ));
        assert!(limiter.check_and_record_customer("U-CUST-B").await.is_ok());

        let failing =
            CustomerWebhookRateLimiter::with_default_limits(Arc::new(FailingRateLimitStore));
        assert_eq!(
            failing.check_and_record_customer("U-CUST-A").await,
            Err(RateLimitError::StoreUnavailable)
        );
        let webhook_err = RateLimitError::StoreUnavailable.into_webhook_api_error("trace-wh");
        assert_eq!(webhook_err.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(webhook_err.code, "RATE_LIMIT_UNAVAILABLE");
        assert_eq!(
            webhook_err.retry_after_secs,
            Some(STORE_UNAVAILABLE_RETRY_AFTER_SECS)
        );
    }

    #[tokio::test]
    async fn mfa_rate_limiter_limits_per_user_and_fails_closed() {
        let limiter = MfaRateLimiter::new(2, Duration::from_secs(60));
        let user_a = uuid::Uuid::new_v4();
        let user_b = uuid::Uuid::new_v4();

        assert!(
            limiter
                .check_and_record_mfa("203.0.113.1", user_a)
                .await
                .is_ok()
        );
        assert!(
            limiter
                .check_and_record_mfa("203.0.113.2", user_a)
                .await
                .is_ok()
        );
        assert!(matches!(
            limiter.check_and_record_mfa("203.0.113.3", user_a).await,
            Err(RateLimitError::Limited { .. })
        ));
        assert!(
            limiter
                .check_and_record_mfa("203.0.113.1", user_b)
                .await
                .is_ok()
        );

        let failing = MfaRateLimiter::with_default_limits(Arc::new(FailingRateLimitStore));
        assert_eq!(
            failing.check_and_record_mfa("203.0.113.1", user_a).await,
            Err(RateLimitError::StoreUnavailable)
        );
        let api_err = RateLimitError::StoreUnavailable.into_mfa_api_error("trace-mfa");
        assert_eq!(api_err.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(api_err.code, "RATE_LIMIT_UNAVAILABLE");
    }
}
