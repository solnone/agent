//! LINE Messaging API adapter and thread-safe mock notifier for tests and simulation.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::Duration,
};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use domain::{
    DomainError, DownloadedLineContent, LineContentFetcher, LineNotifier, MAX_ATTACHMENT_BYTES,
};
use reqwest::{Client, StatusCode, header};
use secrecy::{ExposeSecret, SecretString};
use serde::Serialize;

use crate::config::{AppConfig, AppEnvironment};

const LINE_API_BASE_URL: &str = "https://api.line.me";
const LINE_REPLY_PATH: &str = "/v2/bot/message/reply";
const LINE_PUSH_PATH: &str = "/v2/bot/message/push";
const LINE_DATA_CONTENT_BASE: &str = "https://api-data.line.me/v2/bot/message";
const LINE_RETRY_KEY_HEADER: &str = "X-Line-Retry-Key";

#[derive(Serialize)]
struct LineTextMessage<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    text: &'a str,
}

#[derive(Serialize)]
struct LineReplyRequest<'a> {
    #[serde(rename = "replyToken")]
    reply_token: &'a str,
    messages: [LineTextMessage<'a>; 1],
}

#[derive(Serialize)]
struct LinePushRequest<'a> {
    to: &'a str,
    messages: [LineTextMessage<'a>; 1],
}

/// Classifies non-success LINE Messaging API HTTP responses so permanent 4xx errors
/// fail fast into dead-letter queues instead of burning retry budgets.
fn classify_line_http_error(status: StatusCode, err_body: &str) -> DomainError {
    if matches!(
        status,
        StatusCode::REQUEST_TIMEOUT
            | StatusCode::TOO_MANY_REQUESTS
            | StatusCode::UNAUTHORIZED
            | StatusCode::FORBIDDEN
    ) || status.is_server_error()
    {
        return DomainError::Infrastructure(format!("LINE API returned {status}: {err_body}"));
    }
    if status.is_client_error() {
        return DomainError::Validation(format!(
            "LINE API permanently rejected request ({status}): {err_body}"
        ));
    }
    DomainError::Infrastructure(format!("LINE API returned {status}: {err_body}"))
}

/// Production LINE Messaging API HTTP client.
#[derive(Clone)]
pub struct HttpLineNotifier {
    client: Client,
    base_url: String,
    channel_access_token: SecretString,
}

impl HttpLineNotifier {
    /// Constructs a new LINE HTTP notifier with a 10-second request timeout.
    pub fn new(channel_access_token: SecretString) -> Result<Self, DomainError> {
        let client = Client::builder()
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|err| {
                DomainError::Infrastructure(format!("failed to build LINE HTTP client: {err}"))
            })?;
        Ok(Self {
            client,
            base_url: LINE_API_BASE_URL.to_owned(),
            channel_access_token,
        })
    }

    /// Overrides the LINE API base URL (useful for deterministic HTTP contract tests).
    #[must_use]
    pub fn with_base_url(mut self, base_url: impl Into<String>) -> Self {
        let trimmed = base_url.into().trim().trim_end_matches('/').to_owned();
        if !trimmed.is_empty() {
            self.base_url = trimmed;
        }
        self
    }

    async fn post_json<T: Serialize + Sync>(
        &self,
        path: &str,
        body: &T,
        retry_key: Option<&str>,
    ) -> Result<(), DomainError> {
        let token = self.channel_access_token.expose_secret();
        if token.trim().is_empty() {
            return Err(DomainError::Validation(
                "LINE_CHANNEL_ACCESS_TOKEN is empty".to_owned(),
            ));
        }

        let url = format!("{}{path}", self.base_url);
        let mut req = crate::telemetry::inject_current_trace_headers(
            self.client.post(&url).bearer_auth(token).json(body),
        );
        if let Some(key) = retry_key.map(str::trim).filter(|k| !k.is_empty()) {
            req = req.header(LINE_RETRY_KEY_HEADER, key);
        }

        let resp = req.send().await.map_err(|err| {
            DomainError::Infrastructure(format!("LINE API request failed: {err}"))
        })?;

        if !resp.status().is_success() {
            let status = resp.status();
            let err_body = resp.text().await.unwrap_or_default();
            return Err(classify_line_http_error(status, &err_body));
        }

        Ok(())
    }
}

#[async_trait]
impl LineNotifier for HttpLineNotifier {
    async fn reply_text(&self, reply_token: &str, text: &str) -> Result<(), DomainError> {
        let payload = LineReplyRequest {
            reply_token,
            messages: [LineTextMessage { kind: "text", text }],
        };
        self.post_json(LINE_REPLY_PATH, &payload, None).await
    }

    async fn push_text(&self, customer_line_id: &str, text: &str) -> Result<(), DomainError> {
        self.push_text_with_retry_key(customer_line_id, text, None)
            .await
    }

    async fn push_text_with_retry_key(
        &self,
        customer_line_id: &str,
        text: &str,
        retry_key: Option<&str>,
    ) -> Result<(), DomainError> {
        let payload = LinePushRequest {
            to: customer_line_id,
            messages: [LineTextMessage { kind: "text", text }],
        };
        self.post_json(LINE_PUSH_PATH, &payload, retry_key).await
    }
}

/// Recorded outbound LINE message captured by `MockLineNotifier`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedLineMessage {
    pub target: String,
    pub kind: String,
    pub text: String,
    pub retry_key: Option<String>,
    pub sent_at: DateTime<Utc>,
}

/// Thread-safe in-memory LINE notifier for automated tests and local simulator mode.
#[derive(Debug, Default, Clone)]
pub struct MockLineNotifier {
    sent: Arc<Mutex<Vec<RecordedLineMessage>>>,
    log_messages: bool,
}

impl MockLineNotifier {
    /// Creates an empty mock LINE notifier without outbound message logging.
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates an empty mock LINE notifier that logs each outbound message at `info` level.
    pub fn with_logging() -> Self {
        Self {
            log_messages: true,
            ..Self::default()
        }
    }

    /// Returns a snapshot of all recorded messages.
    pub fn messages(&self) -> Vec<RecordedLineMessage> {
        self.sent
            .lock()
            .map_or_else(|_| Vec::new(), |guard| guard.clone())
    }

    /// Drains and returns all recorded messages.
    pub fn take_messages(&self) -> Vec<RecordedLineMessage> {
        self.sent
            .lock()
            .map_or_else(|_| Vec::new(), |mut guard| std::mem::take(&mut *guard))
    }

    fn record(
        &self,
        kind: &str,
        target: &str,
        text: &str,
        retry_key: Option<&str>,
    ) -> Result<(), DomainError> {
        if self.log_messages {
            tracing::info!(
                kind = kind,
                target = target,
                retry_key = retry_key,
                text = text,
                "LINE simulator outbound message"
            );
        }
        let mut guard = self.sent.lock().map_err(|err| {
            DomainError::Infrastructure(format!("mock line notifier lock poisoned: {err}"))
        })?;
        guard.push(RecordedLineMessage {
            target: target.to_owned(),
            kind: kind.to_owned(),
            text: text.to_owned(),
            retry_key: retry_key.map(str::to_owned),
            sent_at: Utc::now(),
        });
        Ok(())
    }
}

#[async_trait]
impl LineNotifier for MockLineNotifier {
    async fn reply_text(&self, reply_token: &str, text: &str) -> Result<(), DomainError> {
        self.record("reply", reply_token, text, None)
    }

    async fn push_text(&self, customer_line_id: &str, text: &str) -> Result<(), DomainError> {
        self.record("push", customer_line_id, text, None)
    }

    async fn push_text_with_retry_key(
        &self,
        customer_line_id: &str,
        text: &str,
        retry_key: Option<&str>,
    ) -> Result<(), DomainError> {
        self.record("push", customer_line_id, text, retry_key)
    }
}

/// Production LINE Messaging API binary content client (downloads uploaded images with strict size cap).
#[derive(Clone)]
pub struct HttpLineContentFetcher {
    client: Client,
    channel_access_token: SecretString,
}

impl HttpLineContentFetcher {
    /// Constructs a content fetcher with a 15-second request timeout.
    pub fn new(channel_access_token: SecretString) -> Result<Self, DomainError> {
        let client = Client::builder()
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(15))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|err| {
                DomainError::Infrastructure(format!("failed to build LINE content client: {err}"))
            })?;
        Ok(Self {
            client,
            channel_access_token,
        })
    }
}

#[async_trait]
impl LineContentFetcher for HttpLineContentFetcher {
    async fn fetch_message_content(
        &self,
        message_id: &str,
    ) -> Result<DownloadedLineContent, DomainError> {
        let token = self.channel_access_token.expose_secret();
        if token.trim().is_empty() {
            return Err(DomainError::Validation(
                "LINE_CHANNEL_ACCESS_TOKEN is empty".to_owned(),
            ));
        }
        let id = message_id.trim();
        if id.is_empty()
            || !id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(DomainError::Validation(format!(
                "invalid LINE message_id '{message_id}'"
            )));
        }

        let url = format!("{LINE_DATA_CONTENT_BASE}/{id}/content");
        let mut resp = crate::telemetry::inject_current_trace_headers(
            self.client.get(&url).bearer_auth(token),
        )
        .send()
        .await
        .map_err(|err| {
            DomainError::Infrastructure(format!("LINE content API request failed: {err}"))
        })?;

        if resp.status() == StatusCode::NOT_FOUND {
            return Err(DomainError::NotFound(format!(
                "LINE message content '{id}' not found"
            )));
        }
        if !resp.status().is_success() {
            return Err(DomainError::Infrastructure(format!(
                "LINE content API returned HTTP {}",
                resp.status()
            )));
        }

        if let Some(len) = resp.content_length()
            && len > MAX_ATTACHMENT_BYTES as u64
        {
            return Err(DomainError::Validation(format!(
                "image attachment exceeds maximum size of {MAX_ATTACHMENT_BYTES} bytes"
            )));
        }

        let content_type = resp
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("application/octet-stream")
            .to_owned();

        let mut bytes = Vec::new();
        while let Some(chunk) = resp.chunk().await.map_err(|err| {
            DomainError::Infrastructure(format!("failed reading LINE content stream: {err}"))
        })? {
            if bytes.len().saturating_add(chunk.len()) > MAX_ATTACHMENT_BYTES {
                return Err(DomainError::Validation(format!(
                    "image attachment exceeds maximum size of {MAX_ATTACHMENT_BYTES} bytes"
                )));
            }
            bytes.extend_from_slice(&chunk);
        }

        Ok(DownloadedLineContent {
            content_type,
            bytes,
        })
    }
}

/// Thread-safe in-memory [`LineContentFetcher`] for tests and local simulator mode.
#[derive(Debug, Default, Clone)]
pub struct MockLineContentFetcher {
    contents: Arc<Mutex<HashMap<String, DownloadedLineContent>>>,
}

impl MockLineContentFetcher {
    /// Creates an empty mock content fetcher.
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers synthetic binary content returned for `message_id`.
    pub fn insert_content(
        &self,
        message_id: impl Into<String>,
        content_type: impl Into<String>,
        bytes: Vec<u8>,
    ) {
        if let Ok(mut guard) = self.contents.lock() {
            guard.insert(
                message_id.into(),
                DownloadedLineContent {
                    content_type: content_type.into(),
                    bytes,
                },
            );
        }
    }
}

#[async_trait]
impl LineContentFetcher for MockLineContentFetcher {
    async fn fetch_message_content(
        &self,
        message_id: &str,
    ) -> Result<DownloadedLineContent, DomainError> {
        let guard = self.contents.lock().map_err(|err| {
            DomainError::Infrastructure(format!("mock line content lock poisoned: {err}"))
        })?;
        guard.get(message_id).cloned().ok_or_else(|| {
            DomainError::NotFound(format!("LINE message content '{message_id}' not found"))
        })
    }
}

/// Builds the configured [`LineNotifier`] adapter from [`AppConfig`].
///
/// When `ENABLE_LINE_SIMULATOR=true`, always uses [`MockLineNotifier::with_logging`] so
/// simulator traffic never calls the real LINE API and outbound messages are visible in logs.
pub fn build_line_notifier(config: &AppConfig) -> Result<Arc<dyn LineNotifier>, DomainError> {
    if config.app_env == AppEnvironment::Production && config.enable_line_simulator {
        return Err(DomainError::Validation(
            "LINE simulator must be disabled in production".to_owned(),
        ));
    }
    if config.enable_line_simulator {
        tracing::info!(
            "ENABLE_LINE_SIMULATOR=true; using MockLineNotifier with outbound message logging"
        );
        return Ok(Arc::new(MockLineNotifier::with_logging()));
    }
    if config
        .line_channel_access_token
        .expose_secret()
        .trim()
        .is_empty()
    {
        if config.app_env == AppEnvironment::Production {
            return Err(DomainError::Validation(
                "LINE_CHANNEL_ACCESS_TOKEN is required in production".to_owned(),
            ));
        }
        return Ok(Arc::new(MockLineNotifier::new()));
    }
    Ok(Arc::new(HttpLineNotifier::new(
        config.line_channel_access_token.clone(),
    )?))
}

/// Builds the configured [`LineContentFetcher`] adapter from [`AppConfig`].
pub fn build_line_content_fetcher(
    config: &AppConfig,
) -> Result<Arc<dyn LineContentFetcher>, DomainError> {
    if config.app_env == AppEnvironment::Production && config.enable_line_simulator {
        return Err(DomainError::Validation(
            "LINE simulator must be disabled in production".to_owned(),
        ));
    }
    if config.enable_line_simulator {
        return Ok(Arc::new(MockLineContentFetcher::new()));
    }
    if config
        .line_channel_access_token
        .expose_secret()
        .trim()
        .is_empty()
    {
        if config.app_env == AppEnvironment::Production {
            return Err(DomainError::Validation(
                "LINE_CHANNEL_ACCESS_TOKEN is required in production".to_owned(),
            ));
        }
        return Ok(Arc::new(MockLineContentFetcher::new()));
    }
    Ok(Arc::new(HttpLineContentFetcher::new(
        config.line_channel_access_token.clone(),
    )?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn line_http_401_and_403_are_retryable_infrastructure_errors() {
        for status in [StatusCode::UNAUTHORIZED, StatusCode::FORBIDDEN] {
            let err = classify_line_http_error(status, "auth rotation");
            assert!(
                matches!(err, DomainError::Infrastructure(_)),
                "expected retryable Infrastructure error for HTTP {status}, got {err:?}"
            );
        }
        assert!(matches!(
            classify_line_http_error(StatusCode::BAD_REQUEST, "invalid userId"),
            DomainError::Validation(_)
        ));
    }
}
