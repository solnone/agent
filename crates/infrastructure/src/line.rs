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

const LINE_REPLY_ENDPOINT: &str = "https://api.line.me/v2/bot/message/reply";
const LINE_PUSH_ENDPOINT: &str = "https://api.line.me/v2/bot/message/push";
const LINE_DATA_CONTENT_BASE: &str = "https://api-data.line.me/v2/bot/message";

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

/// Production LINE Messaging API HTTP client.
#[derive(Clone)]
pub struct HttpLineNotifier {
    client: Client,
    channel_access_token: SecretString,
}

impl HttpLineNotifier {
    /// Constructs a new LINE HTTP notifier with a 10-second request timeout.
    pub fn new(channel_access_token: SecretString) -> Result<Self, DomainError> {
        let client = Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
            .map_err(|err| {
                DomainError::Infrastructure(format!("failed to build LINE HTTP client: {err}"))
            })?;
        Ok(Self {
            client,
            channel_access_token,
        })
    }

    async fn post_json<T: Serialize + Sync>(&self, url: &str, body: &T) -> Result<(), DomainError> {
        let token = self.channel_access_token.expose_secret();
        if token.trim().is_empty() {
            return Err(DomainError::Validation(
                "LINE_CHANNEL_ACCESS_TOKEN is empty".to_owned(),
            ));
        }

        let resp = self
            .client
            .post(url)
            .bearer_auth(token)
            .json(body)
            .send()
            .await
            .map_err(|err| {
                DomainError::Infrastructure(format!("LINE API request failed: {err}"))
            })?;

        if !resp.status().is_success() {
            let status = resp.status();
            let err_body = resp.text().await.unwrap_or_default();
            return Err(DomainError::Infrastructure(format!(
                "LINE API returned {status}: {err_body}"
            )));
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
        self.post_json(LINE_REPLY_ENDPOINT, &payload).await
    }

    async fn push_text(&self, customer_line_id: &str, text: &str) -> Result<(), DomainError> {
        let payload = LinePushRequest {
            to: customer_line_id,
            messages: [LineTextMessage { kind: "text", text }],
        };
        self.post_json(LINE_PUSH_ENDPOINT, &payload).await
    }
}

/// Recorded outbound LINE message captured by `MockLineNotifier`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedLineMessage {
    pub target: String,
    pub kind: String,
    pub text: String,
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

    fn record(&self, kind: &str, target: &str, text: &str) -> Result<(), DomainError> {
        if self.log_messages {
            tracing::info!(
                kind = kind,
                target = target,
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
            sent_at: Utc::now(),
        });
        Ok(())
    }
}

#[async_trait]
impl LineNotifier for MockLineNotifier {
    async fn reply_text(&self, reply_token: &str, text: &str) -> Result<(), DomainError> {
        self.record("reply", reply_token, text)
    }

    async fn push_text(&self, customer_line_id: &str, text: &str) -> Result<(), DomainError> {
        self.record("push", customer_line_id, text)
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
            .timeout(Duration::from_secs(15))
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
        let mut resp = self
            .client
            .get(&url)
            .bearer_auth(token)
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
