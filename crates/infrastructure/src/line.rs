//! LINE Messaging API adapter and thread-safe mock notifier for tests and simulation.

use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use domain::{DomainError, LineNotifier};
use reqwest::Client;
use secrecy::{ExposeSecret, SecretString};
use serde::Serialize;

const LINE_REPLY_ENDPOINT: &str = "https://api.line.me/v2/bot/message/reply";
const LINE_PUSH_ENDPOINT: &str = "https://api.line.me/v2/bot/message/push";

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
}

impl MockLineNotifier {
    /// Creates an empty mock LINE notifier.
    pub fn new() -> Self {
        Self::default()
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
}

#[async_trait]
impl LineNotifier for MockLineNotifier {
    async fn reply_text(&self, reply_token: &str, text: &str) -> Result<(), DomainError> {
        let mut guard = self.sent.lock().map_err(|err| {
            DomainError::Infrastructure(format!("mock line notifier lock poisoned: {err}"))
        })?;
        guard.push(RecordedLineMessage {
            target: reply_token.to_owned(),
            kind: "reply".to_owned(),
            text: text.to_owned(),
            sent_at: Utc::now(),
        });
        Ok(())
    }

    async fn push_text(&self, customer_line_id: &str, text: &str) -> Result<(), DomainError> {
        let mut guard = self.sent.lock().map_err(|err| {
            DomainError::Infrastructure(format!("mock line notifier lock poisoned: {err}"))
        })?;
        guard.push(RecordedLineMessage {
            target: customer_line_id.to_owned(),
            kind: "push".to_owned(),
            text: text.to_owned(),
            sent_at: Utc::now(),
        });
        Ok(())
    }
}
