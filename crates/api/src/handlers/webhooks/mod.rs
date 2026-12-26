//! LINE Messaging API webhook ingress (HMAC-SHA256 + event dedup) and local simulator.

mod idempotency;
mod image;
mod line;
mod simulator;

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

pub use line::*;
pub use simulator::*;

/// Summary returned after processing a LINE webhook batch.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct LineWebhookResponse {
    pub processed: usize,
    pub deduplicated: usize,
    #[serde(default)]
    pub rate_limited: usize,
    pub workflow_ids: Vec<String>,
}

/// Request body for the local development LINE simulator.
#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct LineSimulatorRequest {
    pub customer_line_id: String,
    pub text: String,
    pub event_id: Option<String>,
}

/// Response returned by the local development LINE simulator.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct LineSimulatorResponse {
    pub event_id: String,
    pub workflow_id: String,
    pub deduplicated: bool,
}

/// Request body for uploading a simulated image evidence message in development mode.
#[derive(Debug, Clone, Deserialize, ToSchema)]
pub struct LineSimulatorImageRequest {
    pub customer_line_id: String,
    pub content_type: String,
    pub content_base64: String,
    pub message_id: Option<String>,
    pub event_id: Option<String>,
}

/// Response returned after ingesting a simulated LINE image message.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct LineSimulatorImageResponse {
    pub event_id: String,
    pub workflow_id: String,
    pub attachment_id: Option<Uuid>,
    pub deduplicated: bool,
}

pub(super) enum IngestedEvent {
    Processed {
        workflow_id: String,
        attachment_id: Option<Uuid>,
    },
    Followed,
    Deduplicated {
        workflow_id: Option<String>,
        attachment_id: Option<Uuid>,
    },
    RateLimited {
        retry_after_secs: u64,
    },
}
