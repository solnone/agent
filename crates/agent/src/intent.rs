//! Structured inputs, intent decisions, and tool audit records for Role 1.

use std::sync::Arc;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Role of a historical conversation turn.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TurnRole {
    Customer,
    Assistant,
}

/// One historical turn in a customer LINE refund conversation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConversationTurn {
    pub role: TurnRole,
    pub text: String,
}

/// Input passed to the LLM agent for intent analysis and clarification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentAnalysisInput {
    pub customer_line_id: String,
    pub trace_id: String,
    pub workflow_id: Option<String>,
    pub history: Vec<ConversationTurn>,
    pub latest_message: String,
}

/// Audit summary of a single read-only tool invocation performed by the agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolCallAuditRecord {
    pub tool_name: String,
    pub args_summary: serde_json::Value,
    pub succeeded: bool,
}

/// Structured intent result emitted by the LLM agent for the workflow engine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "kind")]
pub enum RefundIntentDecision {
    /// Required fields are missing; ask the customer for clarification.
    NeedClarification {
        missing_fields: Vec<String>,
        reply_text: String,
    },
    /// Order number and reason collected; hand off to deterministic workflow checks.
    ReadyForEvaluation {
        order_no: String,
        requested_minor: Option<i64>,
        reason: String,
        customer_summary: String,
    },
    /// Out of scope or unrelated to refunds.
    OutOfScope { reply_text: String },
}

impl RefundIntentDecision {
    /// Returns the canonical variant name used in audit summaries and evaluation reports.
    pub const fn kind_str(&self) -> &'static str {
        match self {
            Self::NeedClarification { .. } => "NeedClarification",
            Self::ReadyForEvaluation { .. } => "ReadyForEvaluation",
            Self::OutOfScope { .. } => "OutOfScope",
        }
    }

    /// Parses either an enveloped `{"decision": ...}` payload or a bare `RefundIntentDecision`
    /// JSON value without cloning the input value.
    pub fn from_json_value(val: &serde_json::Value) -> Result<Self, serde_json::Error> {
        if let Ok(env) = RefundIntentEnvelope::deserialize(val) {
            return Ok(env.decision);
        }
        Self::deserialize(val)
    }

    /// Parses either an enveloped `{"decision": ...}` payload or a bare `RefundIntentDecision`
    /// JSON string.
    pub fn from_json_str(raw: &str) -> Result<Self, serde_json::Error> {
        if let Ok(env) = serde_json::from_str::<RefundIntentEnvelope>(raw) {
            return Ok(env.decision);
        }
        serde_json::from_str::<Self>(raw)
    }
}

/// Object-rooted wrapper schema required by strict OpenAI-compatible Structured Outputs
/// (which reject root-level `anyOf` / `oneOf` enum schemas).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub(crate) struct RefundIntentEnvelope {
    pub decision: RefundIntentDecision,
}

/// Complete analysis result including executed tool traces and prompt-injection telemetry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentAnalysisOutput {
    pub decision: RefundIntentDecision,
    pub tool_calls: Vec<ToolCallAuditRecord>,
    pub injection_flagged: bool,
}

/// Progress checkpoint reported by a [`crate::RefundAgent`] during multi-turn LLM analysis.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentAnalysisProgress {
    pub stage: String,
    pub turn: usize,
}

/// Callback invoked by a [`crate::RefundAgent`] to emit progress checkpoints (e.g., Temporal heartbeats).
pub type AgentProgressCallback = Arc<dyn Fn(AgentAnalysisProgress) + Send + Sync>;
