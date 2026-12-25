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
    /// Message is unrelated to refunds or outside policy scope.
    OutOfScope { reply_text: String },
}

/// Object-rooted wrapper schema required by strict OpenAI-compatible Structured Outputs
/// (which reject root-level `anyOf` / `oneOf` enum schemas).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RefundIntentEnvelope {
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
