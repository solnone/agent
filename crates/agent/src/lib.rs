//! Role 1: LLM Agent layer powered by `rig-core`.
//!
//! Responsible exclusively for natural-language intent detection, missing-field
//! clarification, and invoking read-only tools. Never performs financial writes.

pub mod error;
pub mod eval;
pub mod guardrails;
pub mod intent;
mod mock_agent;
pub mod service;
pub mod tools;

pub use error::AgentError;
pub use intent::{
    AgentAnalysisInput, AgentAnalysisOutput, AgentAnalysisProgress, AgentProgressCallback,
    ConversationTurn, RefundIntentDecision, ToolCallAuditRecord, TurnRole,
};
pub use service::{MockRefundAgent, RefundAgent, build_refund_agent};
pub use tools::{
    CheckRefundPolicyArgs, CheckRefundPolicyTool, LookupOrderArgs, LookupOrderTool,
    new_tool_trace_recorder,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn intent_decision_round_trips_json() {
        let decision = RefundIntentDecision::NeedClarification {
            missing_fields: vec!["order_no".to_owned()],
            reply_text: "請問您的訂單編號是什麼？".to_owned(),
        };
        let encoded = serde_json::to_string(&decision).unwrap();
        let decoded: RefundIntentDecision = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decision, decoded);
    }
}
