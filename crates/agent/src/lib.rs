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
pub use guardrails::{
    SYSTEM_PREAMBLE, build_native_conversation_messages, detect_prompt_injection,
    sanitize_agent_decision, wrap_untrusted_customer_prompt,
    wrap_untrusted_customer_prompt_with_limits,
};
pub use intent::{
    AgentAnalysisInput, AgentAnalysisOutput, AgentAnalysisProgress, AgentProgressCallback,
    ConversationTurn, RefundIntentDecision, RefundIntentEnvelope, ToolCallAuditRecord, TurnRole,
};
pub use service::{
    FallbackRefundAgent, LlmUsageSummary, MockRefundAgent, RefundAgent, RigRefundAgent,
    build_refund_agent,
};
pub use tools::{
    CheckRefundPolicyArgs, CheckRefundPolicyTool, LookupOrderArgs, LookupOrderOutput,
    LookupOrderTool, OrderSummary, PolicyPreviewOutput, SubmitRefundDecisionTool,
    ToolTraceRecorder, new_tool_trace_recorder,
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
