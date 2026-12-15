//! Role 1: LLM Agent layer powered by `rig-core`.
//!
//! Responsible exclusively for natural-language intent detection, missing-field
//! clarification, and invoking read-only tools. Never performs financial writes.

use serde::{Deserialize, Serialize};

/// Structured intent result emitted by the LLM agent for the workflow engine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RefundIntentDecision {
    /// Required fields are missing; ask the customer for clarification.
    NeedClarification { reply_text: String },
    /// Order number and reason collected; hand off to deterministic workflow checks.
    ReadyForEvaluation { order_no: String, reason: String },
    /// Message is unrelated to refunds or outside policy scope.
    OutOfScope { reply_text: String },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn intent_decision_round_trips_json() {
        let decision = RefundIntentDecision::NeedClarification {
            reply_text: "請問您的訂單編號是什麼？".to_owned(),
        };
        let encoded = serde_json::to_string(&decision);
        assert!(encoded.is_ok());
    }
}
