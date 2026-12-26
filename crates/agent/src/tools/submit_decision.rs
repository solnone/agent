//! Terminal structured decision tool emitted by the LLM to finalize intent classification.

use rig_core::{
    completion::ToolAnnotations,
    tool::{Tool, ToolContext, ToolExecutionError, args_schema},
};

use crate::intent::{RefundIntentDecision, RefundIntentEnvelope};

use super::{ToolTraceRecorder, read_only_tool_annotations, record_tool_call};

/// Terminal structured decision tool allowing the LLM to emit a schema-validated
/// [`RefundIntentDecision`] in a single round-trip without a follow-up JSON formatting call.
pub struct SubmitRefundDecisionTool {
    trace: ToolTraceRecorder,
}

impl SubmitRefundDecisionTool {
    /// Creates a `SubmitRefundDecisionTool` recording invocations into `trace`.
    pub const fn new(trace: ToolTraceRecorder) -> Self {
        Self { trace }
    }

    /// Validates raw tool call arguments as a [`RefundIntentEnvelope`] (or unwrapped
    /// [`RefundIntentDecision`] fallback) and records the invocation in the audit trace.
    pub(crate) fn parse_checked(
        &self,
        args_val: serde_json::Value,
    ) -> Result<RefundIntentDecision, String> {
        let parsed = serde_json::from_value::<RefundIntentEnvelope>(args_val.clone())
            .map(|env| env.decision)
            .or_else(|_| serde_json::from_value::<RefundIntentDecision>(args_val));

        match parsed {
            Ok(decision) => {
                let kind = decision_kind_label(&decision);
                record_tool_call(
                    &self.trace,
                    Self::NAME,
                    serde_json::json!({ "kind": kind }),
                    true,
                );
                Ok(decision)
            }
            Err(err) => {
                let msg = format!("invalid {} args: {err}", Self::NAME);
                record_tool_call(
                    &self.trace,
                    Self::NAME,
                    serde_json::json!({ "error": &msg }),
                    false,
                );
                Err(msg)
            }
        }
    }
}

impl Tool for SubmitRefundDecisionTool {
    const NAME: &'static str = "submit_refund_decision";
    type Args = RefundIntentEnvelope;
    type Output = serde_json::Value;
    type Error = ToolExecutionError;

    fn description(&self) -> String {
        "Submits the final structured RefundIntentDecision after finishing any read-only lookups."
            .to_owned()
    }

    fn parameters(&self) -> serde_json::Value {
        args_schema::<RefundIntentEnvelope>()
    }

    fn annotations(&self) -> ToolAnnotations {
        read_only_tool_annotations("Submit Refund Intent Decision")
    }

    fn call(
        &self,
        _context: &mut ToolContext,
        args: Self::Args,
    ) -> impl std::future::Future<Output = Result<Self::Output, Self::Error>> + Send {
        let kind = decision_kind_label(&args.decision);
        record_tool_call(
            &self.trace,
            Self::NAME,
            serde_json::json!({ "kind": kind }),
            true,
        );
        std::future::ready(Ok(serde_json::json!({ "accepted": true, "kind": kind })))
    }
}

const fn decision_kind_label(decision: &RefundIntentDecision) -> &'static str {
    match decision {
        RefundIntentDecision::NeedClarification { .. } => "NeedClarification",
        RefundIntentDecision::ReadyForEvaluation { .. } => "ReadyForEvaluation",
        RefundIntentDecision::OutOfScope { .. } => "OutOfScope",
    }
}
