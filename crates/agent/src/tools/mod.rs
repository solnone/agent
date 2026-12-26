//! Strictly read-only `rig-core` tools bound to a single authenticated `customer_line_id` (IDOR-safe).

mod check_policy;
mod lookup_order;
mod submit_decision;

use std::sync::{Arc, Mutex};

use domain::DomainError;
use rig_core::{completion::ToolAnnotations, tool::ToolExecutionError};
use serde::{Serialize, de::DeserializeOwned};

use crate::{error::AgentError, intent::ToolCallAuditRecord};

pub use check_policy::{CheckRefundPolicyArgs, CheckRefundPolicyTool, PolicyPreviewOutput};
pub use lookup_order::{LookupOrderArgs, LookupOrderOutput, LookupOrderTool, OrderSummary};
pub use submit_decision::SubmitRefundDecisionTool;

/// Shared per-request recorder capturing executed tool calls for audit trails.
pub type ToolTraceRecorder = Arc<Mutex<Vec<ToolCallAuditRecord>>>;

/// Creates an empty tool trace recorder.
pub fn new_tool_trace_recorder() -> ToolTraceRecorder {
    Arc::new(Mutex::new(Vec::new()))
}

pub(super) fn record_tool_call(
    trace: &ToolTraceRecorder,
    tool_name: &str,
    args_summary: serde_json::Value,
    succeeded: bool,
) {
    if let Ok(mut guard) = trace.lock() {
        guard.push(ToolCallAuditRecord {
            tool_name: tool_name.to_owned(),
            args_summary,
            succeeded,
        });
    }
}

pub(super) fn read_only_tool_annotations(title: &str) -> ToolAnnotations {
    ToolAnnotations::default()
        .with_title(title)
        .with_read_only(true)
        .with_destructive(false)
        .with_idempotent(true)
        .with_open_world(false)
}

pub(super) fn parse_tool_args_or_record<T: DeserializeOwned>(
    trace: &ToolTraceRecorder,
    tool_name: &str,
    args_val: serde_json::Value,
) -> Result<T, serde_json::Value> {
    serde_json::from_value(args_val).map_err(|err| {
        let msg = format!("invalid {tool_name} args: {err}");
        record_tool_call(
            trace,
            tool_name,
            serde_json::json!({ "error": &msg }),
            false,
        );
        serde_json::json!({ "error": msg })
    })
}

pub(super) fn serialize_tool_output<T: Serialize>(
    tool_name: &str,
    output: &T,
) -> Result<serde_json::Value, AgentError> {
    serde_json::to_value(output).map_err(|err| {
        AgentError::ToolExecution(format!("failed to serialize {tool_name} output: {err}"))
    })
}

pub(super) async fn run_checked_tool<Args, Out, F, Fut>(
    trace: &ToolTraceRecorder,
    tool_name: &str,
    args_val: serde_json::Value,
    exec: F,
) -> Result<serde_json::Value, AgentError>
where
    Args: DeserializeOwned,
    Out: Serialize,
    F: FnOnce(Args) -> Fut,
    Fut: std::future::Future<Output = Result<Out, DomainError>>,
{
    let args: Args = match parse_tool_args_or_record(trace, tool_name, args_val) {
        Ok(parsed) => parsed,
        Err(err_payload) => return Ok(err_payload),
    };
    match exec(args).await {
        Ok(out) => serialize_tool_output(tool_name, &out),
        Err(err @ DomainError::Infrastructure(_)) => Err(AgentError::Domain(err)),
        Err(err) => Ok(serde_json::json!({ "error": err.to_string() })),
    }
}

pub(super) fn domain_to_tool_err(err: DomainError) -> ToolExecutionError {
    ToolExecutionError::from_error(err)
}
