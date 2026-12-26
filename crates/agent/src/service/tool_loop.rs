//! Tool call partitioning, concurrent read-only dispatch, and decision submission validation.

use std::borrow::Borrow;

use rig_core::{
    completion::message::{ToolCall, ToolResultContent, UserContent},
    tool::Tool,
};

use crate::{
    error::AgentError,
    intent::RefundIntentDecision,
    tools::{CheckRefundPolicyTool, LookupOrderTool, SubmitRefundDecisionTool},
};

fn json_tool_result(call: &ToolCall, payload: serde_json::Value) -> UserContent {
    UserContent::tool_result(
        call.id.clone(),
        call.function.name.clone(),
        vec![ToolResultContent::json(payload)],
    )
}

fn reject_decision_calls(
    results: &mut Vec<UserContent>,
    decision_calls: &[&ToolCall],
    reason: &str,
) {
    for call in decision_calls {
        results.push(json_tool_result(
            call,
            serde_json::json!({ "error": reason }),
        ));
    }
}

pub(super) async fn execute_turn_tool_calls(
    lookup_tool: &LookupOrderTool,
    policy_tool: &CheckRefundPolicyTool,
    decision_tool: &SubmitRefundDecisionTool,
    calls: &[ToolCall],
) -> Result<(Vec<UserContent>, Option<RefundIntentDecision>), AgentError> {
    let mut read_calls = Vec::new();
    let mut decision_calls = Vec::new();
    for call in calls {
        if call.function.name.as_str() == SubmitRefundDecisionTool::NAME {
            decision_calls.push(call);
        } else {
            read_calls.push(call);
        }
    }

    let mut results = execute_read_only_calls(lookup_tool, policy_tool, &read_calls).await?;
    let mut accepted = None;

    if !read_calls.is_empty() && !decision_calls.is_empty() {
        reject_decision_calls(
            &mut results,
            &decision_calls,
            "cannot call submit_refund_decision in the same turn as read-only tools; review the tool results first and submit your decision on the next turn",
        );
        return Ok((results, None));
    }

    if decision_calls.len() > 1 {
        reject_decision_calls(
            &mut results,
            &decision_calls,
            "submit_refund_decision must be called only once per turn",
        );
        return Ok((results, None));
    }

    if let Some(call) = decision_calls.first() {
        match decision_tool.parse_checked(&call.function.arguments_value()) {
            Ok(decision) => {
                accepted = Some(decision);
                results.push(json_tool_result(
                    call,
                    serde_json::json!({ "accepted": true }),
                ));
            }
            Err(err_msg) => {
                results.push(json_tool_result(
                    call,
                    serde_json::json!({ "error": err_msg }),
                ));
            }
        }
    }
    Ok((results, accepted))
}

pub(super) async fn execute_read_only_calls<T: Borrow<ToolCall>>(
    lookup_tool: &LookupOrderTool,
    policy_tool: &CheckRefundPolicyTool,
    calls: &[T],
) -> Result<Vec<UserContent>, AgentError> {
    let futures = calls.iter().map(|entry| async move {
        let call = entry.borrow();
        let name = call.function.name.as_str();
        let args_val = call.function.arguments_value();
        let payload = match name {
            LookupOrderTool::NAME => lookup_tool.execute_checked(args_val).await?,
            CheckRefundPolicyTool::NAME => policy_tool.execute_checked(args_val).await?,
            unknown => {
                serde_json::json!({ "error": format!("tool '{unknown}' is not permitted") })
            }
        };

        Ok::<UserContent, AgentError>(json_tool_result(call, payload))
    });

    futures::future::try_join_all(futures).await
}
