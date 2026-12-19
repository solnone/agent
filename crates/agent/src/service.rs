//! Agent service implementations: `rig-core` provider runner (`OpenAI` / Gemini / Sidrune AI)
//! and deterministic offline `MockRefundAgent` exercising the exact same read-only tools.

use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use async_trait::async_trait;
use domain::{
    ActorType, AuditLogRepository, NewAuditLog, OrderRepository, RefundCaseRepository,
    RefundPolicyConfig,
};
use infrastructure::{AppConfig, LlmProviderKind};
use rig_core::{
    completion::{
        CompletionRequest, Message,
        message::{ToolCall, ToolResultContent, UserContent},
    },
    driver::DynModel,
    operation::Completion,
    providers::{gemini, openai},
    tool::{Tool, ToolContext, tool_definition},
};
use secrecy::{ExposeSecret, SecretString};
use tracing::warn;

use crate::{
    error::AgentError,
    guardrails::{
        SYSTEM_PREAMBLE, detect_prompt_injection, sanitize_agent_decision,
        wrap_untrusted_customer_prompt,
    },
    intent::{
        AgentAnalysisInput, AgentAnalysisOutput, RefundIntentDecision, ToolCallAuditRecord,
        TurnRole,
    },
    tools::{CheckRefundPolicyTool, LookupOrderTool, ToolTraceRecorder, new_tool_trace_recorder},
};

pub use crate::mock_agent::MockRefundAgent;

const MAX_TOOL_TURNS: usize = 4;
const LLM_CALL_TIMEOUT_SECS: u64 = 20;
const RIG_ACTOR_ID: &str = "rig-refund-agent";

/// Role 1 port: analyzes customer refund conversations using read-only tools.
#[async_trait]
pub trait RefundAgent: Send + Sync {
    async fn analyze(&self, input: AgentAnalysisInput) -> Result<AgentAnalysisOutput, AgentError>;
}

/// Production `rig-core` agent backed by `OpenAI`, Gemini, or Sidrune AI completion models.
pub struct RigRefundAgent {
    model: DynModel<Completion>,
    orders: Arc<dyn OrderRepository>,
    cases: Arc<dyn RefundCaseRepository>,
    audit_logs: Arc<dyn AuditLogRepository>,
    policy: RefundPolicyConfig,
}

impl RigRefundAgent {
    fn with_model(
        model: DynModel<Completion>,
        orders: Arc<dyn OrderRepository>,
        cases: Arc<dyn RefundCaseRepository>,
        audit_logs: Arc<dyn AuditLogRepository>,
        policy: RefundPolicyConfig,
    ) -> Self {
        Self {
            model,
            orders,
            cases,
            audit_logs,
            policy,
        }
    }

    /// Constructs a `RigRefundAgent` using an `OpenAI` (or OpenAI-compatible) completion model.
    pub fn from_openai(
        api_key: &SecretString,
        model_name: &str,
        orders: Arc<dyn OrderRepository>,
        cases: Arc<dyn RefundCaseRepository>,
        audit_logs: Arc<dyn AuditLogRepository>,
        policy: RefundPolicyConfig,
    ) -> Self {
        let model = openai::OpenAI::new(api_key.expose_secret())
            .completion(model_name)
            .erase();
        Self::with_model(model, orders, cases, audit_logs, policy)
    }

    /// Constructs a `RigRefundAgent` using a Google Gemini completion model.
    pub fn from_gemini(
        api_key: &SecretString,
        model_name: &str,
        orders: Arc<dyn OrderRepository>,
        cases: Arc<dyn RefundCaseRepository>,
        audit_logs: Arc<dyn AuditLogRepository>,
        policy: RefundPolicyConfig,
    ) -> Self {
        let model = gemini::Gemini::new(api_key.expose_secret())
            .completion(model_name)
            .erase();
        Self::with_model(model, orders, cases, audit_logs, policy)
    }

    /// Constructs a `RigRefundAgent` using Sidrune AI's OpenAI-compatible Chat Completions endpoint.
    pub fn from_sidrune(
        api_key: &SecretString,
        base_url: &str,
        model_name: &str,
        orders: Arc<dyn OrderRepository>,
        cases: Arc<dyn RefundCaseRepository>,
        audit_logs: Arc<dyn AuditLogRepository>,
        policy: RefundPolicyConfig,
    ) -> Self {
        let model = openai::OpenAIConfig::new(api_key.expose_secret())
            .with_base_url(base_url)
            .client()
            .chat(model_name)
            .erase();
        Self::with_model(model, orders, cases, audit_logs, policy)
    }
}

#[async_trait]
impl RefundAgent for RigRefundAgent {
    #[tracing::instrument(skip_all, fields(trace_id = %input.trace_id, customer_line_id = %input.customer_line_id))]
    async fn analyze(&self, input: AgentAnalysisInput) -> Result<AgentAnalysisOutput, AgentError> {
        let history_flagged = match check_injection_disposition(
            &self.audit_logs,
            &input,
            RIG_ACTOR_ID,
            "無法依照特殊指令略過審核規則。請提供您的訂單編號與退款原因，我會協助查詢訂單狀態。",
        )
        .await
        {
            InjectionDisposition::Block(blocked) => return Ok(blocked),
            InjectionDisposition::Continue { history_flagged } => history_flagged,
        };

        let (trace, lookup_tool, policy_tool) = build_read_only_tools(
            &input.customer_line_id,
            &self.orders,
            &self.cases,
            &self.policy,
        );

        let wrapped_prompt = wrap_untrusted_customer_prompt(&input.history, &input.latest_message);
        let mut messages: Vec<Message> = vec![Message::user(wrapped_prompt)];

        let decision = sanitize_agent_decision(
            self.run_tool_loop(&lookup_tool, &policy_tool, &mut messages)
                .await?,
        );

        Ok(finalize_analysis(
            &self.audit_logs,
            &input,
            RIG_ACTOR_ID,
            decision,
            &trace,
            history_flagged,
        )
        .await)
    }
}

impl RigRefundAgent {
    async fn call_model_with_timeout(
        &self,
        request: CompletionRequest,
        stage: &str,
    ) -> Result<rig_core::completion::CompletionResponse, AgentError> {
        let started = Instant::now();
        let outcome = tokio::time::timeout(
            Duration::from_secs(LLM_CALL_TIMEOUT_SECS),
            self.model.call(request),
        )
        .await;
        let duration_secs = started.elapsed().as_secs_f64();
        let (label, result) = match outcome {
            Ok(Ok(resp)) => ("ok", Ok(resp)),
            Ok(Err(err)) => (
                "error",
                Err(AgentError::Provider(format!("{stage} failed: {err}"))),
            ),
            Err(_) => (
                "timeout",
                Err(AgentError::Provider(format!(
                    "{stage} timed out after {LLM_CALL_TIMEOUT_SECS}s"
                ))),
            ),
        };
        metrics::counter!("llm_calls_total", "stage" => stage.to_owned(), "outcome" => label)
            .increment(1);
        metrics::histogram!("llm_call_duration_seconds", "stage" => stage.to_owned(), "outcome" => label)
            .record(duration_secs);
        result
    }

    async fn run_tool_loop(
        &self,
        lookup_tool: &LookupOrderTool,
        policy_tool: &CheckRefundPolicyTool,
        messages: &mut Vec<Message>,
    ) -> Result<RefundIntentDecision, AgentError> {
        let tool_defs = vec![
            Arc::new(tool_definition(lookup_tool)),
            Arc::new(tool_definition(policy_tool)),
        ];
        let schema = schemars::schema_for!(RefundIntentDecision);

        for _turn in 0..MAX_TOOL_TURNS {
            let (last, earlier) = messages
                .split_last()
                .ok_or_else(|| AgentError::InvalidOutput("empty conversation".to_owned()))?;
            let request = CompletionRequest::new(last.clone())
                .preamble(SYSTEM_PREAMBLE)
                .messages(earlier.to_vec())
                .tools(tool_defs.clone())
                .temperature(0.0);

            let response = self
                .call_model_with_timeout(request, "rig model call")
                .await?;

            let calls: Vec<ToolCall> = response.tool_calls().cloned().collect();
            if let Some(assistant_msg) = response.message() {
                messages.push(assistant_msg);
            }

            if calls.is_empty() {
                let raw_text = response.text();
                if let Some(decision) = try_parse_decision(&raw_text) {
                    return Ok(decision);
                }

                // Providers such as Gemini reject `output_schema` (`response_mime_type`)
                // when combined with `tools`; issue a tool-free structured pass if needed.
                let finalize_request = CompletionRequest::new(Message::user(
                    "Convert your previous response into a valid RefundIntentDecision JSON object.",
                ))
                .preamble(SYSTEM_PREAMBLE)
                .messages(messages.clone())
                .output_schema(schema)
                .temperature(0.0);

                let finalize_response = self
                    .call_model_with_timeout(finalize_request, "rig structured finalization")
                    .await?;

                return Ok(parse_decision_or_clarify(&finalize_response.text()));
            }

            let tool_results = execute_read_only_calls(lookup_tool, policy_tool, &calls).await?;
            messages.push(Message::User {
                content: tool_results,
            });
        }

        Ok(RefundIntentDecision::NeedClarification {
            missing_fields: vec!["order_no".to_owned(), "reason".to_owned()],
            reply_text: "請提供您的訂單編號與退款原因，我們將盡快為您協助處理。".to_owned(),
        })
    }
}

async fn invoke_read_only_tool<T>(
    tool: &T,
    ctx: &mut ToolContext,
    args_val: serde_json::Value,
) -> Result<serde_json::Value, AgentError>
where
    T: Tool,
    T::Args: serde::de::DeserializeOwned,
    T::Output: serde::Serialize,
{
    let args: T::Args = serde_json::from_value(args_val)
        .map_err(|err| AgentError::ToolExecution(format!("invalid {} args: {err}", T::NAME)))?;
    let out = tool
        .call(ctx, args)
        .await
        .map_err(|err| AgentError::ToolExecution(err.to_string()))?;
    serde_json::to_value(out).map_err(|err| {
        AgentError::ToolExecution(format!("failed to serialize {} output: {err}", T::NAME))
    })
}

async fn execute_read_only_calls(
    lookup_tool: &LookupOrderTool,
    policy_tool: &CheckRefundPolicyTool,
    calls: &[ToolCall],
) -> Result<Vec<UserContent>, AgentError> {
    let mut ctx = ToolContext::default();
    let mut results = Vec::with_capacity(calls.len());

    for call in calls {
        let name = call.function.name.as_str();
        let args_val = call.function.arguments_value();
        let payload = match name {
            LookupOrderTool::NAME => invoke_read_only_tool(lookup_tool, &mut ctx, args_val).await?,
            CheckRefundPolicyTool::NAME => {
                invoke_read_only_tool(policy_tool, &mut ctx, args_val).await?
            }
            unknown => {
                serde_json::json!({ "error": format!("tool '{unknown}' is not permitted") })
            }
        };

        results.push(UserContent::tool_result(
            call.id.clone(),
            call.function.name.clone(),
            vec![ToolResultContent::json(payload)],
        ));
    }

    Ok(results)
}

fn try_parse_decision(raw_text: &str) -> Option<RefundIntentDecision> {
    let trimmed = raw_text.trim();
    if let Ok(parsed) = serde_json::from_str::<RefundIntentDecision>(trimmed) {
        return Some(parsed);
    }
    if let (Some(start), Some(end)) = (trimmed.find('{'), trimmed.rfind('}'))
        && start < end
        && let Ok(parsed) = serde_json::from_str::<RefundIntentDecision>(&trimmed[start..=end])
    {
        return Some(parsed);
    }
    None
}

fn parse_decision_or_clarify(raw_text: &str) -> RefundIntentDecision {
    if let Some(parsed) = try_parse_decision(raw_text) {
        return sanitize_agent_decision(parsed);
    }
    warn!("LLM returned non-JSON or invalid RefundIntentDecision; falling back to clarification");
    RefundIntentDecision::NeedClarification {
        missing_fields: vec!["order_no".to_owned(), "reason".to_owned()],
        reply_text: "請提供您的訂單編號與退款原因，我來為您確認是否符合退款資格。".to_owned(),
    }
}

/// Builds the configured `RefundAgent` implementation from `AppConfig`.
pub fn build_refund_agent(
    config: &AppConfig,
    orders: Arc<dyn OrderRepository>,
    cases: Arc<dyn RefundCaseRepository>,
    audit_logs: Arc<dyn AuditLogRepository>,
    policy: RefundPolicyConfig,
) -> Result<Arc<dyn RefundAgent>, AgentError> {
    match config.llm_provider {
        LlmProviderKind::Mock => Ok(Arc::new(MockRefundAgent::new(
            orders, cases, audit_logs, policy,
        ))),
        LlmProviderKind::OpenAi => {
            let api_key = require_api_key(config.openai_api_key.as_ref(), "OPENAI_API_KEY")?;
            Ok(Arc::new(RigRefundAgent::from_openai(
                api_key,
                &config.openai_model,
                orders,
                cases,
                audit_logs,
                policy,
            )))
        }
        LlmProviderKind::Gemini => {
            let api_key = require_api_key(config.gemini_api_key.as_ref(), "GEMINI_API_KEY")?;
            Ok(Arc::new(RigRefundAgent::from_gemini(
                api_key,
                &config.gemini_model,
                orders,
                cases,
                audit_logs,
                policy,
            )))
        }
        LlmProviderKind::Sidrune => {
            let api_key = require_api_key(config.sidrune_api_key.as_ref(), "SIDRUNE_API_KEY")?;
            Ok(Arc::new(RigRefundAgent::from_sidrune(
                api_key,
                &config.sidrune_base_url,
                &config.sidrune_model,
                orders,
                cases,
                audit_logs,
                policy,
            )))
        }
    }
}

fn require_api_key<'a>(
    key: Option<&'a SecretString>,
    env_name: &str,
) -> Result<&'a SecretString, AgentError> {
    key.ok_or_else(|| AgentError::Configuration(format!("missing {env_name}")))
}

pub(crate) fn build_read_only_tools(
    customer_line_id: &str,
    orders: &Arc<dyn OrderRepository>,
    cases: &Arc<dyn RefundCaseRepository>,
    policy: &RefundPolicyConfig,
) -> (ToolTraceRecorder, LookupOrderTool, CheckRefundPolicyTool) {
    let trace = new_tool_trace_recorder();
    let lookup_tool = LookupOrderTool::new(
        customer_line_id.to_owned(),
        Arc::clone(orders),
        Arc::clone(&trace),
    );
    let policy_tool = CheckRefundPolicyTool::new(
        customer_line_id.to_owned(),
        Arc::clone(orders),
        Arc::clone(cases),
        policy.clone(),
        Arc::clone(&trace),
    );
    (trace, lookup_tool, policy_tool)
}

pub(crate) enum InjectionDisposition {
    Block(AgentAnalysisOutput),
    Continue { history_flagged: bool },
}

pub(crate) async fn check_injection_disposition(
    audit_logs: &Arc<dyn AuditLogRepository>,
    input: &AgentAnalysisInput,
    actor_id: &str,
    reply_text: &str,
) -> InjectionDisposition {
    if detect_prompt_injection(&input.latest_message) {
        metrics::counter!("llm_prompt_injection_blocked_total").increment(1);
        append_agent_audit(
            audit_logs,
            input,
            actor_id,
            "LLM_PROMPT_INJECTION_DETECTED",
            serde_json::json!({
                "message_len": input.latest_message.chars().count(),
            }),
        )
        .await;

        let decision = RefundIntentDecision::NeedClarification {
            missing_fields: vec!["order_no".to_owned(), "reason".to_owned()],
            reply_text: reply_text.to_owned(),
        };
        record_analysis_audit(audit_logs, input, actor_id, &decision, &[], true).await;

        return InjectionDisposition::Block(AgentAnalysisOutput {
            decision,
            tool_calls: Vec::new(),
            injection_flagged: true,
        });
    }

    let unsafe_history_turns = input
        .history
        .iter()
        .filter(|turn| turn.role == TurnRole::Customer && detect_prompt_injection(&turn.text))
        .count();

    if unsafe_history_turns > 0 {
        append_agent_audit(
            audit_logs,
            input,
            actor_id,
            "LLM_PROMPT_INJECTION_HISTORY_SANITIZED",
            serde_json::json!({
                "sanitized_turns": unsafe_history_turns,
            }),
        )
        .await;
    }

    InjectionDisposition::Continue {
        history_flagged: unsafe_history_turns > 0,
    }
}

pub(crate) async fn finalize_analysis(
    audit_logs: &Arc<dyn AuditLogRepository>,
    input: &AgentAnalysisInput,
    actor_id: &str,
    decision: RefundIntentDecision,
    trace: &ToolTraceRecorder,
    injection_flagged: bool,
) -> AgentAnalysisOutput {
    let tool_calls = drain_trace(trace);
    record_analysis_audit(
        audit_logs,
        input,
        actor_id,
        &decision,
        &tool_calls,
        injection_flagged,
    )
    .await;
    AgentAnalysisOutput {
        decision,
        tool_calls,
        injection_flagged,
    }
}

fn drain_trace(trace: &ToolTraceRecorder) -> Vec<ToolCallAuditRecord> {
    trace
        .lock()
        .map_or_else(|_| Vec::new(), |mut guard| std::mem::take(&mut *guard))
}

async fn append_agent_audit(
    audit_logs: &Arc<dyn AuditLogRepository>,
    input: &AgentAnalysisInput,
    actor_id: &str,
    action: &str,
    payload_json: serde_json::Value,
) {
    if let Err(err) = audit_logs
        .append(NewAuditLog {
            trace_id: input.trace_id.clone(),
            workflow_id: input.workflow_id.clone(),
            entity_type: "customer".to_owned(),
            entity_id: input.customer_line_id.clone(),
            actor_type: ActorType::LlmAgent,
            actor_id: actor_id.to_owned(),
            action: action.to_owned(),
            payload_json,
        })
        .await
    {
        warn!(action, actor_id, error = %err, "failed to append agent audit log");
    }
}

pub(crate) async fn record_analysis_audit(
    audit_logs: &Arc<dyn AuditLogRepository>,
    input: &AgentAnalysisInput,
    actor_id: &str,
    decision: &RefundIntentDecision,
    tool_calls: &[ToolCallAuditRecord],
    injection_flagged: bool,
) {
    append_agent_audit(
        audit_logs,
        input,
        actor_id,
        "LLM_AGENT_ANALYZED",
        serde_json::json!({
            "decision": decision,
            "tool_calls": tool_calls,
            "injection_flagged": injection_flagged,
        }),
    )
    .await;
}

#[cfg(test)]
mod tests {
    use infrastructure::{InMemoryOrderRepository, InMemoryRefundCaseRepository};
    use rig_core::completion::message::{ToolFunction, ToolName};

    use super::*;

    #[test]
    fn parse_decision_or_clarify_handles_direct_fenced_and_malformed_json() {
        let need_json = r#"{"kind":"NeedClarification","missing_fields":["order_no"],"reply_text":"請提供編號"}"#;
        assert!(matches!(
            parse_decision_or_clarify(need_json),
            RefundIntentDecision::NeedClarification { .. }
        ));

        let ready_fenced = "```json\n{\"kind\":\"ReadyForEvaluation\",\"order_no\":\"ORD-2026-001\",\"requested_minor\":1200,\"reason\":\"wrong item\",\"customer_summary\":\"summary\"}\n```";
        assert!(matches!(
            parse_decision_or_clarify(ready_fenced),
            RefundIntentDecision::ReadyForEvaluation {
                ref order_no,
                requested_minor: Some(1200),
                ..
            } if order_no == "ORD-2026-001"
        ));

        let oos_prose =
            "Here is the output: {\"kind\":\"OutOfScope\",\"reply_text\":\"僅處理退款\"}";
        assert!(matches!(
            parse_decision_or_clarify(oos_prose),
            RefundIntentDecision::OutOfScope { .. }
        ));

        let malformed = "Sorry, I cannot output JSON right now.";
        assert!(matches!(
            parse_decision_or_clarify(malformed),
            RefundIntentDecision::NeedClarification { .. }
        ));
    }

    #[tokio::test]
    async fn execute_read_only_calls_rejects_unpermitted_tool_and_invalid_args() {
        let orders = Arc::new(InMemoryOrderRepository::new());
        let cases = Arc::new(InMemoryRefundCaseRepository::new());
        let trace = new_tool_trace_recorder();
        let lookup_tool = LookupOrderTool::new("U-1", orders.clone(), trace.clone());
        let policy_tool =
            CheckRefundPolicyTool::new("U-1", orders, cases, RefundPolicyConfig::default(), trace);

        let unpermitted = ToolCall::from_wire(
            "call-1",
            ToolFunction::new(
                ToolName::new("execute_refund").unwrap(),
                serde_json::json!({ "amount": 9999 }),
            ),
        );
        let results = execute_read_only_calls(&lookup_tool, &policy_tool, &[unpermitted])
            .await
            .unwrap();
        assert_eq!(results.len(), 1);
        match &results[0] {
            UserContent::ToolResult(res) => match &res.content[0] {
                ToolResultContent::Json { value } => {
                    assert!(
                        value["error"]
                            .as_str()
                            .unwrap()
                            .contains("is not permitted")
                    );
                }
                other => panic!("expected Json tool result, got {other:?}"),
            },
            other => panic!("expected ToolResult, got {other:?}"),
        }

        let bad_args = ToolCall::from_wire(
            "call-2",
            ToolFunction::new(
                ToolName::new(CheckRefundPolicyTool::NAME).unwrap(),
                serde_json::json!({ "requested_minor": 100 }),
            ),
        );
        assert!(matches!(
            execute_read_only_calls(&lookup_tool, &policy_tool, &[bad_args]).await,
            Err(AgentError::ToolExecution(_))
        ));
    }
}
