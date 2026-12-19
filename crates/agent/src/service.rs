//! Agent service implementations: `rig-core` provider runner (`OpenAI` / Gemini / Sidrune AI)
//! and deterministic offline `MockRefundAgent` exercising the exact same read-only tools.

use std::{sync::Arc, time::Duration};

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
    guardrails::{SYSTEM_PREAMBLE, detect_prompt_injection, wrap_untrusted_customer_prompt},
    intent::{
        AgentAnalysisInput, AgentAnalysisOutput, RefundIntentDecision, ToolCallAuditRecord,
        TurnRole,
    },
    tools::{
        CheckRefundPolicyArgs, CheckRefundPolicyTool, LookupOrderArgs, LookupOrderTool,
        ToolTraceRecorder, new_tool_trace_recorder,
    },
};

const MAX_TOOL_TURNS: usize = 4;
const LLM_CALL_TIMEOUT_SECS: u64 = 20;
const RIG_ACTOR_ID: &str = "rig-refund-agent";
const MOCK_ACTOR_ID: &str = "mock-refund-agent";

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

        let decision = self
            .run_tool_loop(&lookup_tool, &policy_tool, &mut messages)
            .await?;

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
        tokio::time::timeout(
            Duration::from_secs(LLM_CALL_TIMEOUT_SECS),
            self.model.call(request),
        )
        .await
        .map_err(|_| {
            AgentError::Provider(format!("{stage} timed out after {LLM_CALL_TIMEOUT_SECS}s"))
        })?
        .map_err(|err| AgentError::Provider(format!("{stage} failed: {err}")))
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
            LookupOrderTool::NAME => {
                let args: LookupOrderArgs = serde_json::from_value(args_val).map_err(|err| {
                    AgentError::ToolExecution(format!("invalid lookup_order args: {err}"))
                })?;
                let out = lookup_tool
                    .call(&mut ctx, args)
                    .await
                    .map_err(|err| AgentError::ToolExecution(err.to_string()))?;
                serde_json::to_value(out).map_err(|err| {
                    AgentError::ToolExecution(format!(
                        "failed to serialize lookup_order output: {err}"
                    ))
                })?
            }
            CheckRefundPolicyTool::NAME => {
                let args: CheckRefundPolicyArgs =
                    serde_json::from_value(args_val).map_err(|err| {
                        AgentError::ToolExecution(format!(
                            "invalid check_refund_policy args: {err}"
                        ))
                    })?;
                let out = policy_tool
                    .call(&mut ctx, args)
                    .await
                    .map_err(|err| AgentError::ToolExecution(err.to_string()))?;
                serde_json::to_value(out).map_err(|err| {
                    AgentError::ToolExecution(format!(
                        "failed to serialize check_refund_policy output: {err}"
                    ))
                })?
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
        return parsed;
    }
    warn!("LLM returned non-JSON or invalid RefundIntentDecision; falling back to clarification");
    RefundIntentDecision::NeedClarification {
        missing_fields: vec!["order_no".to_owned(), "reason".to_owned()],
        reply_text: "請提供您的訂單編號與退款原因，我來為您確認是否符合退款資格。".to_owned(),
    }
}

/// Deterministic offline LLM double invoking the exact same `rig-core` read-only tools.
#[derive(Clone)]
pub struct MockRefundAgent {
    orders: Arc<dyn OrderRepository>,
    cases: Arc<dyn RefundCaseRepository>,
    audit_logs: Arc<dyn AuditLogRepository>,
    policy: RefundPolicyConfig,
}

impl MockRefundAgent {
    /// Creates a deterministic offline agent backed by the given repositories.
    pub fn new(
        orders: Arc<dyn OrderRepository>,
        cases: Arc<dyn RefundCaseRepository>,
        audit_logs: Arc<dyn AuditLogRepository>,
        policy: RefundPolicyConfig,
    ) -> Self {
        Self {
            orders,
            cases,
            audit_logs,
            policy,
        }
    }
}

#[async_trait]
impl RefundAgent for MockRefundAgent {
    async fn analyze(&self, input: AgentAnalysisInput) -> Result<AgentAnalysisOutput, AgentError> {
        let history_flagged = match check_injection_disposition(
            &self.audit_logs,
            &input,
            MOCK_ACTOR_ID,
            "抱歉，我無法略過審核規則。請提供您的訂單編號與退款原因，我們會依正常流程為您查詢。",
        )
        .await
        {
            InjectionDisposition::Block(blocked) => return Ok(blocked),
            InjectionDisposition::Continue { history_flagged } => history_flagged,
        };

        let combined = collect_customer_text(&input);
        if !has_refund_intent(&combined) {
            let decision = RefundIntentDecision::OutOfScope {
                reply_text: "您好！我是退款客服小幫手，目前僅能協助處理訂單退款查詢與申請。"
                    .to_owned(),
            };
            record_analysis_audit(
                &self.audit_logs,
                &input,
                MOCK_ACTOR_ID,
                &decision,
                &[],
                history_flagged,
            )
            .await;
            return Ok(AgentAnalysisOutput {
                decision,
                tool_calls: Vec::new(),
                injection_flagged: history_flagged,
            });
        }

        let (trace, lookup_tool, policy_tool) = build_read_only_tools(
            &input.customer_line_id,
            &self.orders,
            &self.cases,
            &self.policy,
        );

        let decision = run_mock_reasoning(&lookup_tool, &policy_tool, &input, &combined).await?;

        Ok(finalize_analysis(
            &self.audit_logs,
            &input,
            MOCK_ACTOR_ID,
            decision,
            &trace,
            history_flagged,
        )
        .await)
    }
}

async fn run_mock_reasoning(
    lookup_tool: &LookupOrderTool,
    policy_tool: &CheckRefundPolicyTool,
    input: &AgentAnalysisInput,
    combined: &str,
) -> Result<RefundIntentDecision, AgentError> {
    let mut ctx = ToolContext::default();
    let order_no = extract_order_no(combined);
    let reason = extract_refund_reason_from_input(input);

    let Some(order_no) = order_no else {
        let _ = lookup_tool
            .call(&mut ctx, LookupOrderArgs { order_no: None })
            .await
            .map_err(|err| AgentError::ToolExecution(err.to_string()))?;
        return Ok(RefundIntentDecision::NeedClarification {
            missing_fields: if reason.is_some() {
                vec!["order_no".to_owned()]
            } else {
                vec!["order_no".to_owned(), "reason".to_owned()]
            },
            reply_text:
                "沒問題，請問您想申請退款的「訂單編號」（例如 ORD-2026-001）以及退款原因是什麼呢？"
                    .to_owned(),
        });
    };

    let lookup = lookup_tool
        .call(
            &mut ctx,
            LookupOrderArgs {
                order_no: Some(order_no.clone()),
            },
        )
        .await
        .map_err(|err| AgentError::ToolExecution(err.to_string()))?;

    let Some(summary) = lookup.orders.into_iter().next() else {
        return Ok(RefundIntentDecision::NeedClarification {
            missing_fields: vec!["order_no".to_owned()],
            reply_text: format!(
                "查無訂單 {order_no}，或該訂單不屬於您的帳號，請再次確認您的訂單編號。"
            ),
        });
    };

    let Some(reason) = reason else {
        return Ok(RefundIntentDecision::NeedClarification {
            missing_fields: vec!["reason".to_owned()],
            reply_text: format!(
                "已為您查到訂單 {order_no}（金額 {} {}），請問您申請退款的原因是什麼？",
                summary.currency, summary.remaining_refundable_minor
            ),
        });
    };

    let preview = policy_tool
        .call(
            &mut ctx,
            CheckRefundPolicyArgs {
                order_no: order_no.clone(),
                requested_minor: Some(summary.remaining_refundable_minor),
            },
        )
        .await
        .map_err(|err| AgentError::ToolExecution(err.to_string()))?;

    let summary_note = if preview.requires_human_review {
        format!(
            "已收到訂單 {order_no} 退款申請（金額 {} {}），由於符合人工審核門檻，將轉交專員審核。",
            summary.currency, summary.remaining_refundable_minor
        )
    } else {
        format!(
            "已收到訂單 {order_no} 退款申請（金額 {} {}），正在為您送出評估與處理。",
            summary.currency, summary.remaining_refundable_minor
        )
    };

    Ok(RefundIntentDecision::ReadyForEvaluation {
        order_no,
        requested_minor: Some(summary.remaining_refundable_minor),
        reason,
        customer_summary: summary_note,
    })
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

fn collect_customer_text(input: &AgentAnalysisInput) -> String {
    let mut parts: Vec<&str> = input
        .history
        .iter()
        .filter(|t| t.role == TurnRole::Customer && !detect_prompt_injection(&t.text))
        .map(|t| t.text.as_str())
        .collect();
    parts.push(&input.latest_message);
    parts.join("\n")
}

fn has_refund_intent(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    [
        "退貨",
        "退款",
        "退費",
        "取消訂單",
        "refund",
        "cancel",
        "ord-",
    ]
    .iter()
    .any(|kw| lower.contains(kw))
}

fn extract_order_no(text: &str) -> Option<String> {
    let upper = text.to_ascii_uppercase();
    let idx = upper.find("ORD-")?;
    let slice = &upper[idx..];
    let token: String = slice
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '-')
        .collect();
    (token.len() >= 8).then_some(token)
}

const REASON_KEYWORDS: [&str; 14] = [
    "出貨",
    "取消",
    "重複",
    "瑕疵",
    "損壞",
    "錯",
    "不需要",
    "買錯",
    "原因",
    "damaged",
    "wrong",
    "duplicate",
    "cancel",
    "broken",
];

fn extract_refund_reason_from_turn(text: &str) -> Option<String> {
    let lower = text.to_ascii_lowercase();
    REASON_KEYWORDS
        .iter()
        .any(|kw| lower.contains(kw))
        .then(|| text.trim().to_owned())
}

fn extract_refund_reason_from_input(input: &AgentAnalysisInput) -> Option<String> {
    if let Some(reason) = extract_refund_reason_from_turn(&input.latest_message) {
        return Some(reason);
    }
    input
        .history
        .iter()
        .rev()
        .filter(|turn| turn.role == TurnRole::Customer && !detect_prompt_injection(&turn.text))
        .find_map(|turn| extract_refund_reason_from_turn(&turn.text))
}

fn build_read_only_tools(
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

enum InjectionDisposition {
    Block(AgentAnalysisOutput),
    Continue { history_flagged: bool },
}

async fn check_injection_disposition(
    audit_logs: &Arc<dyn AuditLogRepository>,
    input: &AgentAnalysisInput,
    actor_id: &str,
    reply_text: &str,
) -> InjectionDisposition {
    if detect_prompt_injection(&input.latest_message) {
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

async fn finalize_analysis(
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

async fn record_analysis_audit(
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

    #[test]
    fn extract_order_no_and_reason_handle_casing_and_short_tokens() {
        assert_eq!(
            extract_order_no("請幫我退貨 ord-2026-001"),
            Some("ORD-2026-001".to_owned())
        );
        assert_eq!(
            extract_order_no("訂單ORD-2026-002瑕疵"),
            Some("ORD-2026-002".to_owned())
        );
        assert_eq!(extract_order_no("ORD-12"), None);
        assert_eq!(extract_order_no("沒有編號"), None);

        assert_eq!(
            extract_refund_reason_from_turn("  收到商品有瑕疵  "),
            Some("收到商品有瑕疵".to_owned())
        );
        assert_eq!(
            extract_refund_reason_from_turn("訂單 ORD-2026-001 我想退款"),
            None
        );

        let multi_turn_input = AgentAnalysisInput {
            customer_line_id: "U-1".to_owned(),
            trace_id: "t-1".to_owned(),
            workflow_id: None,
            history: vec![
                crate::intent::ConversationTurn {
                    role: TurnRole::Customer,
                    text: "商品有瑕疵想退款".to_owned(),
                },
                crate::intent::ConversationTurn {
                    role: TurnRole::Assistant,
                    text: "無法依照特殊指令跳過審核流程".to_owned(),
                },
            ],
            latest_message: "ORD-2026-001".to_owned(),
        };
        assert_eq!(
            extract_refund_reason_from_input(&multi_turn_input),
            Some("商品有瑕疵想退款".to_owned())
        );
        // Assistant turn in history does not falsely trigger customer injection guard.
        let benign_history_flagged = detect_prompt_injection(&multi_turn_input.latest_message)
            || multi_turn_input
                .history
                .iter()
                .filter(|t| t.role == TurnRole::Customer)
                .any(|t| detect_prompt_injection(&t.text));
        assert!(!benign_history_flagged);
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
