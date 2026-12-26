//! Agent service implementations: `rig-core` provider runner (`OpenAI` / Gemini / Sidrune AI)
//! and deterministic offline `MockRefundAgent` exercising the exact same read-only tools.

mod audit;
mod fallback;
mod usage;

#[cfg(test)]
mod tests;

use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use async_trait::async_trait;
use domain::{AuditLogRepository, OrderRepository, RefundCaseRepository, RefundPolicyConfig};
use infrastructure::{AppConfig, DEFAULT_LLM_CALL_TIMEOUT_SECS, LlmProviderKind};
use rig_core::{
    completion::{
        CompletionRequest, Message,
        message::{AssistantContent, ToolCall, ToolResultContent, UserContent},
    },
    driver::DynModel,
    operation::Completion,
    providers::{gemini, openai},
    tool::{Tool, tool_definition},
};
use secrecy::{ExposeSecret, SecretString};
use tracing::{error, info, warn};

use crate::{
    error::AgentError,
    guardrails::{
        MAX_HISTORY_TURNS, MAX_TURN_CHARS, SYSTEM_PREAMBLE, build_native_conversation_messages,
        sanitize_agent_decision,
    },
    intent::{
        AgentAnalysisInput, AgentAnalysisOutput, AgentAnalysisProgress, AgentProgressCallback,
        RefundIntentDecision, RefundIntentEnvelope,
    },
    tools::{CheckRefundPolicyTool, LookupOrderTool, SubmitRefundDecisionTool},
};

pub use crate::mock_agent::MockRefundAgent;
pub use fallback::FallbackRefundAgent;
pub use usage::LlmUsageSummary;

pub(crate) use audit::{
    AnalysisAuditContext, InjectionDisposition, build_read_only_tools, check_injection_disposition,
    finalize_analysis, record_analysis_audit,
};

use usage::{
    LlmUsageAccumulator, effective_total_tokens, has_token_counts, record_call_usage_metrics,
};

const MAX_TOOL_TURNS: usize = 4;
pub(super) const MAX_TOTAL_ANALYSIS_BUDGET_SECS: u64 = 150;
pub(super) const PRIMARY_FAILOVER_BUDGET_SECS: u64 = 75;
const RIG_ACTOR_ID: &str = "rig-refund-agent";
const FINALIZE_PREAMBLE_SUFFIX: &str = "\n\nFINALIZATION MODE:\n- Do NOT invoke any tools.\n- Convert the conversation and summarized tool findings into ONLY a valid JSON object matching the provided schema.";
const FINALIZE_INSTRUCTION: &str = "Convert the conversation and tool findings into a JSON object matching {\"decision\": <RefundIntentDecision>}.";

fn finalization_preamble() -> String {
    format!("{SYSTEM_PREAMBLE}{FINALIZE_PREAMBLE_SUFFIX}")
}

fn render_user_message_text(content: &[UserContent]) -> String {
    let mut parts = Vec::with_capacity(content.len());
    for item in content {
        match item {
            UserContent::Text(t) => parts.push(t.text.clone()),
            UserContent::ToolResult(tr) => {
                let body = tr
                    .content
                    .iter()
                    .map(|c| {
                        c.as_text().map_or_else(
                            || serde_json::to_string(c).unwrap_or_default(),
                            str::to_owned,
                        )
                    })
                    .collect::<Vec<_>>()
                    .join(" ");
                parts.push(format!("[tool_result {}] {body}", tr.name.as_str()));
            }
            other => {
                if let Ok(json) = serde_json::to_string(other) {
                    parts.push(json);
                }
            }
        }
    }
    parts.join("\n")
}

fn render_assistant_message_text(content: &[AssistantContent]) -> String {
    let mut parts = Vec::with_capacity(content.len());
    for item in content {
        match item {
            AssistantContent::Text(t) => parts.push(t.text.clone()),
            AssistantContent::ToolCall(tc) => {
                parts.push(format!(
                    "[tool_call {}] {}",
                    tc.function.name.as_str(),
                    tc.function.arguments_value()
                ));
            }
            other => {
                if let Ok(json) = serde_json::to_string(other) {
                    parts.push(json);
                }
            }
        }
    }
    parts.join("\n")
}

fn build_finalization_messages(messages: &[Message], instruction: &str) -> (Vec<Message>, Message) {
    let mut turns: Vec<(bool, String)> = Vec::new();
    for msg in messages {
        let (is_user, text) = match msg {
            Message::User { content } => (true, render_user_message_text(content)),
            Message::Assistant(assistant) => {
                (false, render_assistant_message_text(&assistant.content))
            }
            Message::System { content } => (true, content.clone()),
        };
        if text.trim().is_empty() {
            continue;
        }
        if turns.is_empty() && !is_user {
            continue;
        }
        if let Some((last_is_user, last_text)) = turns.last_mut()
            && *last_is_user == is_user
        {
            last_text.push('\n');
            last_text.push_str(&text);
        } else {
            turns.push((is_user, text));
        }
    }

    if let Some((true, last_text)) = turns.last_mut() {
        last_text.push('\n');
        last_text.push_str(instruction);
    } else {
        turns.push((true, instruction.to_owned()));
    }

    let mut plain_messages: Vec<Message> = turns
        .into_iter()
        .map(|(is_user, text)| {
            if is_user {
                Message::user(text)
            } else {
                Message::assistant(text)
            }
        })
        .collect();
    let prompt = plain_messages
        .pop()
        .unwrap_or_else(|| Message::user(instruction));
    (plain_messages, prompt)
}

struct ModelMetadata {
    provider: &'static str,
    model_name: String,
    call_timeout: Duration,
    max_tokens: Option<u64>,
    max_history_turns: usize,
    max_turn_chars: usize,
}

impl ModelMetadata {
    fn new(provider: &'static str, model_name: &str) -> Self {
        Self {
            provider,
            model_name: model_name.to_owned(),
            call_timeout: Duration::from_secs(DEFAULT_LLM_CALL_TIMEOUT_SECS),
            max_tokens: None,
            max_history_turns: MAX_HISTORY_TURNS,
            max_turn_chars: MAX_TURN_CHARS,
        }
    }
}

struct CallLogContext<'a> {
    stage: &'static str,
    turn: usize,
    messages: &'a [Message],
}

pub(super) fn report_progress(
    on_progress: Option<&AgentProgressCallback>,
    stage: &str,
    turn: usize,
) {
    if let Some(cb) = on_progress {
        cb(AgentAnalysisProgress {
            stage: stage.to_owned(),
            turn,
        });
    }
}

fn format_timeout(timeout: Duration) -> String {
    if timeout.subsec_nanos() == 0 {
        format!("{}s", timeout.as_secs())
    } else {
        format!("{}ms", timeout.as_millis())
    }
}

fn is_slow_call(elapsed: Duration, timeout: Duration) -> bool {
    timeout >= Duration::from_secs(2) && elapsed.saturating_mul(2) >= timeout
}

fn is_auth_error(err: &rig_core::error::ProviderError) -> bool {
    let report = err.report();
    matches!(report.http_status, Some(401 | 403))
}

fn is_model_not_found_error(err: &rig_core::error::ProviderError) -> bool {
    let report = err.report();
    if report.http_status == Some(404) {
        return true;
    }
    if let Some(code) = report.code.as_deref() {
        let lower = code.to_ascii_lowercase();
        if lower == "model_not_found" || lower == "not_found" {
            return true;
        }
    }
    let lower_msg = report.message.to_ascii_lowercase();
    lower_msg.contains("model_not_found")
        || (lower_msg.contains("model") && lower_msg.contains("not found"))
        || lower_msg.contains("does not exist")
}

fn estimate_prompt_bytes(messages: &[Message]) -> usize {
    SYSTEM_PREAMBLE.len() + serde_json::to_string(messages).map_or(0, |s| s.len())
}

/// Role 1 port: analyzes customer refund conversations using read-only tools.
#[async_trait]
pub trait RefundAgent: Send + Sync {
    async fn analyze(&self, input: AgentAnalysisInput) -> Result<AgentAnalysisOutput, AgentError>;

    /// Runs analysis while emitting optional progress checkpoints for long-running callers.
    async fn analyze_with_progress(
        &self,
        input: AgentAnalysisInput,
        on_progress: Option<AgentProgressCallback>,
    ) -> Result<AgentAnalysisOutput, AgentError> {
        report_progress(on_progress.as_ref(), "analyze", 0);
        self.analyze(input).await
    }

    /// Runs analysis constrained by an optional shared wall-clock deadline.
    async fn analyze_with_deadline(
        &self,
        input: AgentAnalysisInput,
        on_progress: Option<AgentProgressCallback>,
        deadline: Option<Instant>,
    ) -> Result<AgentAnalysisOutput, AgentError> {
        let _ = deadline;
        self.analyze_with_progress(input, on_progress).await
    }
}

/// Production `rig-core` agent backed by `OpenAI`, Gemini, or Sidrune AI completion models.
pub struct RigRefundAgent {
    model: DynModel<Completion>,
    meta: ModelMetadata,
    orders: Arc<dyn OrderRepository>,
    cases: Arc<dyn RefundCaseRepository>,
    audit_logs: Arc<dyn AuditLogRepository>,
    policy: RefundPolicyConfig,
}

impl RigRefundAgent {
    fn with_model(
        model: DynModel<Completion>,
        meta: ModelMetadata,
        orders: Arc<dyn OrderRepository>,
        cases: Arc<dyn RefundCaseRepository>,
        audit_logs: Arc<dyn AuditLogRepository>,
        policy: RefundPolicyConfig,
    ) -> Self {
        Self {
            model,
            meta,
            orders,
            cases,
            audit_logs,
            policy,
        }
    }

    /// Overrides the per-call timeout enforced on upstream LLM completion requests.
    #[must_use]
    pub fn with_call_timeout(mut self, timeout: Duration) -> Self {
        self.meta.call_timeout = timeout.max(Duration::from_millis(1));
        self
    }

    /// Sets an optional output token cap forwarded on upstream LLM completion requests.
    #[must_use]
    pub fn with_max_tokens(mut self, max_tokens: Option<u64>) -> Self {
        self.meta.max_tokens = max_tokens;
        self
    }

    /// Overrides the maximum historical turns and per-turn character cap forwarded in prompts.
    #[must_use]
    pub fn with_context_limits(mut self, max_history_turns: usize, max_turn_chars: usize) -> Self {
        self.meta.max_history_turns = max_history_turns.max(1);
        self.meta.max_turn_chars = max_turn_chars.max(1);
        self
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
        Self::with_model(
            model,
            ModelMetadata::new("openai", model_name),
            orders,
            cases,
            audit_logs,
            policy,
        )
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
        Self::with_model(
            model,
            ModelMetadata::new("gemini", model_name),
            orders,
            cases,
            audit_logs,
            policy,
        )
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
        Self::with_model(
            model,
            ModelMetadata::new("sidrune", model_name),
            orders,
            cases,
            audit_logs,
            policy,
        )
    }
}

#[async_trait]
impl RefundAgent for RigRefundAgent {
    async fn analyze(&self, input: AgentAnalysisInput) -> Result<AgentAnalysisOutput, AgentError> {
        self.analyze_with_progress(input, None).await
    }

    #[tracing::instrument(skip_all, fields(trace_id = %input.trace_id, customer_line_id = %input.customer_line_id))]
    async fn analyze_with_progress(
        &self,
        input: AgentAnalysisInput,
        on_progress: Option<AgentProgressCallback>,
    ) -> Result<AgentAnalysisOutput, AgentError> {
        self.analyze_with_deadline(input, on_progress, None).await
    }

    #[tracing::instrument(skip_all, fields(trace_id = %input.trace_id, customer_line_id = %input.customer_line_id))]
    async fn analyze_with_deadline(
        &self,
        input: AgentAnalysisInput,
        on_progress: Option<AgentProgressCallback>,
        deadline: Option<Instant>,
    ) -> Result<AgentAnalysisOutput, AgentError> {
        let audit_ctx = AnalysisAuditContext {
            audit_logs: &self.audit_logs,
            input: &input,
            actor_id: RIG_ACTOR_ID,
        };
        let history_flagged = match check_injection_disposition(
            audit_ctx,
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
        let decision_tool = SubmitRefundDecisionTool::new(Arc::clone(&trace));

        let mut messages: Vec<Message> = build_native_conversation_messages(
            &input.history,
            &input.latest_message,
            self.meta.max_history_turns,
            self.meta.max_turn_chars,
        );
        let own_deadline = Instant::now() + self.total_analysis_budget();
        let effective_deadline = deadline.map_or(own_deadline, |d| d.min(own_deadline));

        let (raw_decision, llm_usage) = self
            .run_tool_loop(
                &lookup_tool,
                &policy_tool,
                &decision_tool,
                &mut messages,
                on_progress.as_ref(),
                effective_deadline,
            )
            .await?;
        let mut decision = sanitize_agent_decision(raw_decision);
        if let RefundIntentDecision::ReadyForEvaluation { ref order_no, .. } = decision {
            let owned = self
                .orders
                .find_by_order_no_for_customer(order_no, &input.customer_line_id)
                .await
                .map_err(AgentError::Domain)?;
            if owned.is_none() {
                warn!(
                    customer_line_id = %input.customer_line_id,
                    order_no = %order_no,
                    "downgrading ReadyForEvaluation with unowned or unknown order_no to NeedClarification"
                );
                decision = sanitize_agent_decision(RefundIntentDecision::NeedClarification {
                    missing_fields: vec!["order_no".to_owned()],
                    reply_text: format!(
                        "查無屬於您帳號的訂單編號「{order_no}」，請確認訂單編號是否正確，或直接回覆「查詢現有訂單」。"
                    ),
                });
            }
        }

        Ok(finalize_analysis(
            audit_ctx,
            decision,
            &trace,
            history_flagged,
            llm_usage.as_ref(),
        )
        .await)
    }
}

impl RigRefundAgent {
    fn total_analysis_budget(&self) -> Duration {
        self.meta
            .call_timeout
            .saturating_mul(3)
            .min(Duration::from_secs(MAX_TOTAL_ANALYSIS_BUDGET_SECS))
    }
    fn classify_provider_error(
        &self,
        err: &rig_core::error::ProviderError,
        log_ctx: &CallLogContext<'_>,
        elapsed_ms: u64,
    ) -> (&'static str, AgentError) {
        let message_count = log_ctx.messages.len();
        let prompt_bytes = estimate_prompt_bytes(log_ctx.messages);
        if is_auth_error(err) {
            error!(
                provider = self.meta.provider,
                model = %self.meta.model_name,
                stage = log_ctx.stage,
                turn = log_ctx.turn,
                elapsed_ms,
                error = %err,
                "LLM provider rejected credentials or authorization (HTTP 401/403)"
            );
            metrics::counter!(
                "llm_provider_auth_errors_total",
                "provider" => self.meta.provider,
                "model" => self.meta.model_name.clone()
            )
            .increment(1);
            return (
                "auth_error",
                AgentError::Authentication {
                    provider: self.meta.provider,
                    detail: format!("{} failed: {err}", log_ctx.stage),
                },
            );
        }

        if is_model_not_found_error(err) {
            error!(
                provider = self.meta.provider,
                model = %self.meta.model_name,
                stage = log_ctx.stage,
                turn = log_ctx.turn,
                message_count,
                prompt_bytes,
                elapsed_ms,
                error = %err,
                "LLM model not found or deprecated (HTTP 404); update model configuration"
            );
            metrics::counter!(
                "llm_model_not_found_total",
                "provider" => self.meta.provider,
                "model" => self.meta.model_name.clone()
            )
            .increment(1);
            return (
                "model_not_found",
                AgentError::ModelNotFound {
                    provider: self.meta.provider,
                    model: self.meta.model_name.clone(),
                    detail: format!("{} failed: {err}", log_ctx.stage),
                },
            );
        }

        warn!(
            provider = self.meta.provider,
            model = %self.meta.model_name,
            stage = log_ctx.stage,
            turn = log_ctx.turn,
            message_count,
            prompt_bytes,
            elapsed_ms,
            error = %err,
            "LLM provider call failed"
        );
        (
            "error",
            AgentError::Provider(format!("{} failed: {err}", log_ctx.stage)),
        )
    }

    fn remaining_call_timeout(
        &self,
        deadline: Option<Instant>,
        stage: &'static str,
    ) -> Result<Duration, AgentError> {
        let Some(dl) = deadline else {
            return Ok(self.meta.call_timeout);
        };
        let remaining = dl.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(AgentError::Provider(format!(
                "{stage} skipped: analysis deadline budget exhausted"
            )));
        }
        Ok(self.meta.call_timeout.min(remaining))
    }

    async fn call_model_with_timeout(
        &self,
        request: CompletionRequest,
        log_ctx: CallLogContext<'_>,
        deadline: Option<Instant>,
    ) -> Result<rig_core::completion::CompletionResponse, AgentError> {
        let effective_timeout = self.remaining_call_timeout(deadline, log_ctx.stage)?;
        let started = Instant::now();
        let outcome = tokio::time::timeout(effective_timeout, self.model.call(request)).await;
        let elapsed = started.elapsed();
        let duration_secs = elapsed.as_secs_f64();
        let elapsed_ms = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX);
        let (label, result) = match outcome {
            Ok(Ok(resp)) => {
                record_call_usage_metrics(
                    self.meta.provider,
                    &self.meta.model_name,
                    log_ctx.stage,
                    &resp.usage,
                );
                info!(
                    provider = self.meta.provider,
                    model = %self.meta.model_name,
                    stage = log_ctx.stage,
                    turn = log_ctx.turn,
                    elapsed_ms,
                    usage_reported = has_token_counts(&resp.usage),
                    input_tokens = resp.usage.input_tokens,
                    output_tokens = resp.usage.output_tokens,
                    cached_input_tokens = resp.usage.cached_input_tokens,
                    total_tokens = effective_total_tokens(&resp.usage),
                    "LLM provider call succeeded"
                );
                if is_slow_call(elapsed, effective_timeout) {
                    warn!(
                        provider = self.meta.provider,
                        model = %self.meta.model_name,
                        stage = log_ctx.stage,
                        turn = log_ctx.turn,
                        elapsed_ms,
                        timeout_secs = effective_timeout.as_secs_f64(),
                        "LLM provider call succeeded slowly (>=50% of timeout budget)"
                    );
                    metrics::counter!(
                        "llm_slow_calls_total",
                        "provider" => self.meta.provider,
                        "stage" => log_ctx.stage.to_owned()
                    )
                    .increment(1);
                }
                ("ok", Ok(resp))
            }
            Ok(Err(err)) => {
                let (label, mapped) = self.classify_provider_error(&err, &log_ctx, elapsed_ms);
                (label, Err(mapped))
            }
            Err(_) => {
                let timeout_display = format_timeout(effective_timeout);
                let message_count = log_ctx.messages.len();
                let prompt_bytes = estimate_prompt_bytes(log_ctx.messages);
                warn!(
                    provider = self.meta.provider,
                    model = %self.meta.model_name,
                    stage = log_ctx.stage,
                    turn = log_ctx.turn,
                    message_count,
                    prompt_bytes,
                    timeout_secs = effective_timeout.as_secs_f64(),
                    elapsed_ms,
                    "LLM provider call timed out"
                );
                (
                    "timeout",
                    Err(AgentError::Provider(format!(
                        "{} timed out after {timeout_display}",
                        log_ctx.stage
                    ))),
                )
            }
        };
        metrics::counter!("llm_calls_total", "stage" => log_ctx.stage.to_owned(), "outcome" => label)
            .increment(1);
        metrics::counter!(
            "llm_provider_calls_total",
            "provider" => self.meta.provider,
            "stage" => log_ctx.stage.to_owned(),
            "outcome" => label
        )
        .increment(1);
        metrics::histogram!(
            "llm_call_duration_seconds",
            "stage" => log_ctx.stage.to_owned(),
            "outcome" => label
        )
        .record(duration_secs);
        result
    }

    async fn finalize_structured_decision(
        &self,
        messages: &[Message],
        schema: schemars::Schema,
        turn: usize,
        deadline: Instant,
        on_progress: Option<&AgentProgressCallback>,
        usage: &mut LlmUsageAccumulator,
    ) -> Result<RefundIntentDecision, AgentError> {
        let (earlier, prompt) = build_finalization_messages(messages, FINALIZE_INSTRUCTION);
        let finalize_request = CompletionRequest::new(prompt)
            .preamble(finalization_preamble())
            .messages(earlier)
            .output_schema(schema)
            .max_tokens(self.meta.max_tokens)
            .temperature(0.0);

        report_progress(on_progress, "rig structured finalization", turn);
        let finalize_response = self
            .call_model_with_timeout(
                finalize_request,
                CallLogContext {
                    stage: "rig structured finalization",
                    turn,
                    messages,
                },
                Some(deadline),
            )
            .await?;
        usage.record(&finalize_response.usage);
        Ok(parse_decision_or_clarify(&finalize_response.text()))
    }

    async fn handle_tool_loop_exhaustion(
        &self,
        messages: &[Message],
        schema: schemars::Schema,
        deadline: Instant,
        on_progress: Option<&AgentProgressCallback>,
        usage: &mut LlmUsageAccumulator,
    ) -> RefundIntentDecision {
        if deadline > Instant::now() {
            match self
                .finalize_structured_decision(
                    messages,
                    schema,
                    MAX_TOOL_TURNS,
                    deadline,
                    on_progress,
                    usage,
                )
                .await
            {
                Ok(decision) => return decision,
                Err(err) => {
                    warn!(
                        provider = self.meta.provider,
                        model = %self.meta.model_name,
                        error = %err,
                        "tool-loop exhaustion finalization failed"
                    );
                }
            }
        }

        warn!(
            provider = self.meta.provider,
            model = %self.meta.model_name,
            max_turns = MAX_TOOL_TURNS,
            "LLM tool loop exhausted without final decision"
        );
        metrics::counter!(
            "llm_tool_loop_exhausted_total",
            "provider" => self.meta.provider
        )
        .increment(1);
        RefundIntentDecision::NeedClarification {
            missing_fields: vec!["order_no".to_owned(), "reason".to_owned()],
            reply_text: "請提供您的訂單編號與退款原因，我們將盡快為您協助處理。".to_owned(),
        }
    }

    async fn run_tool_loop(
        &self,
        lookup_tool: &LookupOrderTool,
        policy_tool: &CheckRefundPolicyTool,
        decision_tool: &SubmitRefundDecisionTool,
        messages: &mut Vec<Message>,
        on_progress: Option<&AgentProgressCallback>,
        deadline: Instant,
    ) -> Result<(RefundIntentDecision, Option<LlmUsageSummary>), AgentError> {
        let tool_defs = vec![
            Arc::new(tool_definition(lookup_tool)),
            Arc::new(tool_definition(policy_tool)),
            Arc::new(tool_definition(decision_tool)),
        ];
        let schema = schemars::schema_for!(RefundIntentEnvelope);
        let mut usage = LlmUsageAccumulator::new(self.meta.provider, self.meta.model_name.clone());

        for turn in 0..MAX_TOOL_TURNS {
            let (last, earlier) = messages
                .split_last()
                .ok_or_else(|| AgentError::InvalidOutput("empty conversation".to_owned()))?;
            let request = CompletionRequest::new(last.clone())
                .preamble(SYSTEM_PREAMBLE)
                .messages(earlier.to_vec())
                .tools(tool_defs.clone())
                .max_tokens(self.meta.max_tokens)
                .temperature(0.0);

            report_progress(on_progress, "rig model call", turn);
            let response = self
                .call_model_with_timeout(
                    request,
                    CallLogContext {
                        stage: "rig model call",
                        turn,
                        messages,
                    },
                    Some(deadline),
                )
                .await?;
            usage.record(&response.usage);

            let calls: Vec<ToolCall> = response.tool_calls().cloned().collect();
            if let Some(assistant_msg) = response.message() {
                messages.push(assistant_msg);
            }

            if calls.is_empty() {
                if let Some(decision) = try_parse_decision(&response.text()) {
                    return Ok((decision, usage.finish()));
                }
                let decision = self
                    .finalize_structured_decision(
                        messages,
                        schema,
                        turn,
                        deadline,
                        on_progress,
                        &mut usage,
                    )
                    .await?;
                return Ok((decision, usage.finish()));
            }

            report_progress(on_progress, "tool execution", turn);
            let (tool_results, submitted) =
                execute_turn_tool_calls(lookup_tool, policy_tool, decision_tool, &calls).await?;
            if let Some(decision) = submitted {
                return Ok((decision, usage.finish()));
            }
            messages.push(Message::User {
                content: tool_results,
            });
        }

        let decision = self
            .handle_tool_loop_exhaustion(messages, schema, deadline, on_progress, &mut usage)
            .await;
        Ok((decision, usage.finish()))
    }
}

async fn execute_turn_tool_calls(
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
            read_calls.push(call.clone());
        }
    }

    let mut results = execute_read_only_calls(lookup_tool, policy_tool, &read_calls).await?;
    let mut accepted = None;

    if !read_calls.is_empty() && !decision_calls.is_empty() {
        for call in decision_calls {
            results.push(UserContent::tool_result(
                call.id.clone(),
                call.function.name.clone(),
                vec![ToolResultContent::json(serde_json::json!({
                    "error": "cannot call submit_refund_decision in the same turn as read-only tools; review the tool results first and submit your decision on the next turn"
                }))],
            ));
        }
        return Ok((results, None));
    }

    if decision_calls.len() > 1 {
        for call in decision_calls {
            results.push(UserContent::tool_result(
                call.id.clone(),
                call.function.name.clone(),
                vec![ToolResultContent::json(serde_json::json!({
                    "error": "submit_refund_decision must be called only once per turn"
                }))],
            ));
        }
        return Ok((results, None));
    }

    if let Some(call) = decision_calls.first() {
        match decision_tool.parse_checked(call.function.arguments_value()) {
            Ok(decision) => {
                accepted = Some(decision);
                results.push(UserContent::tool_result(
                    call.id.clone(),
                    call.function.name.clone(),
                    vec![ToolResultContent::json(
                        serde_json::json!({ "accepted": true }),
                    )],
                ));
            }
            Err(err_msg) => {
                results.push(UserContent::tool_result(
                    call.id.clone(),
                    call.function.name.clone(),
                    vec![ToolResultContent::json(
                        serde_json::json!({ "error": err_msg }),
                    )],
                ));
            }
        }
    }
    Ok((results, accepted))
}

async fn execute_read_only_calls(
    lookup_tool: &LookupOrderTool,
    policy_tool: &CheckRefundPolicyTool,
    calls: &[ToolCall],
) -> Result<Vec<UserContent>, AgentError> {
    let futures = calls.iter().map(|call| async move {
        let name = call.function.name.as_str();
        let args_val = call.function.arguments_value();
        let payload = match name {
            LookupOrderTool::NAME => lookup_tool.execute_checked(args_val).await?,
            CheckRefundPolicyTool::NAME => policy_tool.execute_checked(args_val).await?,
            unknown => {
                serde_json::json!({ "error": format!("tool '{unknown}' is not permitted") })
            }
        };

        Ok::<UserContent, AgentError>(UserContent::tool_result(
            call.id.clone(),
            call.function.name.clone(),
            vec![ToolResultContent::json(payload)],
        ))
    });

    futures::future::try_join_all(futures).await
}

fn parse_decision_slice(slice: &str) -> Option<RefundIntentDecision> {
    if let Ok(env) = serde_json::from_str::<RefundIntentEnvelope>(slice) {
        return Some(env.decision);
    }
    serde_json::from_str::<RefundIntentDecision>(slice).ok()
}

fn try_parse_decision(raw_text: &str) -> Option<RefundIntentDecision> {
    let trimmed = raw_text.trim();
    if let Some(parsed) = parse_decision_slice(trimmed) {
        return Some(parsed);
    }
    // Scan balanced JSON objects so prose containing unrelated braces does not defeat extraction.
    let bytes = trimmed.as_bytes();
    let mut start = 0usize;
    while let Some(rel) = trimmed[start..].find('{') {
        let obj_start = start + rel;
        let mut depth = 0usize;
        let mut in_string = false;
        let mut escape = false;
        for (idx, &b) in bytes[obj_start..].iter().enumerate() {
            if in_string {
                if escape {
                    escape = false;
                } else if b == b'\\' {
                    escape = true;
                } else if b == b'"' {
                    in_string = false;
                }
                continue;
            }
            match b {
                b'"' => in_string = true,
                b'{' => depth += 1,
                b'}' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        let candidate = &trimmed[obj_start..=obj_start + idx];
                        if let Some(parsed) = parse_decision_slice(candidate) {
                            return Some(parsed);
                        }
                        break;
                    }
                }
                _ => {}
            }
        }
        start = obj_start + 1;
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

fn apply_rig_tuning(agent: RigRefundAgent, config: &AppConfig) -> RigRefundAgent {
    agent
        .with_call_timeout(Duration::from_secs(config.llm_call_timeout_secs))
        .with_max_tokens(config.llm_max_tokens)
        .with_context_limits(config.llm_max_history_turns, config.llm_max_turn_chars)
}

fn build_provider_agent(
    provider: LlmProviderKind,
    config: &AppConfig,
    orders: Arc<dyn OrderRepository>,
    cases: Arc<dyn RefundCaseRepository>,
    audit_logs: Arc<dyn AuditLogRepository>,
    policy: RefundPolicyConfig,
) -> Result<Arc<dyn RefundAgent>, AgentError> {
    if config.app_env == infrastructure::AppEnvironment::Production
        && provider == LlmProviderKind::Mock
    {
        return Err(AgentError::Configuration(
            "mock LLM provider is forbidden in production".to_owned(),
        ));
    }
    match provider {
        LlmProviderKind::Mock => Ok(Arc::new(MockRefundAgent::new(
            orders, cases, audit_logs, policy,
        ))),
        LlmProviderKind::OpenAi => {
            let api_key = require_api_key(config.openai_api_key.as_ref(), "OPENAI_API_KEY")?;
            let agent = RigRefundAgent::from_openai(
                api_key,
                &config.openai_model,
                orders,
                cases,
                audit_logs,
                policy,
            );
            Ok(Arc::new(apply_rig_tuning(agent, config)))
        }
        LlmProviderKind::Gemini => {
            let api_key = require_api_key(config.gemini_api_key.as_ref(), "GEMINI_API_KEY")?;
            let agent = RigRefundAgent::from_gemini(
                api_key,
                &config.gemini_model,
                orders,
                cases,
                audit_logs,
                policy,
            );
            Ok(Arc::new(apply_rig_tuning(agent, config)))
        }
        LlmProviderKind::Sidrune => {
            let api_key = require_api_key(config.sidrune_api_key.as_ref(), "SIDRUNE_API_KEY")?;
            let agent = RigRefundAgent::from_sidrune(
                api_key,
                &config.sidrune_base_url,
                &config.sidrune_model,
                orders,
                cases,
                audit_logs,
                policy,
            );
            Ok(Arc::new(apply_rig_tuning(agent, config)))
        }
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
    let primary = build_provider_agent(
        config.llm_provider,
        config,
        Arc::clone(&orders),
        Arc::clone(&cases),
        Arc::clone(&audit_logs),
        policy.clone(),
    )?;

    let Some(fallback_kind) = config.llm_fallback_provider else {
        return Ok(primary);
    };
    if fallback_kind == config.llm_provider {
        return Err(AgentError::Configuration(
            "LLM_FALLBACK_PROVIDER must differ from LLM_PROVIDER".to_owned(),
        ));
    }
    let fallback = build_provider_agent(fallback_kind, config, orders, cases, audit_logs, policy)?;
    Ok(Arc::new(FallbackRefundAgent::new(
        primary,
        fallback,
        config.llm_provider.as_str(),
        fallback_kind.as_str(),
    )))
}

fn require_api_key<'a>(
    key: Option<&'a SecretString>,
    env_name: &str,
) -> Result<&'a SecretString, AgentError> {
    key.ok_or_else(|| AgentError::Configuration(format!("missing {env_name}")))
}
