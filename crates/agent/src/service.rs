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
use infrastructure::{AppConfig, DEFAULT_LLM_CALL_TIMEOUT_SECS, LlmProviderKind};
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
use tracing::{error, warn};

use crate::{
    error::AgentError,
    guardrails::{
        MAX_HISTORY_TURNS, MAX_TURN_CHARS, SYSTEM_PREAMBLE, detect_prompt_injection,
        sanitize_agent_decision, wrap_untrusted_customer_prompt_with_limits,
    },
    intent::{
        AgentAnalysisInput, AgentAnalysisOutput, AgentAnalysisProgress, AgentProgressCallback,
        RefundIntentDecision, ToolCallAuditRecord, TurnRole,
    },
    tools::{CheckRefundPolicyTool, LookupOrderTool, ToolTraceRecorder, new_tool_trace_recorder},
};

pub use crate::mock_agent::MockRefundAgent;

const MAX_TOOL_TURNS: usize = 4;
const RIG_ACTOR_ID: &str = "rig-refund-agent";
const DEFAULT_FAILOVER_BREAKER_THRESHOLD: u32 = 3;
const DEFAULT_FAILOVER_BREAKER_COOLDOWN: Duration = Duration::from_secs(60);
const DEFAULT_MODEL_NOT_FOUND_COOLDOWN: Duration = Duration::from_secs(300);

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

fn report_progress(on_progress: Option<&AgentProgressCallback>, stage: &str, turn: usize) {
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

        let wrapped_prompt = wrap_untrusted_customer_prompt_with_limits(
            &input.history,
            &input.latest_message,
            self.meta.max_history_turns,
            self.meta.max_turn_chars,
        );
        let mut messages: Vec<Message> = vec![Message::user(wrapped_prompt)];

        let decision = sanitize_agent_decision(
            self.run_tool_loop(
                &lookup_tool,
                &policy_tool,
                &mut messages,
                on_progress.as_ref(),
            )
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
    fn classify_provider_error(
        &self,
        err: &rig_core::error::ProviderError,
        log_ctx: &CallLogContext<'_>,
        elapsed_ms: u64,
    ) -> (&'static str, AgentError) {
        let message_count = log_ctx.messages.len();
        let prompt_bytes = estimate_prompt_bytes(log_ctx.messages);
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

    async fn call_model_with_timeout(
        &self,
        request: CompletionRequest,
        log_ctx: CallLogContext<'_>,
    ) -> Result<rig_core::completion::CompletionResponse, AgentError> {
        let started = Instant::now();
        let outcome = tokio::time::timeout(self.meta.call_timeout, self.model.call(request)).await;
        let elapsed = started.elapsed();
        let duration_secs = elapsed.as_secs_f64();
        let elapsed_ms = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX);
        let (label, result) = match outcome {
            Ok(Ok(resp)) => {
                if is_slow_call(elapsed, self.meta.call_timeout) {
                    warn!(
                        provider = self.meta.provider,
                        model = %self.meta.model_name,
                        stage = log_ctx.stage,
                        turn = log_ctx.turn,
                        elapsed_ms,
                        timeout_secs = self.meta.call_timeout.as_secs_f64(),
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
                let timeout_display = format_timeout(self.meta.call_timeout);
                let message_count = log_ctx.messages.len();
                let prompt_bytes = estimate_prompt_bytes(log_ctx.messages);
                warn!(
                    provider = self.meta.provider,
                    model = %self.meta.model_name,
                    stage = log_ctx.stage,
                    turn = log_ctx.turn,
                    message_count,
                    prompt_bytes,
                    timeout_secs = self.meta.call_timeout.as_secs_f64(),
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

    async fn run_tool_loop(
        &self,
        lookup_tool: &LookupOrderTool,
        policy_tool: &CheckRefundPolicyTool,
        messages: &mut Vec<Message>,
        on_progress: Option<&AgentProgressCallback>,
    ) -> Result<RefundIntentDecision, AgentError> {
        let tool_defs = vec![
            Arc::new(tool_definition(lookup_tool)),
            Arc::new(tool_definition(policy_tool)),
        ];
        let schema = schemars::schema_for!(RefundIntentDecision);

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
                )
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
                    )
                    .await?;

                return Ok(parse_decision_or_clarify(&finalize_response.text()));
            }

            report_progress(on_progress, "tool execution", turn);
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
    let futures = calls.iter().map(|call| async move {
        let mut ctx = ToolContext::default();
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

        Ok::<UserContent, AgentError>(UserContent::tool_result(
            call.id.clone(),
            call.function.name.clone(),
            vec![ToolResultContent::json(payload)],
        ))
    });

    futures::future::try_join_all(futures).await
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

#[derive(Debug, Default)]
struct CircuitBreakerState {
    consecutive_failures: u32,
    open_until: Option<Instant>,
}

/// Composite `RefundAgent` that fails over to a secondary provider on transient
/// [`AgentError::Provider`] failures (timeouts, 5xx, rate limits) with a cooldown circuit breaker.
pub struct FallbackRefundAgent {
    primary: Arc<dyn RefundAgent>,
    fallback: Arc<dyn RefundAgent>,
    primary_name: &'static str,
    fallback_name: &'static str,
    breaker_threshold: u32,
    breaker_cooldown: Duration,
    model_not_found_cooldown: Duration,
    breaker: std::sync::Mutex<CircuitBreakerState>,
}

impl FallbackRefundAgent {
    /// Constructs a failover agent pairing a primary and fallback provider.
    pub fn new(
        primary: Arc<dyn RefundAgent>,
        fallback: Arc<dyn RefundAgent>,
        primary_name: &'static str,
        fallback_name: &'static str,
    ) -> Self {
        Self {
            primary,
            fallback,
            primary_name,
            fallback_name,
            breaker_threshold: DEFAULT_FAILOVER_BREAKER_THRESHOLD,
            breaker_cooldown: DEFAULT_FAILOVER_BREAKER_COOLDOWN,
            model_not_found_cooldown: DEFAULT_MODEL_NOT_FOUND_COOLDOWN,
            breaker: std::sync::Mutex::new(CircuitBreakerState::default()),
        }
    }

    /// Overrides the consecutive provider-failure threshold and bypass cooldown duration.
    #[must_use]
    pub fn with_circuit_breaker(mut self, failure_threshold: u32, cooldown: Duration) -> Self {
        self.breaker_threshold = failure_threshold.max(1);
        self.breaker_cooldown = cooldown;
        self.model_not_found_cooldown = cooldown;
        self
    }

    fn is_circuit_open(&self) -> bool {
        self.breaker
            .lock()
            .ok()
            .and_then(|guard| guard.open_until)
            .is_some_and(|until| Instant::now() < until)
    }

    fn record_primary_success(&self) {
        if let Ok(mut guard) = self.breaker.lock() {
            guard.consecutive_failures = 0;
            guard.open_until = None;
        }
    }

    fn record_primary_provider_failure(&self) -> bool {
        let Ok(mut guard) = self.breaker.lock() else {
            return false;
        };
        guard.consecutive_failures = guard.consecutive_failures.saturating_add(1);
        if guard.consecutive_failures >= self.breaker_threshold {
            guard.open_until = Some(Instant::now() + self.breaker_cooldown);
            true
        } else {
            false
        }
    }

    fn trip_circuit_immediately(&self, cooldown: Duration) {
        if let Ok(mut guard) = self.breaker.lock() {
            guard.consecutive_failures = self.breaker_threshold;
            guard.open_until = Some(Instant::now() + cooldown);
        }
    }

    async fn failover_to_fallback(
        &self,
        input: AgentAnalysisInput,
        on_progress: Option<AgentProgressCallback>,
        progress_stage: &str,
    ) -> Result<AgentAnalysisOutput, AgentError> {
        metrics::counter!(
            "llm_provider_failover_total",
            "primary" => self.primary_name,
            "fallback" => self.fallback_name
        )
        .increment(1);
        report_progress(on_progress.as_ref(), progress_stage, 0);
        self.fallback
            .analyze_with_progress(input, on_progress)
            .await
    }
}

#[async_trait]
impl RefundAgent for FallbackRefundAgent {
    async fn analyze(&self, input: AgentAnalysisInput) -> Result<AgentAnalysisOutput, AgentError> {
        self.analyze_with_progress(input, None).await
    }

    async fn analyze_with_progress(
        &self,
        input: AgentAnalysisInput,
        on_progress: Option<AgentProgressCallback>,
    ) -> Result<AgentAnalysisOutput, AgentError> {
        if self.is_circuit_open() {
            warn!(
                primary = self.primary_name,
                fallback = self.fallback_name,
                "primary LLM circuit breaker is open; routing directly to fallback provider"
            );
            metrics::counter!(
                "llm_provider_circuit_bypass_total",
                "primary" => self.primary_name,
                "fallback" => self.fallback_name
            )
            .increment(1);
            report_progress(on_progress.as_ref(), "fallback provider (circuit open)", 0);
            return self
                .fallback
                .analyze_with_progress(input, on_progress)
                .await;
        }

        match self
            .primary
            .analyze_with_progress(input.clone(), on_progress.clone())
            .await
        {
            Ok(output) => {
                self.record_primary_success();
                Ok(output)
            }
            Err(err @ AgentError::ModelNotFound { .. }) => {
                let cooldown = self.model_not_found_cooldown;
                self.trip_circuit_immediately(cooldown);
                error!(
                    primary = self.primary_name,
                    fallback = self.fallback_name,
                    cooldown_secs = cooldown.as_secs_f64(),
                    error = %err,
                    "primary LLM model not found (404); tripping circuit breaker immediately and failing over"
                );
                metrics::counter!(
                    "llm_provider_circuit_opened_total",
                    "primary" => self.primary_name
                )
                .increment(1);
                self.failover_to_fallback(input, on_progress, "fallback provider (model not found)")
                    .await
            }
            Err(AgentError::Provider(err_msg)) => {
                if self.record_primary_provider_failure() {
                    warn!(
                        primary = self.primary_name,
                        fallback = self.fallback_name,
                        cooldown_secs = self.breaker_cooldown.as_secs_f64(),
                        "primary LLM circuit breaker opened"
                    );
                    metrics::counter!(
                        "llm_provider_circuit_opened_total",
                        "primary" => self.primary_name
                    )
                    .increment(1);
                }
                warn!(
                    primary = self.primary_name,
                    fallback = self.fallback_name,
                    error = %err_msg,
                    "primary LLM provider failed; failing over to fallback provider"
                );
                self.failover_to_fallback(input, on_progress, "fallback provider")
                    .await
            }
            Err(other) => Err(other),
        }
    }
}

fn build_provider_agent(
    provider: LlmProviderKind,
    config: &AppConfig,
    orders: Arc<dyn OrderRepository>,
    cases: Arc<dyn RefundCaseRepository>,
    audit_logs: Arc<dyn AuditLogRepository>,
    policy: RefundPolicyConfig,
) -> Result<Arc<dyn RefundAgent>, AgentError> {
    let call_timeout = Duration::from_secs(config.llm_call_timeout_secs);
    match provider {
        LlmProviderKind::Mock => Ok(Arc::new(MockRefundAgent::new(
            orders, cases, audit_logs, policy,
        ))),
        LlmProviderKind::OpenAi => {
            let api_key = require_api_key(config.openai_api_key.as_ref(), "OPENAI_API_KEY")?;
            Ok(Arc::new(
                RigRefundAgent::from_openai(
                    api_key,
                    &config.openai_model,
                    orders,
                    cases,
                    audit_logs,
                    policy,
                )
                .with_call_timeout(call_timeout)
                .with_max_tokens(config.llm_max_tokens)
                .with_context_limits(config.llm_max_history_turns, config.llm_max_turn_chars),
            ))
        }
        LlmProviderKind::Gemini => {
            let api_key = require_api_key(config.gemini_api_key.as_ref(), "GEMINI_API_KEY")?;
            Ok(Arc::new(
                RigRefundAgent::from_gemini(
                    api_key,
                    &config.gemini_model,
                    orders,
                    cases,
                    audit_logs,
                    policy,
                )
                .with_call_timeout(call_timeout)
                .with_max_tokens(config.llm_max_tokens)
                .with_context_limits(config.llm_max_history_turns, config.llm_max_turn_chars),
            ))
        }
        LlmProviderKind::Sidrune => {
            let api_key = require_api_key(config.sidrune_api_key.as_ref(), "SIDRUNE_API_KEY")?;
            Ok(Arc::new(
                RigRefundAgent::from_sidrune(
                    api_key,
                    &config.sidrune_base_url,
                    &config.sidrune_model,
                    orders,
                    cases,
                    audit_logs,
                    policy,
                )
                .with_call_timeout(call_timeout)
                .with_max_tokens(config.llm_max_tokens)
                .with_context_limits(config.llm_max_history_turns, config.llm_max_turn_chars),
            ))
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
    use infrastructure::{
        InMemoryAuditLogRepository, InMemoryOrderRepository, InMemoryRefundCaseRepository,
    };
    use rig_core::completion::message::{ToolFunction, ToolName};
    use tokio::net::TcpListener;

    use super::*;

    #[test]
    fn format_timeout_renders_whole_seconds_and_subsecond_millis() {
        assert_eq!(format_timeout(Duration::from_secs(45)), "45s");
        assert_eq!(format_timeout(Duration::from_millis(150)), "150ms");
    }

    #[test]
    fn is_slow_call_flags_latency_above_half_timeout_budget() {
        assert!(!is_slow_call(
            Duration::from_millis(800),
            Duration::from_secs(1)
        ));
        assert!(!is_slow_call(
            Duration::from_secs(22),
            Duration::from_secs(45)
        ));
        assert!(is_slow_call(
            Duration::from_millis(22_500),
            Duration::from_secs(45)
        ));
        assert!(is_slow_call(
            Duration::from_secs(30),
            Duration::from_secs(45)
        ));
    }

    #[tokio::test]
    async fn rig_agent_enforces_configured_call_timeout() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            if let Ok((_stream, _)) = listener.accept().await {
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        });

        let orders = Arc::new(InMemoryOrderRepository::new());
        let cases = Arc::new(InMemoryRefundCaseRepository::new());
        let audit_logs = Arc::new(InMemoryAuditLogRepository::new());
        let agent = RigRefundAgent::from_sidrune(
            &SecretString::from("sk-timeout-test"),
            &format!("http://{addr}/v1"),
            "test-model",
            orders,
            cases,
            audit_logs,
            RefundPolicyConfig::default(),
        )
        .with_call_timeout(Duration::from_millis(150));

        let recorded = Arc::new(std::sync::Mutex::new(Vec::new()));
        let on_progress: AgentProgressCallback = {
            let recorded = Arc::clone(&recorded);
            Arc::new(move |progress| {
                recorded.lock().unwrap().push(progress);
            })
        };

        let err = agent
            .analyze_with_progress(
                AgentAnalysisInput {
                    customer_line_id: "U-1".to_owned(),
                    trace_id: "trace-timeout".to_owned(),
                    workflow_id: Some("wf-timeout".to_owned()),
                    history: Vec::new(),
                    latest_message: "我要退款".to_owned(),
                },
                Some(on_progress),
            )
            .await
            .unwrap_err();

        server_task.abort();
        let events = recorded.lock().unwrap().clone();
        assert_eq!(
            events,
            vec![AgentAnalysisProgress {
                stage: "rig model call".to_owned(),
                turn: 0,
            }]
        );
        match err {
            AgentError::Provider(msg) => {
                assert!(
                    msg.contains("rig model call timed out after 150ms"),
                    "unexpected provider error message: {msg}"
                );
            }
            other => panic!("expected AgentError::Provider timeout, got {other:?}"),
        }
    }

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

    #[tokio::test]
    async fn execute_read_only_calls_runs_multiple_tools_and_preserves_order() {
        let orders = Arc::new(InMemoryOrderRepository::new());
        let cases = Arc::new(InMemoryRefundCaseRepository::new());
        let trace = new_tool_trace_recorder();
        let lookup_tool = LookupOrderTool::new("U-1", orders.clone(), trace.clone());
        let policy_tool =
            CheckRefundPolicyTool::new("U-1", orders, cases, RefundPolicyConfig::default(), trace);

        let calls = vec![
            ToolCall::from_wire(
                "call-lookup",
                ToolFunction::new(
                    ToolName::new(LookupOrderTool::NAME).unwrap(),
                    serde_json::json!({ "order_no": "ORD-MISSING-1" }),
                ),
            ),
            ToolCall::from_wire(
                "call-policy",
                ToolFunction::new(
                    ToolName::new(CheckRefundPolicyTool::NAME).unwrap(),
                    serde_json::json!({ "order_no": "ORD-MISSING-1" }),
                ),
            ),
        ];

        let results = execute_read_only_calls(&lookup_tool, &policy_tool, &calls)
            .await
            .unwrap();
        assert_eq!(results.len(), 2);

        let ids: Vec<_> = results
            .iter()
            .map(|item| match item {
                UserContent::ToolResult(res) => res.call.clone(),
                other => panic!("expected ToolResult, got {other:?}"),
            })
            .collect();
        assert_eq!(ids, vec![calls[0].id.clone(), calls[1].id.clone()]);
    }

    struct StubAgent {
        kind: StubOutcome,
    }

    enum StubOutcome {
        OkReply(&'static str),
        ProviderErr(&'static str),
        ToolErr(&'static str),
    }

    #[async_trait]
    impl RefundAgent for StubAgent {
        async fn analyze(
            &self,
            _input: AgentAnalysisInput,
        ) -> Result<AgentAnalysisOutput, AgentError> {
            match self.kind {
                StubOutcome::OkReply(reply) => Ok(AgentAnalysisOutput {
                    decision: RefundIntentDecision::NeedClarification {
                        missing_fields: vec!["order_no".to_owned()],
                        reply_text: reply.to_owned(),
                    },
                    tool_calls: Vec::new(),
                    injection_flagged: false,
                }),
                StubOutcome::ProviderErr(msg) => Err(AgentError::Provider(msg.to_owned())),
                StubOutcome::ToolErr(msg) => Err(AgentError::ToolExecution(msg.to_owned())),
            }
        }
    }

    fn sample_input() -> AgentAnalysisInput {
        AgentAnalysisInput {
            customer_line_id: "U-1".to_owned(),
            trace_id: "trace-fb".to_owned(),
            workflow_id: Some("wf-fb".to_owned()),
            history: Vec::new(),
            latest_message: "我要退款".to_owned(),
        }
    }

    #[tokio::test]
    async fn fallback_agent_fails_over_on_provider_error_and_preserves_non_provider_errors() {
        let recorded = Arc::new(std::sync::Mutex::new(Vec::new()));
        let on_progress: AgentProgressCallback = {
            let recorded = Arc::clone(&recorded);
            Arc::new(move |progress| {
                recorded.lock().unwrap().push(progress);
            })
        };

        let failover = FallbackRefundAgent::new(
            Arc::new(StubAgent {
                kind: StubOutcome::ProviderErr("upstream timeout"),
            }),
            Arc::new(StubAgent {
                kind: StubOutcome::OkReply("from fallback"),
            }),
            "sidrune",
            "gemini",
        );

        let out = failover
            .analyze_with_progress(sample_input(), Some(on_progress))
            .await
            .unwrap();
        assert_eq!(
            out.decision,
            RefundIntentDecision::NeedClarification {
                missing_fields: vec!["order_no".to_owned()],
                reply_text: "from fallback".to_owned(),
            }
        );
        let events = recorded.lock().unwrap().clone();
        assert!(
            events.iter().any(|e| e.stage == "fallback provider"),
            "expected fallback progress event, got {events:?}"
        );

        let non_provider = FallbackRefundAgent::new(
            Arc::new(StubAgent {
                kind: StubOutcome::ToolErr("bad args"),
            }),
            Arc::new(StubAgent {
                kind: StubOutcome::OkReply("should not run"),
            }),
            "sidrune",
            "gemini",
        );
        assert!(matches!(
            non_provider.analyze(sample_input()).await,
            Err(AgentError::ToolExecution(_))
        ));
    }

    #[tokio::test]
    async fn rig_timeout_fails_over_to_fallback_agent() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            if let Ok((_stream, _)) = listener.accept().await {
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        });

        let orders = Arc::new(InMemoryOrderRepository::new());
        let cases = Arc::new(InMemoryRefundCaseRepository::new());
        let audit_logs = Arc::new(InMemoryAuditLogRepository::new());
        let primary = Arc::new(
            RigRefundAgent::from_sidrune(
                &SecretString::from("sk-timeout-test"),
                &format!("http://{addr}/v1"),
                "test-model",
                orders.clone(),
                cases.clone(),
                audit_logs.clone(),
                RefundPolicyConfig::default(),
            )
            .with_call_timeout(Duration::from_millis(100))
            .with_max_tokens(Some(512)),
        );
        let fallback = Arc::new(MockRefundAgent::new(
            orders,
            cases,
            audit_logs,
            RefundPolicyConfig::default(),
        ));
        let agent = FallbackRefundAgent::new(primary, fallback, "sidrune", "mock");

        let out = agent.analyze(sample_input()).await.unwrap();
        server_task.abort();
        assert!(matches!(
            out.decision,
            RefundIntentDecision::NeedClarification { .. }
        ));
    }

    #[test]
    fn build_refund_agent_supports_fallback_provider_and_rejects_duplicate() {
        let orders = Arc::new(InMemoryOrderRepository::new());
        let cases = Arc::new(InMemoryRefundCaseRepository::new());
        let audit_logs = Arc::new(InMemoryAuditLogRepository::new());
        let mut config = AppConfig::from_lookup(|_| None).unwrap();
        config.llm_provider = LlmProviderKind::Sidrune;
        config.sidrune_api_key = Some(SecretString::from("sk-sidrune"));
        config.llm_max_tokens = Some(1024);

        config.llm_fallback_provider = Some(LlmProviderKind::Gemini);
        config.gemini_api_key = None;
        assert!(matches!(
            build_refund_agent(
                &config,
                orders.clone(),
                cases.clone(),
                audit_logs.clone(),
                RefundPolicyConfig::default(),
            ),
            Err(AgentError::Configuration(_))
        ));

        config.gemini_api_key = Some(SecretString::from("gemini-key"));
        assert!(
            build_refund_agent(
                &config,
                orders.clone(),
                cases.clone(),
                audit_logs.clone(),
                RefundPolicyConfig::default(),
            )
            .is_ok()
        );

        config.llm_fallback_provider = Some(LlmProviderKind::Sidrune);
        assert!(matches!(
            build_refund_agent(
                &config,
                orders,
                cases,
                audit_logs,
                RefundPolicyConfig::default(),
            ),
            Err(AgentError::Configuration(_))
        ));
    }

    #[tokio::test]
    async fn fallback_circuit_breaker_opens_after_threshold_bypasses_primary_and_recovers_after_cooldown()
     {
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct CountingPrimaryAgent {
            calls: Arc<AtomicUsize>,
            failures: usize,
        }

        #[async_trait]
        impl RefundAgent for CountingPrimaryAgent {
            async fn analyze(
                &self,
                _input: AgentAnalysisInput,
            ) -> Result<AgentAnalysisOutput, AgentError> {
                let idx = self.calls.fetch_add(1, Ordering::AcqRel);
                if idx < self.failures {
                    return Err(AgentError::Provider("primary timeout".to_owned()));
                }
                Ok(AgentAnalysisOutput {
                    decision: RefundIntentDecision::NeedClarification {
                        missing_fields: vec!["order_no".to_owned()],
                        reply_text: "from primary".to_owned(),
                    },
                    tool_calls: Vec::new(),
                    injection_flagged: false,
                })
            }
        }

        let primary_calls = Arc::new(AtomicUsize::new(0));
        let recorded = Arc::new(std::sync::Mutex::new(Vec::new()));
        let on_progress: AgentProgressCallback = {
            let recorded = Arc::clone(&recorded);
            Arc::new(move |progress| {
                recorded.lock().unwrap().push(progress);
            })
        };

        let agent = FallbackRefundAgent::new(
            Arc::new(CountingPrimaryAgent {
                calls: Arc::clone(&primary_calls),
                failures: 2,
            }),
            Arc::new(StubAgent {
                kind: StubOutcome::OkReply("from fallback"),
            }),
            "sidrune",
            "gemini",
        )
        .with_circuit_breaker(2, Duration::from_millis(60));

        // Calls 1 & 2 hit primary, fail, and open the circuit breaker.
        for _ in 0..2 {
            let out = agent.analyze(sample_input()).await.unwrap();
            assert!(matches!(
                out.decision,
                RefundIntentDecision::NeedClarification { ref reply_text, .. }
                if reply_text == "from fallback"
            ));
        }
        assert_eq!(primary_calls.load(Ordering::Acquire), 2);

        // Call 3 while circuit is open bypasses primary completely.
        let bypassed = agent
            .analyze_with_progress(sample_input(), Some(on_progress))
            .await
            .unwrap();
        assert!(matches!(
            bypassed.decision,
            RefundIntentDecision::NeedClarification { ref reply_text, .. }
            if reply_text == "from fallback"
        ));
        assert_eq!(primary_calls.load(Ordering::Acquire), 2);
        assert!(
            recorded
                .lock()
                .unwrap()
                .iter()
                .any(|p| p.stage == "fallback provider (circuit open)")
        );

        // After cooldown elapses, call 4 probes primary, succeeds, and closes the circuit.
        tokio::time::sleep(Duration::from_millis(75)).await;
        for expected_calls in [3, 4] {
            let out = agent.analyze(sample_input()).await.unwrap();
            assert!(matches!(
                out.decision,
                RefundIntentDecision::NeedClarification { ref reply_text, .. }
                if reply_text == "from primary"
            ));
            assert_eq!(primary_calls.load(Ordering::Acquire), expected_calls);
        }
    }

    #[tokio::test]
    async fn rig_agent_classifies_http_404_as_model_not_found() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                let mut buf = [0_u8; 2048];
                let _ = stream.read(&mut buf).await;
                let body = r#"{"error":{"message":"The model `retired-model` does not exist","type":"invalid_request_error","code":"model_not_found"}}"#;
                let resp = format!(
                    "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.shutdown().await;
            }
        });

        let orders = Arc::new(InMemoryOrderRepository::new());
        let cases = Arc::new(InMemoryRefundCaseRepository::new());
        let audit_logs = Arc::new(InMemoryAuditLogRepository::new());
        let agent = RigRefundAgent::from_sidrune(
            &SecretString::from("sk-404-test"),
            &format!("http://{addr}/v1"),
            "retired-model",
            orders,
            cases,
            audit_logs,
            RefundPolicyConfig::default(),
        )
        .with_call_timeout(Duration::from_secs(5));

        let err = agent.analyze(sample_input()).await.unwrap_err();
        server_task.abort();
        match err {
            AgentError::ModelNotFound {
                provider, model, ..
            } => {
                assert_eq!(provider, "sidrune");
                assert_eq!(model, "retired-model");
            }
            other => panic!("expected AgentError::ModelNotFound, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn fallback_circuit_breaker_trips_immediately_on_model_not_found() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct ModelNotFoundPrimary {
            calls: Arc<AtomicUsize>,
        }

        #[async_trait]
        impl RefundAgent for ModelNotFoundPrimary {
            async fn analyze(
                &self,
                _input: AgentAnalysisInput,
            ) -> Result<AgentAnalysisOutput, AgentError> {
                self.calls.fetch_add(1, Ordering::AcqRel);
                Err(AgentError::ModelNotFound {
                    provider: "sidrune",
                    model: "retired-model".to_owned(),
                    detail: "HTTP 404".to_owned(),
                })
            }
        }

        let primary_calls = Arc::new(AtomicUsize::new(0));
        let agent = FallbackRefundAgent::new(
            Arc::new(ModelNotFoundPrimary {
                calls: Arc::clone(&primary_calls),
            }),
            Arc::new(StubAgent {
                kind: StubOutcome::OkReply("from fallback"),
            }),
            "sidrune",
            "gemini",
        )
        .with_circuit_breaker(3, Duration::from_secs(60));

        // Even with threshold=3, a single 404 immediately trips the circuit and fails over.
        let first = agent.analyze(sample_input()).await.unwrap();
        assert!(matches!(
            first.decision,
            RefundIntentDecision::NeedClarification { ref reply_text, .. }
            if reply_text == "from fallback"
        ));
        assert_eq!(primary_calls.load(Ordering::Acquire), 1);

        // Second call bypasses primary completely without hitting 404 again.
        let second = agent.analyze(sample_input()).await.unwrap();
        assert!(matches!(
            second.decision,
            RefundIntentDecision::NeedClarification { ref reply_text, .. }
            if reply_text == "from fallback"
        ));
        assert_eq!(primary_calls.load(Ordering::Acquire), 1);
    }
}
