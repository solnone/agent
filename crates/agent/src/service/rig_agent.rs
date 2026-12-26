//! Production `rig-core` refund agent runner (`OpenAI` / Gemini / Sidrune AI).

use std::{
    sync::{Arc, LazyLock},
    time::{Duration, Instant},
};

use async_trait::async_trait;
use domain::{AuditLogRepository, OrderRepository, RefundCaseRepository, RefundPolicyConfig};
use infrastructure::DEFAULT_LLM_CALL_TIMEOUT_SECS;
use rig_core::{
    completion::{CompletionRequest, Message, message::ToolCall},
    driver::DynModel,
    operation::Completion,
    providers::{gemini, openai},
    tool::tool_definition,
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
        AgentAnalysisInput, AgentAnalysisOutput, AgentProgressCallback, RefundIntentDecision,
        RefundIntentEnvelope,
    },
    tools::{CheckRefundPolicyTool, LookupOrderTool, SubmitRefundDecisionTool},
};

use super::{
    AnalysisAuditContext, InjectionDisposition, MAX_TOTAL_ANALYSIS_BUDGET_SECS, RefundAgent,
    build_read_only_tools, check_injection_disposition,
    finalization::{
        FINALIZE_INSTRUCTION, build_finalization_messages, finalization_preamble,
        parse_decision_or_clarify, try_parse_decision,
    },
    finalize_analysis, report_progress,
    tool_loop::execute_turn_tool_calls,
    usage::{
        LlmUsageAccumulator, LlmUsageSummary, effective_total_tokens, has_token_counts,
        record_call_usage_metrics,
    },
};

pub(super) const MAX_TOOL_TURNS: usize = 4;
const RIG_ACTOR_ID: &str = "rig-refund-agent";

static REFUND_INTENT_ENVELOPE_SCHEMA: LazyLock<schemars::Schema> =
    LazyLock::new(|| schemars::schema_for!(RefundIntentEnvelope));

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

pub(super) fn format_timeout(timeout: Duration) -> String {
    if timeout.subsec_nanos() == 0 {
        format!("{}s", timeout.as_secs())
    } else {
        format!("{}ms", timeout.as_millis())
    }
}

pub(super) fn is_slow_call(elapsed: Duration, timeout: Duration) -> bool {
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

struct ByteCounter(usize);

impl std::io::Write for ByteCounter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0 += buf.len();
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn estimate_prompt_bytes(messages: &[Message]) -> usize {
    let mut counter = ByteCounter(0);
    let _ = serde_json::to_writer(&mut counter, messages);
    SYSTEM_PREAMBLE.len() + counter.0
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

    fn build_for_provider(
        provider: &'static str,
        model_name: &str,
        model: DynModel<Completion>,
        orders: Arc<dyn OrderRepository>,
        cases: Arc<dyn RefundCaseRepository>,
        audit_logs: Arc<dyn AuditLogRepository>,
        policy: RefundPolicyConfig,
    ) -> Self {
        Self::with_model(
            model,
            ModelMetadata::new(provider, model_name),
            orders,
            cases,
            audit_logs,
            policy,
        )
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
        Self::build_for_provider(
            "openai", model_name, model, orders, cases, audit_logs, policy,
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
        Self::build_for_provider(
            "gemini", model_name, model, orders, cases, audit_logs, policy,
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
        Self::build_for_provider(
            "sidrune", model_name, model, orders, cases, audit_logs, policy,
        )
    }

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
        let detail = format!("{} failed: {err}", log_ctx.stage);
        let message_count = log_ctx.messages.len();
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
                    detail,
                },
            );
        }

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
                    detail,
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
        ("error", AgentError::Provider(detail))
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

    fn record_call_success(
        &self,
        log_ctx: &CallLogContext<'_>,
        usage: &rig_core::completion::Usage,
        elapsed: Duration,
        elapsed_ms: u64,
        effective_timeout: Duration,
    ) {
        record_call_usage_metrics(
            self.meta.provider,
            &self.meta.model_name,
            log_ctx.stage,
            usage,
        );
        info!(
            provider = self.meta.provider,
            model = %self.meta.model_name,
            stage = log_ctx.stage,
            turn = log_ctx.turn,
            elapsed_ms,
            usage_reported = has_token_counts(usage),
            input_tokens = usage.input_tokens,
            output_tokens = usage.output_tokens,
            cached_input_tokens = usage.cached_input_tokens,
            total_tokens = effective_total_tokens(usage),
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
                "stage" => log_ctx.stage
            )
            .increment(1);
        }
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
                self.record_call_success(
                    &log_ctx,
                    &resp.usage,
                    elapsed,
                    elapsed_ms,
                    effective_timeout,
                );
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
        metrics::counter!("llm_calls_total", "stage" => log_ctx.stage, "outcome" => label)
            .increment(1);
        metrics::counter!(
            "llm_provider_calls_total",
            "provider" => self.meta.provider,
            "stage" => log_ctx.stage,
            "outcome" => label
        )
        .increment(1);
        metrics::histogram!(
            "llm_call_duration_seconds",
            "stage" => log_ctx.stage,
            "outcome" => label
        )
        .record(duration_secs);
        result
    }

    async fn finalize_structured_decision(
        &self,
        messages: &[Message],
        turn: usize,
        deadline: Instant,
        on_progress: Option<&AgentProgressCallback>,
        usage: &mut LlmUsageAccumulator,
    ) -> Result<RefundIntentDecision, AgentError> {
        let (earlier, prompt) = build_finalization_messages(messages, FINALIZE_INSTRUCTION);
        let finalize_request = CompletionRequest::new(prompt)
            .preamble(finalization_preamble())
            .messages(earlier)
            .output_schema(REFUND_INTENT_ENVELOPE_SCHEMA.clone())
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
        deadline: Instant,
        on_progress: Option<&AgentProgressCallback>,
        usage: &mut LlmUsageAccumulator,
    ) -> Result<RefundIntentDecision, AgentError> {
        if deadline > Instant::now() {
            match self
                .finalize_structured_decision(
                    messages,
                    MAX_TOOL_TURNS,
                    deadline,
                    on_progress,
                    usage,
                )
                .await
            {
                Ok(decision) => return Ok(decision),
                Err(err) if err.is_fatal_provider_error() => return Err(err),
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
        Ok(RefundIntentDecision::NeedClarification {
            missing_fields: vec!["order_no".to_owned(), "reason".to_owned()],
            reply_text: "請提供您的訂單編號與退款原因，我們將盡快為您協助處理。".to_owned(),
        })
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
                    .finalize_structured_decision(messages, turn, deadline, on_progress, &mut usage)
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
            .handle_tool_loop_exhaustion(messages, deadline, on_progress, &mut usage)
            .await?;
        Ok((decision, usage.finish()))
    }
}

#[async_trait]
impl RefundAgent for RigRefundAgent {
    async fn analyze(&self, input: AgentAnalysisInput) -> Result<AgentAnalysisOutput, AgentError> {
        self.analyze_with_progress(input, None).await
    }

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
        let decision = self
            .verify_ready_order_ownership(
                sanitize_agent_decision(raw_decision),
                &input.customer_line_id,
            )
            .await?;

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
    async fn verify_ready_order_ownership(
        &self,
        decision: RefundIntentDecision,
        customer_line_id: &str,
    ) -> Result<RefundIntentDecision, AgentError> {
        let RefundIntentDecision::ReadyForEvaluation { ref order_no, .. } = decision else {
            return Ok(decision);
        };
        let owned = self
            .orders
            .find_by_order_no_for_customer(order_no, customer_line_id)
            .await
            .map_err(AgentError::Domain)?;
        if owned.is_some() {
            return Ok(decision);
        }
        warn!(
            customer_line_id = %customer_line_id,
            order_no = %order_no,
            "downgrading ReadyForEvaluation with unowned or unknown order_no to NeedClarification"
        );
        Ok(sanitize_agent_decision(
            RefundIntentDecision::NeedClarification {
                missing_fields: vec!["order_no".to_owned()],
                reply_text: format!(
                    "查無屬於您帳號的訂單編號「{order_no}」，請確認訂單編號是否正確，或直接回覆「查詢現有訂單」。"
                ),
            },
        ))
    }
}
