//! Agent service implementations: `rig-core` provider runner (`OpenAI` / Gemini / Sidrune AI)
//! and deterministic offline `MockRefundAgent` exercising the exact same read-only tools.

mod audit;
mod factory;
mod fallback;
mod finalization;
mod rig_agent;
mod tool_loop;
mod usage;

#[cfg(test)]
mod tests;

use std::time::Instant;

use async_trait::async_trait;

use crate::{
    error::AgentError,
    intent::{
        AgentAnalysisInput, AgentAnalysisOutput, AgentAnalysisProgress, AgentProgressCallback,
    },
};

pub use crate::mock_agent::MockRefundAgent;
pub use factory::build_refund_agent;
pub use fallback::FallbackRefundAgent;
pub use rig_agent::RigRefundAgent;
pub use usage::LlmUsageSummary;

pub(crate) use audit::{
    AnalysisAuditContext, InjectionDisposition, build_read_only_tools, check_injection_disposition,
    finalize_analysis, record_analysis_audit,
};

#[cfg(test)]
use crate::{
    intent::{RefundIntentDecision, RefundIntentEnvelope},
    tools::{CheckRefundPolicyTool, LookupOrderTool, SubmitRefundDecisionTool},
};
#[cfg(test)]
use domain::RefundPolicyConfig;
#[cfg(test)]
use finalization::{
    FINALIZE_INSTRUCTION, build_finalization_messages, parse_decision_or_clarify,
    try_parse_decision,
};
#[cfg(test)]
use infrastructure::{AppConfig, LlmProviderKind};
#[cfg(test)]
use rig_agent::{format_timeout, is_slow_call};
#[cfg(test)]
use rig_core::{
    completion::{
        Message,
        message::{ToolCall, ToolResultContent, UserContent},
    },
    tool::Tool,
};
#[cfg(test)]
use secrecy::SecretString;
#[cfg(test)]
use std::{sync::Arc, time::Duration};
#[cfg(test)]
use tool_loop::{execute_read_only_calls, execute_turn_tool_calls};
#[cfg(test)]
use usage::{LlmUsageAccumulator, record_call_usage_metrics};

pub(super) const MAX_TOTAL_ANALYSIS_BUDGET_SECS: u64 = 150;
pub(super) const PRIMARY_FAILOVER_BUDGET_SECS: u64 = 75;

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
