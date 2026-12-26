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

use std::{sync::Arc, time::Instant};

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
    AnalysisAuditContext, InjectionDisposition, audit_and_build_output, build_read_only_tools,
    check_injection_disposition, finalize_analysis,
};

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

#[async_trait]
impl<T: RefundAgent + ?Sized> RefundAgent for Arc<T> {
    async fn analyze(&self, input: AgentAnalysisInput) -> Result<AgentAnalysisOutput, AgentError> {
        (**self).analyze(input).await
    }

    async fn analyze_with_progress(
        &self,
        input: AgentAnalysisInput,
        on_progress: Option<AgentProgressCallback>,
    ) -> Result<AgentAnalysisOutput, AgentError> {
        (**self).analyze_with_progress(input, on_progress).await
    }

    async fn analyze_with_deadline(
        &self,
        input: AgentAnalysisInput,
        on_progress: Option<AgentProgressCallback>,
        deadline: Option<Instant>,
    ) -> Result<AgentAnalysisOutput, AgentError> {
        (**self)
            .analyze_with_deadline(input, on_progress, deadline)
            .await
    }
}
