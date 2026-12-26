//! Read-only advisory refund policy preview tool scoped strictly to `customer_line_id`.

use std::sync::Arc;

use chrono::{Duration, Utc};
use domain::{
    DomainError, EligibilityOutcome, Money, OrderRepository, RefundCaseRepository,
    RefundPolicyConfig, evaluate_refund_eligibility,
};
use rig_core::{
    completion::ToolAnnotations,
    tool::{Tool, ToolContext, ToolExecutionError, args_schema},
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::error::AgentError;

use super::{
    ToolTraceRecorder, domain_to_tool_err, parse_tool_args_or_record, read_only_tool_annotations,
    record_tool_call, serialize_tool_output,
};

/// Arguments accepted by `check_refund_policy`.
#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
pub struct CheckRefundPolicyArgs {
    /// Order number owned by the current customer.
    pub order_no: String,
    /// Requested refund amount in minor units; defaults to full remaining refundable balance if omitted.
    pub requested_minor: Option<i64>,
}

/// Advisory policy check output returned to the LLM.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PolicyPreviewOutput {
    pub found: bool,
    pub decision: String,
    pub risk_level: Option<String>,
    pub requires_human_review: bool,
    pub reasons: Vec<String>,
}

/// Read-only advisory refund policy evaluator scoped to `customer_line_id`.
pub struct CheckRefundPolicyTool {
    customer_line_id: String,
    orders: Arc<dyn OrderRepository>,
    cases: Arc<dyn RefundCaseRepository>,
    policy: RefundPolicyConfig,
    trace: ToolTraceRecorder,
}

impl CheckRefundPolicyTool {
    /// Constructs a `CheckRefundPolicyTool` permanently scoped to `customer_line_id`.
    pub fn new(
        customer_line_id: impl Into<String>,
        orders: Arc<dyn OrderRepository>,
        cases: Arc<dyn RefundCaseRepository>,
        policy: RefundPolicyConfig,
        trace: ToolTraceRecorder,
    ) -> Self {
        Self {
            customer_line_id: customer_line_id.into(),
            orders,
            cases,
            policy,
            trace,
        }
    }

    pub(crate) async fn execute_checked(
        &self,
        args_val: serde_json::Value,
    ) -> Result<serde_json::Value, AgentError> {
        let args: CheckRefundPolicyArgs =
            match parse_tool_args_or_record(&self.trace, Self::NAME, args_val) {
                Ok(parsed) => parsed,
                Err(err_payload) => return Ok(err_payload),
            };
        let order_no = args.order_no.trim().to_owned();
        match self.evaluate_preview(&order_no, args.requested_minor).await {
            Ok((preview, args_summary)) => {
                record_tool_call(&self.trace, Self::NAME, args_summary, true);
                serialize_tool_output(Self::NAME, &preview)
            }
            Err(err @ DomainError::Infrastructure(_)) => {
                record_tool_call(
                    &self.trace,
                    Self::NAME,
                    serde_json::json!({ "order_no": order_no }),
                    false,
                );
                Err(AgentError::Domain(err))
            }
            Err(err) => {
                record_tool_call(
                    &self.trace,
                    Self::NAME,
                    serde_json::json!({ "order_no": order_no, "error": err.to_string() }),
                    false,
                );
                Ok(serde_json::json!({ "error": err.to_string() }))
            }
        }
    }

    async fn evaluate_preview(
        &self,
        order_no: &str,
        requested_minor: Option<i64>,
    ) -> Result<(PolicyPreviewOutput, serde_json::Value), DomainError> {
        let maybe_order = self
            .orders
            .find_by_order_no_for_customer(order_no, &self.customer_line_id)
            .await?;

        let Some(order) = maybe_order else {
            return Ok((
                PolicyPreviewOutput {
                    found: false,
                    decision: "NOT_FOUND".to_owned(),
                    risk_level: None,
                    requires_human_review: false,
                    reasons: vec!["order not found for this customer".to_owned()],
                },
                serde_json::json!({ "order_no": order_no, "found": false }),
            ));
        };

        let remaining = order.remaining_refundable()?;
        let requested_minor = requested_minor.unwrap_or_else(|| remaining.minor());
        let requested = Money::new(requested_minor, order.currency())?;

        let now = Utc::now();
        let recent_count = self
            .cases
            .count_recent_by_customer(&self.customer_line_id, now - Duration::days(30), None)
            .await?;

        let outcome =
            evaluate_refund_eligibility(&self.policy, &order, requested, now, recent_count)?;

        let preview = match outcome {
            EligibilityOutcome::EligibleAutoApprove {
                risk_level,
                reasons,
            } => PolicyPreviewOutput {
                found: true,
                decision: "AUTO_APPROVE".to_owned(),
                risk_level: Some(risk_level.as_str().to_owned()),
                requires_human_review: false,
                reasons,
            },
            EligibilityOutcome::EligibleNeedsHumanReview {
                risk_level,
                reasons,
                ..
            } => PolicyPreviewOutput {
                found: true,
                decision: "NEEDS_HUMAN_REVIEW".to_owned(),
                risk_level: Some(risk_level.as_str().to_owned()),
                requires_human_review: true,
                reasons,
            },
            EligibilityOutcome::Ineligible { reason, .. } => PolicyPreviewOutput {
                found: true,
                decision: "INELIGIBLE".to_owned(),
                risk_level: None,
                requires_human_review: false,
                reasons: vec![reason],
            },
        };

        let summary = serde_json::json!({ "order_no": order_no, "decision": preview.decision });
        Ok((preview, summary))
    }
}

impl Tool for CheckRefundPolicyTool {
    const NAME: &'static str = "check_refund_policy";
    type Args = CheckRefundPolicyArgs;
    type Output = PolicyPreviewOutput;
    type Error = ToolExecutionError;

    fn description(&self) -> String {
        "Read-only preview of deterministic refund eligibility and whether human review is required."
            .to_owned()
    }

    fn parameters(&self) -> serde_json::Value {
        args_schema::<CheckRefundPolicyArgs>()
    }

    fn annotations(&self) -> ToolAnnotations {
        read_only_tool_annotations("Check Refund Policy")
    }

    async fn call(
        &self,
        _context: &mut ToolContext,
        args: Self::Args,
    ) -> Result<Self::Output, Self::Error> {
        let order_no = args.order_no.trim().to_owned();
        match self.evaluate_preview(&order_no, args.requested_minor).await {
            Ok((preview, args_summary)) => {
                record_tool_call(&self.trace, Self::NAME, args_summary, true);
                Ok(preview)
            }
            Err(err) => {
                record_tool_call(
                    &self.trace,
                    Self::NAME,
                    serde_json::json!({ "order_no": order_no }),
                    false,
                );
                Err(domain_to_tool_err(err))
            }
        }
    }
}
