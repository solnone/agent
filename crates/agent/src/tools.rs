//! Strictly read-only `rig-core` tools bound to a single authenticated `customer_line_id` (IDOR-safe).

use std::sync::{Arc, Mutex};

use chrono::{Duration, Utc};
use domain::{
    DomainError, EligibilityOutcome, Money, Order, OrderRepository, RefundCaseRepository,
    RefundPolicyConfig, evaluate_refund_eligibility,
};
use rig_core::{
    completion::ToolAnnotations,
    tool::{Tool, ToolContext, ToolExecutionError, args_schema},
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use tracing::warn;

use crate::{
    error::AgentError,
    intent::{RefundIntentDecision, RefundIntentEnvelope, ToolCallAuditRecord},
};

/// Shared per-request recorder capturing executed tool calls for audit trails.
pub type ToolTraceRecorder = Arc<Mutex<Vec<ToolCallAuditRecord>>>;

/// Creates an empty tool trace recorder.
pub fn new_tool_trace_recorder() -> ToolTraceRecorder {
    Arc::new(Mutex::new(Vec::new()))
}

fn record_tool_call(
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

/// Arguments accepted by `lookup_order`.
#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
pub struct LookupOrderArgs {
    /// Optional order number (for example `ORD-2026-001`). If omitted, lists recent orders for this customer.
    pub order_no: Option<String>,
}

/// Read-only order summary returned to the LLM.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OrderSummary {
    pub order_no: String,
    pub amount_minor: i64,
    pub refunded_minor: i64,
    pub remaining_refundable_minor: i64,
    pub currency: String,
    pub status: String,
}

/// Output returned by `lookup_order`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LookupOrderOutput {
    pub found: bool,
    pub orders: Vec<OrderSummary>,
    pub note: String,
}

/// Read-only order lookup tool scoped strictly to `customer_line_id` to prevent IDOR.
pub struct LookupOrderTool {
    customer_line_id: String,
    orders: Arc<dyn OrderRepository>,
    trace: ToolTraceRecorder,
}

impl LookupOrderTool {
    /// Constructs a `LookupOrderTool` permanently scoped to `customer_line_id`.
    pub fn new(
        customer_line_id: impl Into<String>,
        orders: Arc<dyn OrderRepository>,
        trace: ToolTraceRecorder,
    ) -> Self {
        Self {
            customer_line_id: customer_line_id.into(),
            orders,
            trace,
        }
    }

    pub(crate) async fn execute_checked(
        &self,
        args_val: serde_json::Value,
    ) -> Result<serde_json::Value, AgentError> {
        let args: LookupOrderArgs = match serde_json::from_value(args_val) {
            Ok(parsed) => parsed,
            Err(err) => {
                let msg = format!("invalid {} args: {err}", Self::NAME);
                record_tool_call(
                    &self.trace,
                    Self::NAME,
                    serde_json::json!({"error": &msg}),
                    false,
                );
                return Ok(serde_json::json!({ "error": msg }));
            }
        };
        match self.lookup_inner(&args).await {
            Ok(out) => serde_json::to_value(out).map_err(|err| {
                AgentError::ToolExecution(format!(
                    "failed to serialize {} output: {err}",
                    Self::NAME
                ))
            }),
            Err(err @ DomainError::Infrastructure(_)) => Err(AgentError::Domain(err)),
            Err(err) => Ok(serde_json::json!({ "error": err.to_string() })),
        }
    }

    async fn lookup_inner(&self, args: &LookupOrderArgs) -> Result<LookupOrderOutput, DomainError> {
        let trimmed = args
            .order_no
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);

        let res = match trimmed {
            Some(ref no) => self
                .orders
                .find_by_order_no_for_customer(no, &self.customer_line_id)
                .await
                .map(|opt| opt.into_iter().collect::<Vec<_>>()),
            None => {
                self.orders
                    .list_by_customer_paginated(&self.customer_line_id, 5, 0)
                    .await
            }
        };

        match res {
            Ok(found_orders) => {
                let summaries: Vec<OrderSummary> =
                    found_orders.iter().filter_map(to_order_summary).collect();
                let found = !summaries.is_empty();
                let note = if found {
                    format!("found {} matching order(s)", summaries.len())
                } else {
                    "no matching order found for this customer".to_owned()
                };
                record_tool_call(
                    &self.trace,
                    Self::NAME,
                    serde_json::json!({ "order_no": trimmed, "found": found }),
                    true,
                );
                Ok(LookupOrderOutput {
                    found,
                    orders: summaries,
                    note,
                })
            }
            Err(err) => {
                record_tool_call(
                    &self.trace,
                    Self::NAME,
                    serde_json::json!({ "order_no": trimmed }),
                    false,
                );
                Err(err)
            }
        }
    }
}

impl Tool for LookupOrderTool {
    const NAME: &'static str = "lookup_order";
    type Args = LookupOrderArgs;
    type Output = LookupOrderOutput;
    type Error = ToolExecutionError;

    fn description(&self) -> String {
        "Read-only lookup of the current customer's orders by order_no or recent list.".to_owned()
    }

    fn parameters(&self) -> serde_json::Value {
        args_schema::<LookupOrderArgs>()
    }

    fn annotations(&self) -> ToolAnnotations {
        ToolAnnotations::default()
            .with_title("Lookup Customer Order")
            .with_read_only(true)
            .with_destructive(false)
            .with_idempotent(true)
            .with_open_world(false)
    }

    async fn call(
        &self,
        _context: &mut ToolContext,
        args: Self::Args,
    ) -> Result<Self::Output, Self::Error> {
        self.lookup_inner(&args).await.map_err(domain_to_tool_err)
    }
}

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
        ToolAnnotations::default()
            .with_title("Check Refund Policy")
            .with_read_only(true)
            .with_destructive(false)
            .with_idempotent(true)
            .with_open_world(false)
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

impl CheckRefundPolicyTool {
    pub(crate) async fn execute_checked(
        &self,
        args_val: serde_json::Value,
    ) -> Result<serde_json::Value, AgentError> {
        let args: CheckRefundPolicyArgs = match serde_json::from_value(args_val) {
            Ok(parsed) => parsed,
            Err(err) => {
                let msg = format!("invalid {} args: {err}", Self::NAME);
                record_tool_call(
                    &self.trace,
                    Self::NAME,
                    serde_json::json!({"error": &msg}),
                    false,
                );
                return Ok(serde_json::json!({ "error": msg }));
            }
        };
        let order_no = args.order_no.trim().to_owned();
        match self.evaluate_preview(&order_no, args.requested_minor).await {
            Ok((preview, args_summary)) => {
                record_tool_call(&self.trace, Self::NAME, args_summary, true);
                serde_json::to_value(preview).map_err(|err| {
                    AgentError::ToolExecution(format!(
                        "failed to serialize {} output: {err}",
                        Self::NAME
                    ))
                })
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

fn to_order_summary(order: &Order) -> Option<OrderSummary> {
    let remaining = match order.remaining_refundable() {
        Ok(money) => money,
        Err(err) => {
            warn!(order_no = %order.order_no, error = %err, "skipping order with invalid balance");
            return None;
        }
    };
    Some(OrderSummary {
        order_no: order.order_no.clone(),
        amount_minor: order.amount.minor(),
        refunded_minor: order.refunded.minor(),
        remaining_refundable_minor: remaining.minor(),
        currency: order.currency().as_str().to_owned(),
        status: order.status.as_str().to_owned(),
    })
}

/// Terminal structured decision tool allowing the LLM to emit a schema-validated
/// [`RefundIntentDecision`] in a single round-trip without a follow-up JSON formatting call.
pub struct SubmitRefundDecisionTool {
    trace: ToolTraceRecorder,
}

impl SubmitRefundDecisionTool {
    /// Creates a `SubmitRefundDecisionTool` recording invocations into `trace`.
    pub const fn new(trace: ToolTraceRecorder) -> Self {
        Self { trace }
    }

    /// Validates raw tool call arguments as a [`RefundIntentEnvelope`] (or unwrapped
    /// [`RefundIntentDecision`] fallback) and records the invocation in the audit trace.
    pub(crate) fn parse_checked(
        &self,
        args_val: serde_json::Value,
    ) -> Result<RefundIntentDecision, String> {
        let parsed = serde_json::from_value::<RefundIntentEnvelope>(args_val.clone())
            .map(|env| env.decision)
            .or_else(|_| serde_json::from_value::<RefundIntentDecision>(args_val));

        match parsed {
            Ok(decision) => {
                let kind = decision_kind_label(&decision);
                record_tool_call(
                    &self.trace,
                    Self::NAME,
                    serde_json::json!({ "kind": kind }),
                    true,
                );
                Ok(decision)
            }
            Err(err) => {
                let msg = format!("invalid {} args: {err}", Self::NAME);
                record_tool_call(
                    &self.trace,
                    Self::NAME,
                    serde_json::json!({ "error": &msg }),
                    false,
                );
                Err(msg)
            }
        }
    }
}

impl Tool for SubmitRefundDecisionTool {
    const NAME: &'static str = "submit_refund_decision";
    type Args = RefundIntentEnvelope;
    type Output = serde_json::Value;
    type Error = ToolExecutionError;

    fn description(&self) -> String {
        "Submits the final structured RefundIntentDecision after finishing any read-only lookups."
            .to_owned()
    }

    fn parameters(&self) -> serde_json::Value {
        args_schema::<RefundIntentEnvelope>()
    }

    fn annotations(&self) -> ToolAnnotations {
        ToolAnnotations::default()
            .with_title("Submit Refund Intent Decision")
            .with_read_only(true)
            .with_destructive(false)
            .with_idempotent(true)
            .with_open_world(false)
    }

    fn call(
        &self,
        _context: &mut ToolContext,
        args: Self::Args,
    ) -> impl std::future::Future<Output = Result<Self::Output, Self::Error>> + Send {
        let kind = decision_kind_label(&args.decision);
        record_tool_call(
            &self.trace,
            Self::NAME,
            serde_json::json!({ "kind": kind }),
            true,
        );
        std::future::ready(Ok(serde_json::json!({ "accepted": true, "kind": kind })))
    }
}

const fn decision_kind_label(decision: &RefundIntentDecision) -> &'static str {
    match decision {
        RefundIntentDecision::NeedClarification { .. } => "NeedClarification",
        RefundIntentDecision::ReadyForEvaluation { .. } => "ReadyForEvaluation",
        RefundIntentDecision::OutOfScope { .. } => "OutOfScope",
    }
}

fn domain_to_tool_err(err: DomainError) -> ToolExecutionError {
    ToolExecutionError::from_error(err)
}
