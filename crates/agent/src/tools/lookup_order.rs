//! Read-only customer order lookup tool scoped strictly to `customer_line_id`.

use std::sync::Arc;

use domain::{DomainError, Order, OrderRepository};
use rig_core::{
    completion::ToolAnnotations,
    tool::{Tool, ToolContext, ToolExecutionError, args_schema},
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use tracing::warn;

use crate::error::AgentError;

use super::{
    ToolTraceRecorder, domain_to_tool_err, parse_tool_args_or_record, read_only_tool_annotations,
    record_tool_call, serialize_tool_output,
};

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
        let args: LookupOrderArgs =
            match parse_tool_args_or_record(&self.trace, Self::NAME, args_val) {
                Ok(parsed) => parsed,
                Err(err_payload) => return Ok(err_payload),
            };
        match self.lookup_inner(&args).await {
            Ok(out) => serialize_tool_output(Self::NAME, &out),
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
        read_only_tool_annotations("Lookup Customer Order")
    }

    async fn call(
        &self,
        _context: &mut ToolContext,
        args: Self::Args,
    ) -> Result<Self::Output, Self::Error> {
        self.lookup_inner(&args).await.map_err(domain_to_tool_err)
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
