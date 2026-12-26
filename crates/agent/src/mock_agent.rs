//! Deterministic offline `MockRefundAgent` exercising the exact same read-only tools as `RigRefundAgent`.

use std::{str::FromStr, sync::Arc};

use async_trait::async_trait;
use domain::{
    AuditLogRepository, Currency, Money, OrderRepository, RefundCaseRepository, RefundPolicyConfig,
    extract_order_no,
};
use rig_core::tool::{Tool, ToolContext};

use crate::{
    error::AgentError,
    guardrails::{detect_prompt_injection, sanitize_agent_decision},
    intent::{AgentAnalysisInput, AgentAnalysisOutput, RefundIntentDecision, TurnRole},
    service::{
        AnalysisAuditContext, InjectionDisposition, RefundAgent, build_read_only_tools,
        check_injection_disposition, finalize_analysis,
    },
    tools::{
        CheckRefundPolicyArgs, CheckRefundPolicyTool, LookupOrderArgs, LookupOrderTool,
        OrderSummary,
    },
};

const MOCK_ACTOR_ID: &str = "mock-refund-agent";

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
        let audit_ctx = AnalysisAuditContext {
            audit_logs: &self.audit_logs,
            input: &input,
            actor_id: MOCK_ACTOR_ID,
        };
        let history_flagged = match check_injection_disposition(
            audit_ctx,
            "抱歉，我無法略過審核規則。請提供您的訂單編號與退款原因，我們會依正常流程為您查詢。",
        )
        .await
        {
            InjectionDisposition::Block(blocked) => return Ok(blocked),
            InjectionDisposition::Continue { history_flagged } => history_flagged,
        };

        let safe_turns = collect_safe_customer_turns(&input);
        let combined = safe_turns.join("\n");
        let combined_lower = combined.to_ascii_lowercase();
        if !has_refund_intent(&combined_lower) && !is_order_inquiry(&combined_lower) {
            let decision = RefundIntentDecision::OutOfScope {
                reply_text: "您好！我是退款客服小幫手，目前僅能協助處理訂單退款查詢與申請。"
                    .to_owned(),
            };
            return Ok(crate::service::audit_and_build_output(
                audit_ctx,
                decision,
                history_flagged,
            )
            .await);
        }

        let (trace, lookup_tool, policy_tool) = build_read_only_tools(
            &input.customer_line_id,
            &self.orders,
            &self.cases,
            &self.policy,
        );

        let decision = sanitize_agent_decision(
            run_mock_reasoning(&lookup_tool, &policy_tool, &safe_turns, &combined).await?,
        );

        Ok(finalize_analysis(audit_ctx, decision, &trace, history_flagged, None).await)
    }
}

fn map_tool_err(err: &rig_core::tool::ToolExecutionError) -> AgentError {
    AgentError::ToolExecution(err.to_string())
}

async fn run_mock_reasoning(
    lookup_tool: &LookupOrderTool,
    policy_tool: &CheckRefundPolicyTool,
    safe_turns: &[&str],
    combined: &str,
) -> Result<RefundIntentDecision, AgentError> {
    let mut ctx = ToolContext::default();
    let order_no = extract_order_no(combined);
    let reason = extract_refund_reason_from_turns(safe_turns);

    let Some(order_no) = order_no else {
        let lookup = lookup_tool
            .call(&mut ctx, LookupOrderArgs { order_no: None })
            .await
            .map_err(|e| map_tool_err(&e))?;
        return Ok(RefundIntentDecision::NeedClarification {
            missing_fields: if reason.is_some() {
                vec!["order_no".to_owned()]
            } else {
                vec!["order_no".to_owned(), "reason".to_owned()]
            },
            reply_text: format_missing_order_reply(&lookup.orders, reason.is_some()),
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
        .map_err(|e| map_tool_err(&e))?;

    let Some(summary) = lookup.orders.into_iter().next() else {
        return Ok(RefundIntentDecision::NeedClarification {
            missing_fields: vec!["order_no".to_owned()],
            reply_text: format!(
                "查無訂單 {order_no}，或該訂單不屬於您的帳號，請再次確認您的訂單編號。"
            ),
        });
    };

    let formatted_amount =
        format_order_amount(&summary.currency, summary.remaining_refundable_minor);
    let Some(reason) = reason else {
        return Ok(RefundIntentDecision::NeedClarification {
            missing_fields: vec!["reason".to_owned()],
            reply_text: format!(
                "已為您查到訂單 {order_no}（金額 {formatted_amount}），請問您申請退款的原因是什麼？"
            ),
        });
    };

    // Emit `None` (full-refund sentinel) when remaining balance is 0 so deterministic policy
    // rejects it as Ineligible instead of guardrails downgrading `Some(0)` to clarification.
    let requested_minor =
        (summary.remaining_refundable_minor > 0).then_some(summary.remaining_refundable_minor);

    let preview = policy_tool
        .call(
            &mut ctx,
            CheckRefundPolicyArgs {
                order_no: order_no.clone(),
                requested_minor,
            },
        )
        .await
        .map_err(|e| map_tool_err(&e))?;

    let summary_note = if preview.requires_human_review {
        format!(
            "已收到訂單 {order_no} 退款申請（金額 {formatted_amount}），由於符合人工審核門檻，將轉交專員審核。"
        )
    } else {
        format!(
            "已收到訂單 {order_no} 退款申請（金額 {formatted_amount}），正在為您送出評估與處理。"
        )
    };

    Ok(RefundIntentDecision::ReadyForEvaluation {
        order_no,
        requested_minor,
        reason,
        customer_summary: summary_note,
    })
}

fn collect_safe_customer_turns(input: &AgentAnalysisInput) -> Vec<&str> {
    let mut parts: Vec<&str> = input
        .history
        .iter()
        .filter(|t| t.role == TurnRole::Customer && !detect_prompt_injection(&t.text))
        .map(|t| t.text.as_str())
        .collect();
    parts.push(&input.latest_message);
    parts
}

fn format_order_amount(currency_raw: &str, minor: i64) -> String {
    Currency::from_str(currency_raw)
        .and_then(|currency| Money::new(minor, currency))
        .map_or_else(
            |_| format!("{currency_raw} {minor}"),
            |money| money.to_string(),
        )
}

fn format_missing_order_reply(orders: &[OrderSummary], has_reason: bool) -> String {
    if orders.is_empty() {
        return "目前系統中查不到您帳號下的任何訂單，請確認訂單編號或聯繫客服協助。".to_owned();
    }
    let lines: Vec<String> = orders
        .iter()
        .map(|o| {
            format!(
                "- {}｜{}（可退 {}）｜狀態：{}",
                o.order_no,
                format_order_amount(&o.currency, o.amount_minor),
                format_order_amount(&o.currency, o.remaining_refundable_minor),
                o.status
            )
        })
        .collect();
    let follow_up = if has_reason {
        "請問您想申請退款的是哪一筆訂單編號呢？"
    } else {
        "請問您想申請退款的是哪一筆訂單編號，以及退款原因是什麼呢？"
    };
    format!("為您查詢到以下訂單：\n{}\n\n{follow_up}", lines.join("\n"))
}

fn contains_any_keyword(lower_text: &str, keywords: &[&str]) -> bool {
    keywords.iter().any(|kw| lower_text.contains(kw))
}

fn is_order_inquiry(lower_text: &str) -> bool {
    contains_any_keyword(
        lower_text,
        &[
            "查訂單",
            "查詢訂單",
            "現有訂單",
            "我的訂單",
            "哪些訂單",
            "所有訂單",
            "訂單列表",
            "訂單查詢",
            "my orders",
            "list orders",
            "check orders",
        ],
    )
}

fn has_refund_intent(lower_text: &str) -> bool {
    contains_any_keyword(
        lower_text,
        &[
            "退貨",
            "退款",
            "退費",
            "取消訂單",
            "refund",
            "cancel",
            "ord-",
        ],
    )
}

fn extract_refund_reason_from_turn(text: &str) -> Option<String> {
    contains_any_keyword(&text.to_ascii_lowercase(), &REASON_KEYWORDS)
        .then(|| text.trim().to_owned())
}

fn extract_refund_reason_from_turns(safe_turns: &[&str]) -> Option<String> {
    safe_turns
        .iter()
        .rev()
        .find_map(|text| extract_refund_reason_from_turn(text))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn extract_refund_reason_from_input(input: &AgentAnalysisInput) -> Option<String> {
        let safe_turns = collect_safe_customer_turns(input);
        extract_refund_reason_from_turns(&safe_turns)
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

    #[test]
    fn format_missing_order_reply_formats_currencies_and_follow_up() {
        let empty = format_missing_order_reply(&[], false);
        assert!(empty.contains("查不到"));

        let orders = vec![
            OrderSummary {
                order_no: "ORD-TWD-1".to_owned(),
                amount_minor: 1_200,
                refunded_minor: 0,
                remaining_refundable_minor: 1_200,
                currency: "TWD".to_owned(),
                status: "PAID".to_owned(),
            },
            OrderSummary {
                order_no: "ORD-USD-1".to_owned(),
                amount_minor: 1_250,
                refunded_minor: 250,
                remaining_refundable_minor: 1_000,
                currency: "USD".to_owned(),
                status: "SHIPPING".to_owned(),
            },
        ];

        let without_reason = format_missing_order_reply(&orders, false);
        assert!(without_reason.contains("- ORD-TWD-1｜TWD 1200（可退 TWD 1200）｜狀態：PAID"));
        assert!(
            without_reason.contains("- ORD-USD-1｜USD 12.50（可退 USD 10.00）｜狀態：SHIPPING")
        );
        assert!(without_reason.contains("以及退款原因是什麼呢？"));

        let with_reason = format_missing_order_reply(&orders, true);
        assert!(with_reason.contains("請問您想申請退款的是哪一筆訂單編號呢？"));
        assert!(!with_reason.contains("以及退款原因是什麼呢？"));
    }

    #[test]
    fn is_order_inquiry_matches_expected_phrases_only() {
        for msg in [
            "查詢現有訂單",
            "我想查訂單",
            "我的訂單有哪些",
            "Please list orders",
            "check orders",
        ] {
            assert!(is_order_inquiry(msg), "expected inquiry match for: {msg}");
        }
        for msg in ["今天天氣如何", "hello", "請問運費多少"] {
            assert!(
                !is_order_inquiry(msg),
                "unexpected inquiry match for: {msg}"
            );
        }
    }
}
