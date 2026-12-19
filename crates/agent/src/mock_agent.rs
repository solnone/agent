//! Deterministic offline `MockRefundAgent` exercising the exact same read-only tools as `RigRefundAgent`.

use std::sync::Arc;

use async_trait::async_trait;
use domain::{AuditLogRepository, OrderRepository, RefundCaseRepository, RefundPolicyConfig};
use rig_core::tool::{Tool, ToolContext};

use crate::{
    error::AgentError,
    guardrails::detect_prompt_injection,
    intent::{AgentAnalysisInput, AgentAnalysisOutput, RefundIntentDecision, TurnRole},
    service::{
        InjectionDisposition, RefundAgent, build_read_only_tools, check_injection_disposition,
        finalize_analysis, record_analysis_audit,
    },
    tools::{CheckRefundPolicyArgs, CheckRefundPolicyTool, LookupOrderArgs, LookupOrderTool},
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

#[cfg(test)]
mod tests {
    use super::*;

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
}
