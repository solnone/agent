//! Canonical customer-facing notification message templates shared across layers.

/// Formats the message sent when a refund qualifies for automatic approval.
pub fn refund_auto_approved_message(order_no: &str) -> String {
    format!("您的訂單 {order_no} 退款申請符合自動核准條件，正在為您辦理退款中。")
}

/// Formats the message sent when a refund case enters human review.
pub fn refund_pending_human_review_message(order_no: &str, case_no: &str) -> String {
    format!(
        "已收到您的訂單 {order_no} 退款申請（案件編號 {case_no}），目前由專員人工審核中，完成後將立即通知您。"
    )
}

/// Formats the message sent when a refund fails deterministic eligibility rules.
pub fn refund_auto_rejected_message(order_no: &str, reason: &str) -> String {
    format!("很抱歉，訂單 {order_no} 無法辦理退款：{reason}")
}

/// Formats the message sent when a human reviewer rejects a refund request.
pub fn refund_human_rejected_message(order_no: &str, summary: &str) -> String {
    format!("很抱歉，您的訂單 {order_no} 退款申請經人工審核後未通過：{summary}")
}

/// Formats the message sent when escalated human approval times out.
pub fn refund_approval_timeout_message(order_no: &str) -> String {
    format!("您的訂單 {order_no} 退款人工審核等候逾時，已轉入主管人工處理佇列。")
}

/// Formats the message sent when a refund succeeds at the payment gateway.
pub fn refund_succeeded_message(order_label: &str, provider_tx_id: &str) -> String {
    format!(
        "您的訂單 {order_label} 已完成退款（交易編號 {provider_tx_id}），款項將退回原付款方式。"
    )
}

/// Formats the message sent when the payment gateway permanently declines a refund.
pub fn refund_hard_declined_message(order_no: &str, reason: &str) -> String {
    format!("您的訂單 {order_no} 退款撥款暫時未能完成（原因：{reason}），已轉由財務專員人工處理。")
}

/// Formats the message sent when refund payment activity retries are exhausted.
pub fn refund_payment_retry_exhausted_message(order_no: &str) -> String {
    format!(
        "您的訂單 {order_no} 退款撥款暫時未能完成，已轉請財務專員人工確認，請放心不會重複扣款或漏退。"
    )
}

/// Formats the message sent when reconciliation retry attempts are exhausted.
pub fn refund_reconcile_attempts_exhausted_message(order_no: &str) -> String {
    format!(
        "您的訂單 {order_no} 退款對帳次數達上限，已轉請財務專員人工確認，請放心不會重複扣款或漏退。"
    )
}

/// Formats the message sent when the reconciliation activity fails after retries.
pub fn refund_reconcile_activity_failed_message(order_no: &str) -> String {
    format!(
        "您的訂單 {order_no} 退款對帳暫時未能完成，已轉請財務專員人工確認，請放心不會重複扣款或漏退。"
    )
}

/// Formats the message sent when reconciliation confirms a refund succeeded.
pub fn refund_reconcile_succeeded_message(order_label: &str, provider_tx_id: &str) -> String {
    format!(
        "您的訂單 {order_label} 已透過系統對帳確認退款成功（交易編號 {provider_tx_id}），未發生重複退款。"
    )
}

/// Formats the message sent when reconciliation confirms a refund failed.
pub fn refund_reconcile_failed_message(order_label: &str, reason: &str) -> String {
    format!("您的訂單 {order_label} 退款經對帳確認失敗（{reason}），已轉交人工專員協助。")
}

/// Formats the message sent when finance manually marks a case as refunded.
pub fn manual_resolution_refunded_message(case_no: &str, manual_reference: Option<&str>) -> String {
    let reference = manual_reference.unwrap_or("—");
    format!(
        "您的退款案件 {case_no} 已由財務專員人工完成撥款（憑證編號 {reference}），請留意原付款帳戶入帳通知。"
    )
}

/// Formats the message sent when finance manually closes a case as rejected.
pub fn manual_resolution_rejected_message(case_no: &str, note: Option<&str>) -> String {
    let reason = note.unwrap_or("經人工覆核未通過");
    format!("很抱歉，您的退款案件 {case_no} 經人工覆核後未能辦理退款：{reason}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn workflow_and_gateway_templates_match_expected_copy() {
        assert_eq!(
            refund_auto_approved_message("ORD-1"),
            "您的訂單 ORD-1 退款申請符合自動核准條件，正在為您辦理退款中。"
        );
        assert_eq!(
            refund_pending_human_review_message("ORD-1", "RC-1"),
            "已收到您的訂單 ORD-1 退款申請（案件編號 RC-1），目前由專員人工審核中，完成後將立即通知您。"
        );
        assert_eq!(
            refund_auto_rejected_message("ORD-1", "已超過期限"),
            "很抱歉，訂單 ORD-1 無法辦理退款：已超過期限"
        );
        assert_eq!(
            refund_human_rejected_message("ORD-1", "資格不符"),
            "很抱歉，您的訂單 ORD-1 退款申請經人工審核後未通過：資格不符"
        );
        assert_eq!(
            refund_approval_timeout_message("ORD-1"),
            "您的訂單 ORD-1 退款人工審核等候逾時，已轉入主管人工處理佇列。"
        );
        assert_eq!(
            refund_succeeded_message("ORD-1", "TX-9"),
            "您的訂單 ORD-1 已完成退款（交易編號 TX-9），款項將退回原付款方式。"
        );
        assert_eq!(
            refund_hard_declined_message("ORD-1", "帳戶凍結"),
            "您的訂單 ORD-1 退款撥款暫時未能完成（原因：帳戶凍結），已轉由財務專員人工處理。"
        );
        assert_eq!(
            refund_payment_retry_exhausted_message("ORD-1"),
            "您的訂單 ORD-1 退款撥款暫時未能完成，已轉請財務專員人工確認，請放心不會重複扣款或漏退。"
        );
        assert_eq!(
            refund_reconcile_attempts_exhausted_message("ORD-1"),
            "您的訂單 ORD-1 退款對帳次數達上限，已轉請財務專員人工確認，請放心不會重複扣款或漏退。"
        );
        assert_eq!(
            refund_reconcile_activity_failed_message("ORD-1"),
            "您的訂單 ORD-1 退款對帳暫時未能完成，已轉請財務專員人工確認，請放心不會重複扣款或漏退。"
        );
        assert_eq!(
            refund_reconcile_succeeded_message("ORD-1", "TX-9"),
            "您的訂單 ORD-1 已透過系統對帳確認退款成功（交易編號 TX-9），未發生重複退款。"
        );
        assert_eq!(
            refund_reconcile_failed_message("ORD-1", "查無款項"),
            "您的訂單 ORD-1 退款經對帳確認失敗（查無款項），已轉交人工專員協助。"
        );
    }

    #[test]
    fn manual_resolution_templates_apply_default_fallbacks() {
        assert_eq!(
            manual_resolution_refunded_message("RC-1", Some("REF-123")),
            "您的退款案件 RC-1 已由財務專員人工完成撥款（憑證編號 REF-123），請留意原付款帳戶入帳通知。"
        );
        assert_eq!(
            manual_resolution_refunded_message("RC-1", None),
            "您的退款案件 RC-1 已由財務專員人工完成撥款（憑證編號 —），請留意原付款帳戶入帳通知。"
        );
        assert_eq!(
            manual_resolution_rejected_message("RC-1", Some("資料不完整")),
            "很抱歉，您的退款案件 RC-1 經人工覆核後未能辦理退款：資料不完整"
        );
        assert_eq!(
            manual_resolution_rejected_message("RC-1", None),
            "很抱歉，您的退款案件 RC-1 經人工覆核後未能辦理退款：經人工覆核未通過"
        );
    }
}
