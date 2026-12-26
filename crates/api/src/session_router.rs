//! Multi-session workflow router enabling concurrent per-order refund workflows per LINE customer.

use domain::{DomainError, RefundCase, extract_order_no};
use tracing::{debug, warn};
use workflows::{DEFAULT_REFUND_SESSION_KEY, deterministic_refund_workflow_id};

use crate::state::AppState;

/// Maximum number of concurrent non-terminal refund cases allowed per LINE customer
/// before explicit order references fall back to an existing workflow.
pub const MAX_ACTIVE_CASES_PER_CUSTOMER: usize = 5;

/// Resolves the target `Temporal` workflow ID for an incoming LINE customer text message.
///
/// Returns the default intake workflow ID for `customer_line_id`.
pub fn default_workflow_id(customer_line_id: &str) -> String {
    deterministic_refund_workflow_id(customer_line_id, DEFAULT_REFUND_SESSION_KEY)
}

/// Routing rules:
/// 1. If the message explicitly contains an `ORD-...` order number:
///    - Verify the order exists and belongs to `customer_line_id`; otherwise fall back to an
///      existing awaiting case or the default `active` workflow (preventing spoofed/unbounded spawns).
///    - Reuse the existing open workflow if that order already has a non-terminal case for this customer.
///    - Otherwise, reuse the default `active` workflow if it is currently awaiting initial order intake
///      (`Analyzing` or `WaitingCustomerInfo` with `order_no == None`).
///    - Otherwise, if the customer has reached [`MAX_ACTIVE_CASES_PER_CUSTOMER`], fall back to an
///      existing awaiting case or `active` workflow instead of spawning another concurrent workflow.
///    - Otherwise, start/signal a dedicated order-scoped workflow `refund-{customer_line_id}-{order_no}`.
/// 2. If the message does not contain an order number:
///    - Route to the most recently updated case awaiting customer input (`WaitingCustomerInfo` or `Analyzing`).
///    - Otherwise, fall back to the default `refund-{customer_line_id}-active` workflow.
pub async fn resolve_workflow_id(
    state: &AppState,
    customer_line_id: &str,
    text: &str,
) -> Result<String, DomainError> {
    let default_active_wf = default_workflow_id(customer_line_id);
    let active_cases = state
        .cases
        .list_active_by_customer(customer_line_id)
        .await?;

    if let Some(order_no) = extract_order_no(text) {
        return resolve_for_explicit_order(
            state,
            customer_line_id,
            &order_no,
            &active_cases,
            &default_active_wf,
        )
        .await;
    }

    Ok(fallback_workflow_id(&active_cases, &default_active_wf))
}

fn fallback_workflow_id(active_cases: &[RefundCase], default_active_wf: &str) -> String {
    active_cases
        .iter()
        .find(|case| case.status.is_awaiting_customer_input())
        .map_or_else(
            || default_active_wf.to_owned(),
            |case| case.workflow_id.clone(),
        )
}

async fn resolve_for_explicit_order(
    state: &AppState,
    customer_line_id: &str,
    order_no: &str,
    active_cases: &[RefundCase],
    default_active_wf: &str,
) -> Result<String, DomainError> {
    let Some(order) = state
        .orders
        .find_by_order_no_for_customer(order_no, customer_line_id)
        .await?
    else {
        debug!(
            customer_line_id,
            order_no, "referenced order not found for customer; routing to fallback workflow"
        );
        return Ok(fallback_workflow_id(active_cases, default_active_wf));
    };

    if let Some(existing_case) = active_cases
        .iter()
        .find(|case| case.order_id == Some(order.id))
    {
        return Ok(existing_case.workflow_id.clone());
    }

    if is_unassigned_active_intake(state, default_active_wf).await {
        return Ok(default_active_wf.to_owned());
    }

    if active_cases.len() >= MAX_ACTIVE_CASES_PER_CUSTOMER {
        warn!(
            customer_line_id,
            order_no,
            active_case_count = active_cases.len(),
            max_active = MAX_ACTIVE_CASES_PER_CUSTOMER,
            "active refund case limit reached for customer; routing to fallback workflow"
        );
        metrics::counter!("line_webhook_session_capped_total").increment(1);
        return Ok(fallback_workflow_id(active_cases, default_active_wf));
    }

    Ok(deterministic_refund_workflow_id(customer_line_id, order_no))
}

async fn is_unassigned_active_intake(state: &AppState, default_active_wf: &str) -> bool {
    match state
        .workflow_dispatcher
        .query_status(default_active_wf)
        .await
    {
        Ok(Some(snapshot)) => {
            snapshot.phase.is_awaiting_customer_input() && snapshot.order_no.is_none()
        }
        Ok(None) => false,
        Err(err) => {
            warn!(
                workflow_id = default_active_wf,
                error = %err,
                "failed to inspect default active workflow; routing to order-scoped workflow"
            );
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use domain::{
        CreateRefundCase, Currency, Money, OrderRepository, OrderStatus, RefundCaseRepository,
        RefundCaseStatus, RiskLevel,
    };
    use workflows::WorkflowStatusSnapshot;

    use super::*;

    const TEST_JWT_SECRET: &str = "test-jwt-secret-must-be-at-least-32-bytes-long";
    const TEST_LINE_SECRET: &str = "test-line-secret";
    const CUST: &str = "U-ROUTER-CUST";

    fn sample_snapshot(workflow_id: &str, phase: RefundCaseStatus) -> WorkflowStatusSnapshot {
        WorkflowStatusSnapshot {
            workflow_id: workflow_id.to_owned(),
            customer_line_id: CUST.to_owned(),
            phase,
            case_id: None,
            approval_task_id: None,
            order_no: None,
            requested_amount_minor: None,
            currency: None,
            sla_escalated: false,
            clarification_turns: 1,
            reconcile_attempts: 0,
            pending_message_count: 0,
            last_message: None,
        }
    }

    async fn setup_orders() -> crate::state::InMemoryTestContext {
        let ctx = AppState::in_memory_for_test(TEST_JWT_SECRET, TEST_LINE_SECRET, false).unwrap();
        for no in ["ORD-2026-001", "ORD-2026-002"] {
            ctx.orders
                .create(
                    no,
                    CUST,
                    Money::new(1_500, Currency::Twd).unwrap(),
                    OrderStatus::Paid,
                    None,
                )
                .await
                .unwrap();
        }
        ctx
    }

    async fn create_case(
        ctx: &crate::state::InMemoryTestContext,
        case_no: &str,
        workflow_id: &str,
        order_id: Option<uuid::Uuid>,
        status: RefundCaseStatus,
    ) {
        ctx.cases
            .create(CreateRefundCase {
                case_no: case_no.to_owned(),
                order_id,
                workflow_id: workflow_id.to_owned(),
                customer_line_id: CUST.to_owned(),
                requested_amount: Some(Money::new(1_500, Currency::Twd).unwrap()),
                reason: Some("damaged".to_owned()),
                status,
                risk_level: RiskLevel::High,
                initiator_user_id: None,
            })
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn defaults_to_active_when_no_order_no_and_no_active_cases() {
        let ctx = setup_orders().await;
        let wf = resolve_workflow_id(&ctx.state, CUST, "請問我要怎麼退款？")
            .await
            .unwrap();
        assert_eq!(wf, format!("refund-{CUST}-active"));
    }

    #[tokio::test]
    async fn explicit_order_no_routes_to_order_scoped_workflow() {
        let ctx = setup_orders().await;
        let wf = resolve_workflow_id(&ctx.state, CUST, "我要退 ORD-2026-001 商品瑕疵")
            .await
            .unwrap();
        assert_eq!(wf, format!("refund-{CUST}-ORD-2026-001"));
    }

    #[tokio::test]
    async fn concurrent_order_routes_to_separate_workflow_while_first_awaits_approval() {
        let ctx = setup_orders().await;
        let ord1 = ctx
            .orders
            .find_by_order_no("ORD-2026-001")
            .await
            .unwrap()
            .unwrap();
        create_case(
            &ctx,
            "CASE-1",
            &format!("refund-{CUST}-ORD-2026-001"),
            Some(ord1.id),
            RefundCaseStatus::PendingHumanApproval,
        )
        .await;

        let wf = resolve_workflow_id(&ctx.state, CUST, "另一筆 ORD-2026-002 也想退款")
            .await
            .unwrap();
        assert_eq!(wf, format!("refund-{CUST}-ORD-2026-002"));
    }

    #[tokio::test]
    async fn explicit_order_no_reuses_existing_open_case_on_active_workflow() {
        let ctx = setup_orders().await;
        let ord1 = ctx
            .orders
            .find_by_order_no("ORD-2026-001")
            .await
            .unwrap()
            .unwrap();
        let active_wf = format!("refund-{CUST}-active");
        create_case(
            &ctx,
            "CASE-LEGACY-1",
            &active_wf,
            Some(ord1.id),
            RefundCaseStatus::PendingHumanApproval,
        )
        .await;

        let wf = resolve_workflow_id(&ctx.state, CUST, "查詢 ORD-2026-001 進度")
            .await
            .unwrap();
        assert_eq!(wf, active_wf);
    }

    #[tokio::test]
    async fn explicit_order_no_continues_unassigned_active_intake_workflow() {
        let ctx = setup_orders().await;
        let active_wf = format!("refund-{CUST}-active");
        ctx.workflow_dispatcher.set_status_snapshot(
            &active_wf,
            sample_snapshot(&active_wf, RefundCaseStatus::WaitingCustomerInfo),
        );

        let wf = resolve_workflow_id(&ctx.state, CUST, "ORD-2026-001")
            .await
            .unwrap();
        assert_eq!(wf, active_wf);
    }

    #[tokio::test]
    async fn message_without_order_no_routes_to_most_recent_awaiting_case() {
        let ctx = setup_orders().await;
        let ord1 = ctx
            .orders
            .find_by_order_no("ORD-2026-001")
            .await
            .unwrap()
            .unwrap();
        let ord2 = ctx
            .orders
            .find_by_order_no("ORD-2026-002")
            .await
            .unwrap()
            .unwrap();
        create_case(
            &ctx,
            "CASE-1",
            &format!("refund-{CUST}-ORD-2026-001"),
            Some(ord1.id),
            RefundCaseStatus::PendingHumanApproval,
        )
        .await;
        let ord2_wf = format!("refund-{CUST}-ORD-2026-002");
        create_case(
            &ctx,
            "CASE-2",
            &ord2_wf,
            Some(ord2.id),
            RefundCaseStatus::WaitingCustomerInfo,
        )
        .await;

        let wf = resolve_workflow_id(&ctx.state, CUST, "外包裝破損，這是補充說明")
            .await
            .unwrap();
        assert_eq!(wf, ord2_wf);
    }

    #[tokio::test]
    async fn explicit_order_no_starts_new_workflow_when_active_intake_already_bound_to_other_order()
    {
        let ctx = setup_orders().await;
        let active_wf = format!("refund-{CUST}-active");
        let mut bound_snapshot = sample_snapshot(&active_wf, RefundCaseStatus::WaitingCustomerInfo);
        bound_snapshot.order_no = Some("ORD-2026-001".to_owned());
        ctx.workflow_dispatcher
            .set_status_snapshot(&active_wf, bound_snapshot);

        let wf = resolve_workflow_id(&ctx.state, CUST, "我想退 ORD-2026-002")
            .await
            .unwrap();
        assert_eq!(wf, format!("refund-{CUST}-ORD-2026-002"));
    }

    #[tokio::test]
    async fn nonexistent_or_foreign_order_no_does_not_spawn_order_scoped_workflow() {
        let ctx = setup_orders().await;
        ctx.orders
            .create(
                "ORD-OTHER-001",
                "U-OTHER-CUST",
                Money::new(1_500, Currency::Twd).unwrap(),
                OrderStatus::Paid,
                None,
            )
            .await
            .unwrap();

        let active_wf = format!("refund-{CUST}-active");
        assert_eq!(
            resolve_workflow_id(&ctx.state, CUST, "我要退 ORD-FAKE-999")
                .await
                .unwrap(),
            active_wf
        );
        assert_eq!(
            resolve_workflow_id(&ctx.state, CUST, "我要退 ORD-OTHER-001")
                .await
                .unwrap(),
            active_wf
        );
    }

    #[tokio::test]
    async fn explicit_order_no_caps_concurrent_active_cases_per_customer() {
        let ctx = AppState::in_memory_for_test(TEST_JWT_SECRET, TEST_LINE_SECRET, false).unwrap();
        for idx in 1..=(MAX_ACTIVE_CASES_PER_CUSTOMER + 1) {
            let order_no = format!("ORD-CAP-{idx:03}");
            let order = ctx
                .orders
                .create(
                    &order_no,
                    CUST,
                    Money::new(1_500, Currency::Twd).unwrap(),
                    OrderStatus::Paid,
                    None,
                )
                .await
                .unwrap();
            if idx <= MAX_ACTIVE_CASES_PER_CUSTOMER {
                create_case(
                    &ctx,
                    &format!("CASE-CAP-{idx}"),
                    &format!("refund-{CUST}-{order_no}"),
                    Some(order.id),
                    RefundCaseStatus::PendingHumanApproval,
                )
                .await;
            }
        }

        // Referencing an already-open case still routes directly to its workflow.
        assert_eq!(
            resolve_workflow_id(&ctx.state, CUST, "查詢 ORD-CAP-002 進度")
                .await
                .unwrap(),
            format!("refund-{CUST}-ORD-CAP-002")
        );

        // Referencing a 6th owned order falls back instead of spawning another concurrent workflow.
        let sixth_order_no = format!("ORD-CAP-{:03}", MAX_ACTIVE_CASES_PER_CUSTOMER + 1);
        assert_eq!(
            resolve_workflow_id(&ctx.state, CUST, &format!("我想退 {sixth_order_no}"))
                .await
                .unwrap(),
            format!("refund-{CUST}-active")
        );
    }
}
