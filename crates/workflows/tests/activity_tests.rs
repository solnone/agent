//! Activity-level unit tests verifying two-phase refund execution and timeout reconciliation.

use std::sync::Arc;

use agent::MockRefundAgent;
use domain::{
    ApprovalStatus, ApprovalTaskRepository, OrderRepository, OrderStatus, RefundCaseRepository,
    RefundCaseStatus, RefundPolicyConfig, RefundTransactionRepository, RefundTxStatus,
};
use infrastructure::{
    FaultMode, InMemoryApprovalTaskRepository, InMemoryAuditLogRepository, InMemoryOrderRepository,
    InMemoryRefundCaseRepository, InMemoryRefundTransactionRepository, InMemoryUserRepository,
    MockLineNotifier, MockPaymentGateway, seed_demo_data,
};
use temporalio_sdk::testing::ActivityEnvironment;
use workflows::{
    RefundActivities,
    types::{
        EscalateApprovalInput, EvaluateCaseInput, ExecuteRefundActivityInput,
        ExecuteRefundActivityOutput, ReconcileRefundActivityInput, ReconcileRefundActivityOutput,
    },
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

struct ActivityTestHarness {
    activities: RefundActivities,
    orders: Arc<InMemoryOrderRepository>,
    cases: Arc<InMemoryRefundCaseRepository>,
    approvals: Arc<InMemoryApprovalTaskRepository>,
    refund_txs: Arc<InMemoryRefundTransactionRepository>,
    gateway: Arc<MockPaymentGateway>,
}

async fn setup_harness() -> TestResult<ActivityTestHarness> {
    let users = Arc::new(InMemoryUserRepository::new());
    let orders = Arc::new(InMemoryOrderRepository::new());
    seed_demo_data(users.as_ref(), orders.as_ref()).await?;

    let cases = Arc::new(InMemoryRefundCaseRepository::new());
    let approvals = Arc::new(InMemoryApprovalTaskRepository::new());
    let refund_txs = Arc::new(InMemoryRefundTransactionRepository::new());
    let audit_logs = Arc::new(InMemoryAuditLogRepository::new());
    let gateway = Arc::new(MockPaymentGateway::new());
    let line_notifier = Arc::new(MockLineNotifier::new());
    let policy = RefundPolicyConfig::default();
    let agent = Arc::new(MockRefundAgent::new(
        orders.clone(),
        cases.clone(),
        audit_logs.clone(),
        policy.clone(),
    ));

    let activities = RefundActivities {
        agent,
        orders: orders.clone(),
        cases: cases.clone(),
        approvals: approvals.clone(),
        refund_txs: refund_txs.clone(),
        audit_logs,
        payment_gateway: gateway.clone(),
        line_notifier,
        policy,
    };

    Ok(ActivityTestHarness {
        activities,
        orders,
        cases,
        approvals,
        refund_txs,
        gateway,
    })
}

#[tokio::test]
async fn execute_after_commit_timeout_reconciles_without_double_refund() {
    let harness = setup_harness().await.unwrap();
    harness.gateway.enqueue_fault(FaultMode::TimeoutAfterCommit);

    let env = ActivityEnvironment::builder()
        .register_activities(harness.activities.clone())
        .build();

    let eval = env
        .run(
            RefundActivities::evaluate_eligibility_and_prepare_case,
            EvaluateCaseInput {
                workflow_id: "wf-act-1".to_owned(),
                run_id: "01949cf8-0000-7000-8000-000000000001".to_owned(),
                trace_id: "trace-act-1".to_owned(),
                customer_line_id: "U-DEMO-CUSTOMER".to_owned(),
                existing_case_id: None,
                order_no: "ORD-2026-002".to_owned(),
                requested_minor: Some(1_200),
                reason: "買錯商品".to_owned(),
                customer_summary: "auto approve test".to_owned(),
                approval_sla_secs: 60,
            },
        )
        .await
        .unwrap();

    let exec = env
        .run(
            RefundActivities::execute_refund_payment,
            ExecuteRefundActivityInput {
                workflow_id: "wf-act-1".to_owned(),
                trace_id: "trace-act-1".to_owned(),
                case_id: eval.case_id,
                order_no: "ORD-2026-002".to_owned(),
                amount: eval.requested_amount,
                reason: "買錯商品".to_owned(),
                provider_idempotency_key: format!("wf-refund-{}", eval.case_id),
            },
        )
        .await
        .unwrap();

    let ExecuteRefundActivityOutput::TimeoutUnknown { tx_id, .. } = exec else {
        panic!("expected TimeoutUnknown, got {exec:?}");
    };
    assert_eq!(harness.gateway.committed_refund_count(), 1);

    let reconciled = env
        .run(
            RefundActivities::reconcile_refund_payment,
            ReconcileRefundActivityInput {
                workflow_id: "wf-act-1".to_owned(),
                trace_id: "trace-act-1".to_owned(),
                case_id: eval.case_id,
                order_no: "ORD-2026-002".to_owned(),
                tx_id,
            },
        )
        .await
        .unwrap();

    assert!(matches!(
        reconciled,
        ReconcileRefundActivityOutput::ConfirmedSucceeded { .. }
    ));
    assert_eq!(harness.gateway.committed_refund_count(), 1);

    let tx = harness.refund_txs.find_by_id(tx_id).await.unwrap().unwrap();
    assert_eq!(tx.status, RefundTxStatus::Succeeded);
    let order = harness
        .orders
        .find_by_order_no("ORD-2026-002")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(order.status, OrderStatus::Refunded);
    assert_eq!(order.refunded.minor(), 1_200);
}

#[tokio::test]
async fn execute_before_commit_timeout_reconciles_safe_retry_once() {
    let harness = setup_harness().await.unwrap();
    harness
        .gateway
        .enqueue_fault(FaultMode::TimeoutBeforeCommit);

    let env = ActivityEnvironment::builder()
        .register_activities(harness.activities.clone())
        .build();

    let eval = env
        .run(
            RefundActivities::evaluate_eligibility_and_prepare_case,
            EvaluateCaseInput {
                workflow_id: "wf-act-2".to_owned(),
                run_id: "01949cf8-0000-7000-8000-000000000002".to_owned(),
                trace_id: "trace-act-2".to_owned(),
                customer_line_id: "U-DEMO-CUSTOMER".to_owned(),
                existing_case_id: None,
                order_no: "ORD-2026-002".to_owned(),
                requested_minor: Some(1_200),
                reason: "買錯商品".to_owned(),
                customer_summary: "auto approve retry test".to_owned(),
                approval_sla_secs: 60,
            },
        )
        .await
        .unwrap();

    let exec_input = ExecuteRefundActivityInput {
        workflow_id: "wf-act-2".to_owned(),
        trace_id: "trace-act-2".to_owned(),
        case_id: eval.case_id,
        order_no: "ORD-2026-002".to_owned(),
        amount: eval.requested_amount,
        reason: "買錯商品".to_owned(),
        provider_idempotency_key: format!("wf-refund-{}", eval.case_id),
    };

    let first = env
        .run(RefundActivities::execute_refund_payment, exec_input.clone())
        .await
        .unwrap();
    let ExecuteRefundActivityOutput::TimeoutUnknown { tx_id, .. } = first else {
        panic!("expected TimeoutUnknown, got {first:?}");
    };
    assert_eq!(harness.gateway.committed_refund_count(), 0);

    let recon = env
        .run(
            RefundActivities::reconcile_refund_payment,
            ReconcileRefundActivityInput {
                workflow_id: "wf-act-2".to_owned(),
                trace_id: "trace-act-2".to_owned(),
                case_id: eval.case_id,
                order_no: "ORD-2026-002".to_owned(),
                tx_id,
            },
        )
        .await
        .unwrap();
    assert_eq!(recon, ReconcileRefundActivityOutput::NotFoundSafeToRetry);

    let retry = env
        .run(RefundActivities::execute_refund_payment, exec_input)
        .await
        .unwrap();
    assert!(matches!(
        retry,
        ExecuteRefundActivityOutput::Succeeded { .. }
    ));
    assert_eq!(harness.gateway.committed_refund_count(), 1);
}

#[tokio::test]
async fn evaluate_case_retry_is_idempotent_and_avoids_duplicate_approval_tasks() {
    let harness = setup_harness().await.unwrap();
    let env = ActivityEnvironment::builder()
        .register_activities(harness.activities.clone())
        .build();

    let eval_input = EvaluateCaseInput {
        workflow_id: "wf-act-retry".to_owned(),
        run_id: "01949cf8-0000-7000-8000-000000000003".to_owned(),
        trace_id: "trace-act-retry".to_owned(),
        customer_line_id: "U-DEMO-CUSTOMER".to_owned(),
        existing_case_id: None,
        order_no: "ORD-2026-001".to_owned(),
        requested_minor: Some(3_500),
        reason: "已經出貨想取消".to_owned(),
        customer_summary: "retry idempotency".to_owned(),
        approval_sla_secs: 60,
    };

    let first = env
        .run(
            RefundActivities::evaluate_eligibility_and_prepare_case,
            eval_input.clone(),
        )
        .await
        .unwrap();
    let second = env
        .run(
            RefundActivities::evaluate_eligibility_and_prepare_case,
            eval_input,
        )
        .await
        .unwrap();

    assert_eq!(first.case_id, second.case_id);
    assert_eq!(first.approval_task_id, second.approval_task_id);
    assert_eq!(harness.approvals.list_pending().await.unwrap().len(), 1);
}

#[tokio::test]
async fn escalate_approval_task_marks_both_task_and_case_escalated() {
    let harness = setup_harness().await.unwrap();
    let env = ActivityEnvironment::builder()
        .register_activities(harness.activities.clone())
        .build();

    let eval = env
        .run(
            RefundActivities::evaluate_eligibility_and_prepare_case,
            EvaluateCaseInput {
                workflow_id: "wf-act-esc".to_owned(),
                run_id: "01949cf8-0000-7000-8000-000000000004".to_owned(),
                trace_id: "trace-act-esc".to_owned(),
                customer_line_id: "U-DEMO-CUSTOMER".to_owned(),
                existing_case_id: None,
                order_no: "ORD-2026-001".to_owned(),
                requested_minor: Some(3_500),
                reason: "SLA 測試".to_owned(),
                customer_summary: "sla test".to_owned(),
                approval_sla_secs: 60,
            },
        )
        .await
        .unwrap();
    let task_id = eval.approval_task_id.unwrap();

    env.run(
        RefundActivities::escalate_approval_task,
        EscalateApprovalInput {
            workflow_id: "wf-act-esc".to_owned(),
            trace_id: "trace-act-esc".to_owned(),
            case_id: eval.case_id,
            approval_task_id: task_id,
        },
    )
    .await
    .unwrap();

    let task = harness
        .approvals
        .find_by_id(task_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(task.status, ApprovalStatus::Escalated);
    let case = harness
        .cases
        .find_by_id(eval.case_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(case.status, RefundCaseStatus::EscalatedApproval);
}
