//! Cascading fault-injection tests for `RefundActivities` and live `Temporal` `RefundWorkflow`.

use std::{future::Future, sync::Arc};

use agent::MockRefundAgent;
use domain::{
    AuditLogRepository, OrderRepository, OrderStatus, RefundCaseStatus, RefundPolicyConfig,
};
use infrastructure::{
    FaultMode, InMemoryApprovalTaskRepository, InMemoryAuditLogRepository, InMemoryOrderRepository,
    InMemoryRefundCaseRepository, InMemoryRefundTransactionRepository, InMemoryUserRepository,
    MockLineNotifier, MockPaymentGateway, seed_demo_data, verify_audit_chain,
};
use temporalio_client::{
    Client, WorkflowGetResultOptions, WorkflowIdReusePolicy, WorkflowStartOptions,
};
use temporalio_sdk::{
    Runtime, Worker, WorkerOptions, runtime::RuntimeOptions, testing::ActivityEnvironment,
};
use tokio::task::LocalSet;
use uuid::Uuid;
use workflows::{
    CustomerMessageSignal, RefundActivities, RefundWorkflow, RefundWorkflowInput,
    RefundWorkflowTimings, connect_temporal_client,
    types::{
        EvaluateCaseInput, ExecuteRefundActivityInput, ExecuteRefundActivityOutput,
        ReconcileRefundActivityInput, ReconcileRefundActivityOutput,
    },
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

struct WorkflowChaosHarness {
    activities: RefundActivities,
    orders: Arc<InMemoryOrderRepository>,
    audit_logs: Arc<InMemoryAuditLogRepository>,
    gateway: Arc<MockPaymentGateway>,
}

async fn setup_chaos_harness() -> TestResult<WorkflowChaosHarness> {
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
        cases,
        approvals,
        refund_txs,
        audit_logs: audit_logs.clone(),
        payment_gateway: gateway.clone(),
        line_notifier,
        policy,
    };

    Ok(WorkflowChaosHarness {
        activities,
        orders,
        audit_logs,
        gateway,
    })
}

async fn run_live_chaos<F, Fut>(test_fn: F) -> TestResult
where
    F: FnOnce(Client, String, WorkflowChaosHarness) -> Fut,
    Fut: Future<Output = TestResult>,
{
    let target_url =
        std::env::var("TEMPORAL_TARGET_URL").unwrap_or_else(|_| "http://localhost:7233".to_owned());
    let namespace = std::env::var("TEMPORAL_NAMESPACE").unwrap_or_else(|_| "default".to_owned());
    let task_queue = format!("refund-chaos-{}", Uuid::new_v4());

    let harness = setup_chaos_harness().await?;
    let runtime = Runtime::from_current_tokio(RuntimeOptions::default())?;
    let client = connect_temporal_client(&target_url, &namespace).await?;

    let worker_options = WorkerOptions::new(&task_queue)
        .register_workflow::<RefundWorkflow>()?
        .register_activities(harness.activities.clone())
        .build();
    let mut worker = Worker::new(&runtime, client.clone(), worker_options)?;
    let shutdown = worker.shutdown_handle();

    let local = LocalSet::new();
    local
        .run_until(async move {
            let worker_task = tokio::task::spawn_local(async move { worker.run().await });
            let res = test_fn(client, task_queue, harness).await;
            shutdown();
            let _ = worker_task.await;
            res
        })
        .await
}

#[tokio::test]
async fn activity_cascading_faults_503_before_commit_after_commit_zero_double_refund() {
    let harness = setup_chaos_harness().await.unwrap();
    harness.gateway.enqueue_fault(FaultMode::Transient503);
    harness
        .gateway
        .enqueue_fault(FaultMode::TimeoutBeforeCommit);
    harness.gateway.enqueue_fault(FaultMode::TimeoutAfterCommit);

    let env = ActivityEnvironment::builder()
        .register_activities(harness.activities.clone())
        .build();

    let eval = env
        .run(
            RefundActivities::evaluate_eligibility_and_prepare_case,
            EvaluateCaseInput {
                workflow_id: "wf-chaos-act".to_owned(),
                run_id: "01949cf8-0000-7000-8000-00000000c001".to_owned(),
                trace_id: "trace-chaos-act".to_owned(),
                customer_line_id: "U-DEMO-CUSTOMER".to_owned(),
                existing_case_id: None,
                order_no: "ORD-2026-002".to_owned(),
                requested_minor: Some(1_200),
                reason: "買錯".to_owned(),
                customer_summary: "chaos activity".to_owned(),
                approval_sla_secs: 60,
            },
        )
        .await
        .unwrap();

    let exec_input = ExecuteRefundActivityInput {
        workflow_id: "wf-chaos-act".to_owned(),
        trace_id: "trace-chaos-act".to_owned(),
        case_id: eval.case_id,
        order_no: "ORD-2026-002".to_owned(),
        amount: eval.requested_amount,
        reason: "買錯".to_owned(),
        provider_idempotency_key: format!("wf-refund-{}", eval.case_id),
    };

    // 1. Transient503 returns retryable ActivityError.
    assert!(
        env.run(RefundActivities::execute_refund_payment, exec_input.clone())
            .await
            .is_err()
    );
    assert_eq!(harness.gateway.committed_refund_count(), 0);

    // 2. TimeoutBeforeCommit -> TimeoutUnknown -> reconcile NotFoundSafeToRetry.
    let before = env
        .run(RefundActivities::execute_refund_payment, exec_input.clone())
        .await
        .unwrap();
    let ExecuteRefundActivityOutput::TimeoutUnknown { tx_id, .. } = before else {
        panic!("expected TimeoutUnknown, got {before:?}");
    };
    let rec1 = env
        .run(
            RefundActivities::reconcile_refund_payment,
            ReconcileRefundActivityInput {
                workflow_id: "wf-chaos-act".to_owned(),
                trace_id: "trace-chaos-act".to_owned(),
                case_id: eval.case_id,
                order_no: "ORD-2026-002".to_owned(),
                tx_id,
            },
        )
        .await
        .unwrap();
    assert_eq!(rec1, ReconcileRefundActivityOutput::NotFoundSafeToRetry);

    // 3. TimeoutAfterCommit -> TimeoutUnknown -> reconcile ConfirmedSucceeded.
    let after = env
        .run(RefundActivities::execute_refund_payment, exec_input)
        .await
        .unwrap();
    assert!(matches!(
        after,
        ExecuteRefundActivityOutput::TimeoutUnknown { .. }
    ));
    let rec2 = env
        .run(
            RefundActivities::reconcile_refund_payment,
            ReconcileRefundActivityInput {
                workflow_id: "wf-chaos-act".to_owned(),
                trace_id: "trace-chaos-act".to_owned(),
                case_id: eval.case_id,
                order_no: "ORD-2026-002".to_owned(),
                tx_id,
            },
        )
        .await
        .unwrap();
    assert!(matches!(
        rec2,
        ReconcileRefundActivityOutput::ConfirmedSucceeded { .. }
    ));

    assert_eq!(harness.gateway.committed_refund_count(), 1);
    let order = harness
        .orders
        .find_by_order_no("ORD-2026-002")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(order.status, OrderStatus::Refunded);
    let logs = harness.audit_logs.list_all_ordered(1_000).await.unwrap();
    verify_audit_chain(&logs).unwrap();
}

#[tokio::test]
#[ignore = "requires running Temporal server (docker compose up -d temporal)"]
async fn live_temporal_cascading_faults_503_before_commit_and_after_commit() {
    run_live_chaos(|client, task_queue, harness| async move {
        harness.gateway.enqueue_fault(FaultMode::Transient503);
        harness
            .gateway
            .enqueue_fault(FaultMode::TimeoutBeforeCommit);
        harness.gateway.enqueue_fault(FaultMode::TimeoutAfterCommit);

        let workflow_id = format!("refund-chaos-wf-{}", Uuid::new_v4());
        let start_opts = WorkflowStartOptions::new(&task_queue, &workflow_id)
            .id_reuse_policy(WorkflowIdReusePolicy::AllowDuplicate)
            .build();

        client
            .signal_with_start_workflow(
                RefundWorkflow::run,
                RefundWorkflowInput {
                    customer_line_id: "U-DEMO-CUSTOMER".to_owned(),
                    trace_id: "trace-chaos-wf".to_owned(),
                    timings: RefundWorkflowTimings::fast_for_test(),
                },
                RefundWorkflow::customer_message,
                CustomerMessageSignal {
                    event_id: "evt-chaos-1".to_owned(),
                    text: "我要退款訂單 ORD-2026-002，買錯規格了".to_owned(),
                    reply_token: None,
                },
                start_opts,
            )
            .await?;

        let handle = client.get_workflow_handle::<RefundWorkflow>(&workflow_id);
        let output = handle
            .get_result(WorkflowGetResultOptions::default())
            .await?;

        assert_eq!(output.final_status, RefundCaseStatus::Refunded);
        assert!(output.provider_tx_id.is_some());
        assert_eq!(harness.gateway.committed_refund_count(), 1);

        let order = harness
            .orders
            .find_by_order_no("ORD-2026-002")
            .await?
            .ok_or("ORD-2026-002 missing")?;
        assert_eq!(order.status, OrderStatus::Refunded);

        let logs = harness.audit_logs.list_all_ordered(1_000).await?;
        verify_audit_chain(&logs)?;
        Ok(())
    })
    .await
    .unwrap();
}
