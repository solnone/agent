//! Live `Temporal` worker + client E2E tests (run against `docker compose up -d temporal`).

use std::{future::Future, sync::Arc, time::Duration};

use agent::MockRefundAgent;
use domain::{
    ApprovalDecisionKind, ApprovalStatus, ApprovalTaskRepository, OrderRepository, OrderStatus,
    RefundCaseStatus, RefundPolicyConfig,
};
use infrastructure::{
    FaultMode, InMemoryApprovalTaskRepository, InMemoryAuditLogRepository, InMemoryOrderRepository,
    InMemoryRefundCaseRepository, InMemoryRefundTransactionRepository, InMemoryUserRepository,
    MockLineNotifier, MockPaymentGateway, seed_demo_data,
};
use temporalio_client::{
    Client, WorkflowExecuteUpdateOptions, WorkflowGetResultOptions, WorkflowIdReusePolicy,
    WorkflowQueryOptions, WorkflowStartOptions,
};
use temporalio_sdk::{Runtime, Worker, WorkerOptions, runtime::RuntimeOptions};
use tokio::task::LocalSet;
use uuid::Uuid;
use workflows::{
    CustomerMessageSignal, HumanDecisionUpdate, RefundActivities, RefundWorkflow,
    RefundWorkflowInput, RefundWorkflowTimings, WorkflowStatusSnapshot, connect_temporal_client,
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

struct LiveTemporalContext {
    client: Client,
    task_queue: String,
    orders: Arc<InMemoryOrderRepository>,
    approvals: Arc<InMemoryApprovalTaskRepository>,
    gateway: Arc<MockPaymentGateway>,
    line_notifier: Arc<MockLineNotifier>,
}

async fn run_with_live_worker<F, Fut>(test_fn: F) -> TestResult
where
    F: FnOnce(LiveTemporalContext) -> Fut,
    Fut: Future<Output = TestResult>,
{
    let target_url =
        std::env::var("TEMPORAL_TARGET_URL").unwrap_or_else(|_| "http://localhost:7233".to_owned());
    let namespace = std::env::var("TEMPORAL_NAMESPACE").unwrap_or_else(|_| "default".to_owned());
    let task_queue = format!("refund-e2e-{}", Uuid::new_v4());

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
        approvals: approvals.clone(),
        refund_txs,
        audit_logs,
        payment_gateway: gateway.clone(),
        line_notifier: line_notifier.clone(),
        policy,
    };

    let runtime = Runtime::from_current_tokio(RuntimeOptions::default())?;
    let client = connect_temporal_client(&target_url, &namespace).await?;

    let worker_options = WorkerOptions::new(&task_queue)
        .register_workflow::<RefundWorkflow>()?
        .register_activities(activities)
        .build();
    let mut worker = Worker::new(&runtime, client.clone(), worker_options)?;
    let shutdown = worker.shutdown_handle();

    let ctx = LiveTemporalContext {
        client,
        task_queue,
        orders,
        approvals,
        gateway,
        line_notifier,
    };

    let local = LocalSet::new();
    local
        .run_until(async move {
            let worker_task = tokio::task::spawn_local(async move { worker.run().await });
            let test_res = test_fn(ctx).await;
            shutdown();
            let _ = worker_task.await;
            test_res
        })
        .await
}

async fn poll_until_phase(
    client: &Client,
    workflow_id: &str,
    target: &[RefundCaseStatus],
) -> TestResult<WorkflowStatusSnapshot> {
    let handle = client.get_workflow_handle::<RefundWorkflow>(workflow_id);
    for _ in 0..80 {
        if let Ok(snapshot) = handle
            .query(
                RefundWorkflow::get_status,
                (),
                WorkflowQueryOptions::default(),
            )
            .await
            && target.contains(&snapshot.phase)
        {
            return Ok(snapshot);
        }
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
    Err(format!("timed out waiting for workflow {workflow_id} to reach {target:?}").into())
}

#[tokio::test]
#[ignore = "requires running Temporal server (docker compose up -d temporal)"]
async fn live_temporal_hitl_clarification_approval_and_refund_lifecycle() {
    run_with_live_worker(|ctx| async move {
        let workflow_id = format!("refund-e2e-hitl-{}", Uuid::new_v4());
        let start_opts = WorkflowStartOptions::new(&ctx.task_queue, &workflow_id)
            .id_reuse_policy(WorkflowIdReusePolicy::AllowDuplicate)
            .build();

        let wf_input = RefundWorkflowInput {
            customer_line_id: "U-DEMO-CUSTOMER".to_owned(),
            trace_id: "trace-e2e-hitl".to_owned(),
            timings: RefundWorkflowTimings::fast_for_test(),
        };

        // 1. Ambiguous initial LINE message triggers LLM clarification.
        ctx.client
            .signal_with_start_workflow(
                RefundWorkflow::run,
                wf_input.clone(),
                RefundWorkflow::customer_message,
                CustomerMessageSignal {
                    event_id: "evt-1".to_owned(),
                    text: "不好意思，這筆訂單還能退款嗎？".to_owned(),
                    reply_token: Some("reply-1".to_owned()),
                },
                start_opts.clone(),
            )
            .await?;

        let waiting = poll_until_phase(
            &ctx.client,
            &workflow_id,
            &[RefundCaseStatus::WaitingCustomerInfo],
        )
        .await?;
        assert_eq!(waiting.clarification_turns, 1);

        // 2. Follow-up LINE message provides order_no + shipping reason -> pauses at PendingHumanApproval.
        let handle = ctx
            .client
            .get_workflow_handle::<RefundWorkflow>(&workflow_id);
        ctx.client
            .signal_with_start_workflow(
                RefundWorkflow::run,
                wf_input,
                RefundWorkflow::customer_message,
                CustomerMessageSignal {
                    event_id: "evt-2".to_owned(),
                    text: "訂單編號 ORD-2026-001，已經出貨但想要退款".to_owned(),
                    reply_token: Some("reply-2".to_owned()),
                },
                start_opts,
            )
            .await?;

        let pending = poll_until_phase(
            &ctx.client,
            &workflow_id,
            &[RefundCaseStatus::PendingHumanApproval],
        )
        .await?;
        let task_id = pending.approval_task_id.ok_or("missing approval_task_id")?;
        assert_eq!(pending.order_no.as_deref(), Some("ORD-2026-001"));

        // 3. Human reviewer approves via Temporal #[update].
        let ack = handle
            .execute_update(
                RefundWorkflow::submit_human_decision,
                HumanDecisionUpdate {
                    task_id,
                    actor_id: Uuid::new_v4(),
                    decision: ApprovalDecisionKind::Approve,
                    note: Some("logistics intercepted parcel".to_owned()),
                },
                WorkflowExecuteUpdateOptions::builder()
                    .update_id(format!("approve-{task_id}"))
                    .build(),
            )
            .await?;
        assert!(ack.accepted);

        // 4. Workflow completes Refunded & LINE notifications delivered.
        let output = handle
            .get_result(WorkflowGetResultOptions::default())
            .await?;
        assert_eq!(output.final_status, RefundCaseStatus::Refunded);
        assert!(output.provider_tx_id.is_some());

        let order = ctx
            .orders
            .find_by_order_no("ORD-2026-001")
            .await?
            .ok_or("ORD-2026-001 missing")?;
        assert_eq!(order.status, OrderStatus::Refunded);
        assert!(ctx.line_notifier.messages().len() >= 3);

        Ok(())
    })
    .await
    .unwrap();
}

#[tokio::test]
#[ignore = "requires running Temporal server (docker compose up -d temporal)"]
async fn live_temporal_sla_escalation_and_update_validator() {
    run_with_live_worker(|ctx| async move {
        let workflow_id = format!("refund-e2e-sla-{}", Uuid::new_v4());
        let start_opts = WorkflowStartOptions::new(&ctx.task_queue, &workflow_id)
            .id_reuse_policy(WorkflowIdReusePolicy::AllowDuplicate)
            .build();

        let mut timings = RefundWorkflowTimings::fast_for_test();
        timings.approval_sla_secs = 1;

        ctx.client
            .signal_with_start_workflow(
                RefundWorkflow::run,
                RefundWorkflowInput {
                    customer_line_id: "U-DEMO-CUSTOMER".to_owned(),
                    trace_id: "trace-e2e-sla".to_owned(),
                    timings,
                },
                RefundWorkflow::customer_message,
                CustomerMessageSignal {
                    event_id: "evt-sla-1".to_owned(),
                    text: "我要退款訂單 ORD-2026-001，因為已經出貨想取消".to_owned(),
                    reply_token: None,
                },
                start_opts,
            )
            .await?;

        // Durable SLA timer fires -> EscalatedApproval.
        let escalated = poll_until_phase(
            &ctx.client,
            &workflow_id,
            &[RefundCaseStatus::EscalatedApproval],
        )
        .await?;
        assert!(escalated.sla_escalated);
        let task_id = escalated
            .approval_task_id
            .ok_or("missing approval_task_id")?;
        let task = ctx
            .approvals
            .find_by_id(task_id)
            .await?
            .ok_or("approval task missing")?;
        assert_eq!(task.status, ApprovalStatus::Escalated);

        // Invalid task_id is rejected by #[update_validator].
        let handle = ctx
            .client
            .get_workflow_handle::<RefundWorkflow>(&workflow_id);
        let invalid_res = handle
            .execute_update(
                RefundWorkflow::submit_human_decision,
                HumanDecisionUpdate {
                    task_id: Uuid::new_v4(),
                    actor_id: Uuid::new_v4(),
                    decision: ApprovalDecisionKind::Approve,
                    note: None,
                },
                WorkflowExecuteUpdateOptions::default(),
            )
            .await;
        assert!(invalid_res.is_err());

        // Valid task_id succeeds.
        handle
            .execute_update(
                RefundWorkflow::submit_human_decision,
                HumanDecisionUpdate {
                    task_id,
                    actor_id: Uuid::new_v4(),
                    decision: ApprovalDecisionKind::Approve,
                    note: Some("approved after SLA escalation".to_owned()),
                },
                WorkflowExecuteUpdateOptions::default(),
            )
            .await?;

        let output = handle
            .get_result(WorkflowGetResultOptions::default())
            .await?;
        assert_eq!(output.final_status, RefundCaseStatus::Refunded);
        Ok(())
    })
    .await
    .unwrap();
}

#[tokio::test]
#[ignore = "requires running Temporal server (docker compose up -d temporal)"]
async fn live_temporal_timeout_after_commit_reconciles_with_zero_double_refund() {
    run_with_live_worker(|ctx| async move {
        ctx.gateway.enqueue_fault(FaultMode::TimeoutAfterCommit);

        let workflow_id = format!("refund-e2e-recon-{}", Uuid::new_v4());
        let start_opts = WorkflowStartOptions::new(&ctx.task_queue, &workflow_id)
            .id_reuse_policy(WorkflowIdReusePolicy::AllowDuplicate)
            .build();

        ctx.client
            .signal_with_start_workflow(
                RefundWorkflow::run,
                RefundWorkflowInput {
                    customer_line_id: "U-DEMO-CUSTOMER".to_owned(),
                    trace_id: "trace-e2e-recon".to_owned(),
                    timings: RefundWorkflowTimings::fast_for_test(),
                },
                RefundWorkflow::customer_message,
                CustomerMessageSignal {
                    event_id: "evt-recon-1".to_owned(),
                    text: "我要退款訂單 ORD-2026-002，買錯規格了".to_owned(),
                    reply_token: None,
                },
                start_opts,
            )
            .await?;

        let handle = ctx
            .client
            .get_workflow_handle::<RefundWorkflow>(&workflow_id);
        let output = handle
            .get_result(WorkflowGetResultOptions::default())
            .await?;

        assert_eq!(output.final_status, RefundCaseStatus::Refunded);
        assert!(output.provider_tx_id.is_some());
        assert_eq!(ctx.gateway.committed_refund_count(), 1);
        assert_eq!(ctx.gateway.total_execute_calls(), 1);
        Ok(())
    })
    .await
    .unwrap();
}

async fn send_customer_signal(
    client: &Client,
    task_queue: &str,
    workflow_id: &str,
    wf_input: &RefundWorkflowInput,
    event_id: &str,
    text: &str,
) -> TestResult {
    let start_opts = WorkflowStartOptions::new(task_queue, workflow_id)
        .id_reuse_policy(WorkflowIdReusePolicy::AllowDuplicate)
        .build();
    client
        .signal_with_start_workflow(
            RefundWorkflow::run,
            wf_input.clone(),
            RefundWorkflow::customer_message,
            CustomerMessageSignal {
                event_id: event_id.to_owned(),
                text: text.to_owned(),
                reply_token: None,
            },
            start_opts,
        )
        .await?;
    Ok(())
}

#[tokio::test]
#[ignore = "requires running Temporal server (docker compose up -d temporal)"]
async fn live_temporal_request_info_loop_and_signal_dedup() {
    run_with_live_worker(|ctx| async move {
        let workflow_id = format!("refund-e2e-reqinfo-{}", Uuid::new_v4());
        let wf_input = RefundWorkflowInput {
            customer_line_id: "U-DEMO-CUSTOMER".to_owned(),
            trace_id: "trace-e2e-reqinfo".to_owned(),
            timings: RefundWorkflowTimings::fast_for_test(),
        };

        // Send exact same event_id twice; workflow deduplicates and processes 1 turn.
        for _ in 0..2 {
            send_customer_signal(
                &ctx.client,
                &ctx.task_queue,
                &workflow_id,
                &wf_input,
                "evt-req-dup-1",
                "我要退款訂單 ORD-2026-001，已經出貨想退",
            )
            .await?;
        }

        let first_pending = poll_until_phase(
            &ctx.client,
            &workflow_id,
            &[RefundCaseStatus::PendingHumanApproval],
        )
        .await?;
        assert_eq!(first_pending.clarification_turns, 1);
        let first_task_id = first_pending
            .approval_task_id
            .ok_or("missing first approval_task_id")?;

        let handle = ctx
            .client
            .get_workflow_handle::<RefundWorkflow>(&workflow_id);
        handle
            .execute_update(
                RefundWorkflow::submit_human_decision,
                HumanDecisionUpdate {
                    task_id: first_task_id,
                    actor_id: Uuid::new_v4(),
                    decision: ApprovalDecisionKind::RequestInfo,
                    note: Some("請補充物流追蹤單號或收件狀況".to_owned()),
                },
                WorkflowExecuteUpdateOptions::default(),
            )
            .await?;

        let waiting = poll_until_phase(
            &ctx.client,
            &workflow_id,
            &[RefundCaseStatus::WaitingCustomerInfo],
        )
        .await?;
        assert_eq!(waiting.approval_task_id, None);
        assert!(!waiting.sla_escalated);

        send_customer_signal(
            &ctx.client,
            &ctx.task_queue,
            &workflow_id,
            &wf_input,
            "evt-req-follow-2",
            "已拒收商品，訂單 ORD-2026-001 麻煩取消出貨並退款",
        )
        .await?;

        let second_pending = poll_until_phase(
            &ctx.client,
            &workflow_id,
            &[RefundCaseStatus::PendingHumanApproval],
        )
        .await?;
        let second_task_id = second_pending
            .approval_task_id
            .ok_or("missing second approval_task_id")?;
        assert_ne!(first_task_id, second_task_id);

        handle
            .execute_update(
                RefundWorkflow::submit_human_decision,
                HumanDecisionUpdate {
                    task_id: second_task_id,
                    actor_id: Uuid::new_v4(),
                    decision: ApprovalDecisionKind::Approve,
                    note: Some("confirmed parcel refused".to_owned()),
                },
                WorkflowExecuteUpdateOptions::default(),
            )
            .await?;

        let output = handle
            .get_result(WorkflowGetResultOptions::default())
            .await?;
        assert_eq!(output.final_status, RefundCaseStatus::Refunded);
        Ok(())
    })
    .await
    .unwrap();
}
