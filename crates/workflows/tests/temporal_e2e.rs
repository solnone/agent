//! Live `Temporal` worker + client E2E tests (run against `docker compose up -d temporal`).

mod common;

use domain::{
    ApprovalDecisionKind, ApprovalStatus, ApprovalTaskRepository, OrderRepository, OrderStatus,
    RefundCaseStatus,
};
use infrastructure::FaultMode;
use temporalio_client::{
    Client, WorkflowExecuteUpdateOptions, WorkflowFetchHistoryOptions, WorkflowGetResultOptions,
};
use temporalio_sdk::workflow_replayer::{WorkflowReplayer, WorkflowReplayerOptions};
use uuid::Uuid;
use workflows::{HumanDecisionUpdate, RefundWorkflow, RefundWorkflowInput, RefundWorkflowTimings};

async fn replay_server_history(client: &Client, workflow_id: &str) -> common::TestResult {
    let history = client
        .get_workflow_handle::<RefundWorkflow>(workflow_id)
        .fetch_history(WorkflowFetchHistoryOptions::default());
    let options = WorkflowReplayerOptions::new()
        .register_workflow::<RefundWorkflow>()?
        .build();
    WorkflowReplayer::new(options)?
        .replay_workflow(history)
        .await?;
    Ok(())
}

#[tokio::test]
#[ignore = "requires running Temporal server (docker compose up -d temporal)"]
async fn live_temporal_hitl_clarification_approval_and_refund_lifecycle() {
    common::run_with_live_worker("refund-e2e", |ctx| async move {
        let workflow_id = format!("refund-e2e-hitl-{}", Uuid::new_v4());
        let wf_input = RefundWorkflowInput {
            customer_line_id: "U-DEMO-CUSTOMER".to_owned(),
            trace_id: "trace-e2e-hitl".to_owned(),
            timings: RefundWorkflowTimings::fast_for_test(),
            traceparent: None,
        };

        // 1. Ambiguous initial LINE message triggers LLM clarification.
        common::send_customer_signal(
            &ctx.client,
            &ctx.task_queue,
            &workflow_id,
            &wf_input,
            "evt-1",
            "不好意思，這筆訂單還能退款嗎？",
            Some("reply-1"),
        )
        .await?;

        let waiting = common::poll_until_phase(
            &ctx.client,
            &workflow_id,
            &[RefundCaseStatus::WaitingCustomerInfo],
        )
        .await?;
        assert_eq!(waiting.clarification_turns, 1);
        replay_server_history(&ctx.client, &workflow_id).await?;

        // 2. Follow-up LINE message provides order_no + shipping reason -> pauses at PendingHumanApproval.
        let handle = ctx
            .client
            .get_workflow_handle::<RefundWorkflow>(&workflow_id);
        common::send_customer_signal(
            &ctx.client,
            &ctx.task_queue,
            &workflow_id,
            &wf_input,
            "evt-2",
            "訂單編號 ORD-2026-001，已經出貨但想要退款",
            Some("reply-2"),
        )
        .await?;

        let pending = common::poll_until_phase(
            &ctx.client,
            &workflow_id,
            &[RefundCaseStatus::PendingHumanApproval],
        )
        .await?;
        let task_id = pending.approval_task_id.ok_or("missing approval_task_id")?;
        assert_eq!(pending.order_no.as_deref(), Some("ORD-2026-001"));
        replay_server_history(&ctx.client, &workflow_id).await?;

        // 3. Human reviewer approves via Temporal #[update].
        let ack = handle
            .execute_update(
                RefundWorkflow::submit_human_decision,
                HumanDecisionUpdate {
                    task_id,
                    actor_id: Uuid::new_v4(),
                    decision: ApprovalDecisionKind::Approve,
                    note: Some("logistics intercepted parcel".to_owned()),
                    trace_id: None,
                    traceparent: None,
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
            .harness
            .orders
            .find_by_order_no("ORD-2026-001")
            .await?
            .ok_or("ORD-2026-001 missing")?;
        assert_eq!(order.status, OrderStatus::Refunded);
        assert!(ctx.harness.line_notifier.messages().len() >= 3);

        Ok(())
    })
    .await
    .unwrap();
}

#[tokio::test]
#[ignore = "requires running Temporal server (docker compose up -d temporal)"]
async fn live_temporal_sla_escalation_and_update_validator() {
    common::run_with_live_worker("refund-e2e", |ctx| async move {
        let workflow_id = format!("refund-e2e-sla-{}", Uuid::new_v4());
        let mut timings = RefundWorkflowTimings::fast_for_test();
        timings.approval_sla_secs = 1;
        let wf_input = RefundWorkflowInput {
            customer_line_id: "U-DEMO-CUSTOMER".to_owned(),
            trace_id: "trace-e2e-sla".to_owned(),
            timings,
            traceparent: None,
        };

        common::send_customer_signal(
            &ctx.client,
            &ctx.task_queue,
            &workflow_id,
            &wf_input,
            "evt-sla-1",
            "我要退款訂單 ORD-2026-001，因為已經出貨想取消",
            None,
        )
        .await?;

        // Durable SLA timer fires -> EscalatedApproval.
        let escalated = common::poll_until_phase(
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
            .harness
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
                    trace_id: None,
                    traceparent: None,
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
                    trace_id: None,
                    traceparent: None,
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
    common::run_with_live_worker("refund-e2e", |ctx| async move {
        ctx.harness
            .gateway
            .enqueue_fault(FaultMode::TimeoutAfterCommit);

        let workflow_id = format!("refund-e2e-recon-{}", Uuid::new_v4());
        let wf_input = RefundWorkflowInput {
            customer_line_id: "U-DEMO-CUSTOMER".to_owned(),
            trace_id: "trace-e2e-recon".to_owned(),
            timings: RefundWorkflowTimings::fast_for_test(),
            traceparent: None,
        };

        common::send_customer_signal(
            &ctx.client,
            &ctx.task_queue,
            &workflow_id,
            &wf_input,
            "evt-recon-1",
            "我要退款訂單 ORD-2026-002，買錯規格了",
            None,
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
        assert_eq!(ctx.harness.gateway.committed_refund_count(), 1);
        assert_eq!(ctx.harness.gateway.total_execute_calls(), 1);
        replay_server_history(&ctx.client, &workflow_id).await?;
        Ok(())
    })
    .await
    .unwrap();
}

#[tokio::test]
#[ignore = "requires running Temporal server (docker compose up -d temporal)"]
async fn live_temporal_request_info_loop_and_signal_dedup() {
    common::run_with_live_worker("refund-e2e", |ctx| async move {
        let workflow_id = format!("refund-e2e-reqinfo-{}", Uuid::new_v4());
        let wf_input = RefundWorkflowInput {
            customer_line_id: "U-DEMO-CUSTOMER".to_owned(),
            trace_id: "trace-e2e-reqinfo".to_owned(),
            timings: RefundWorkflowTimings::fast_for_test(),
            traceparent: None,
        };

        // Send exact same event_id twice; workflow deduplicates and processes 1 turn.
        for _ in 0..2 {
            common::send_customer_signal(
                &ctx.client,
                &ctx.task_queue,
                &workflow_id,
                &wf_input,
                "evt-req-dup-1",
                "我要退款訂單 ORD-2026-001，已經出貨想退",
                None,
            )
            .await?;
        }

        let first_pending = common::poll_until_phase(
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
                    trace_id: None,
                    traceparent: None,
                },
                WorkflowExecuteUpdateOptions::default(),
            )
            .await?;

        let waiting = common::poll_until_phase(
            &ctx.client,
            &workflow_id,
            &[RefundCaseStatus::WaitingCustomerInfo],
        )
        .await?;
        assert_eq!(waiting.approval_task_id, None);
        assert!(!waiting.sla_escalated);

        common::send_customer_signal(
            &ctx.client,
            &ctx.task_queue,
            &workflow_id,
            &wf_input,
            "evt-req-follow-2",
            "已拒收商品，訂單 ORD-2026-001 麻煩取消出貨並退款",
            None,
        )
        .await?;

        let second_pending = common::poll_until_phase(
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
                    trace_id: None,
                    traceparent: None,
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
