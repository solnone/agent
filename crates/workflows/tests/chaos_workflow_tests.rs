//! Cascading fault-injection tests for `RefundActivities` and live `Temporal` `RefundWorkflow`.

mod common;

use std::sync::Arc;

use async_trait::async_trait;
use domain::{
    AuditLogRepository, DomainError, LineNotifier, OrderRepository, OrderStatus,
    RefundCaseRepository, RefundCaseStatus,
};
use infrastructure::{FaultMode, verify_audit_chain};
use temporalio_client::WorkflowGetResultOptions;
use temporalio_sdk::testing::ActivityEnvironment;
use uuid::Uuid;
use workflows::{
    RefundActivities, RefundWorkflow, RefundWorkflowInput, RefundWorkflowTimings,
    types::{
        EvaluateCaseInput, ExecuteRefundActivityInput, ExecuteRefundActivityOutput,
        ReconcileRefundActivityInput, ReconcileRefundActivityOutput,
    },
};

#[tokio::test]
async fn activity_cascading_faults_503_before_commit_after_commit_zero_double_refund() {
    let harness = common::setup_harness().await.unwrap();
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
        provider_idempotency_key: domain::canonical_provider_idempotency_key(eval.case_id),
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
    common::run_with_live_worker("refund-chaos", |ctx| async move {
        ctx.harness.gateway.enqueue_fault(FaultMode::Transient503);
        ctx.harness
            .gateway
            .enqueue_fault(FaultMode::TimeoutBeforeCommit);
        ctx.harness
            .gateway
            .enqueue_fault(FaultMode::TimeoutAfterCommit);

        let workflow_id = format!("refund-chaos-wf-{}", Uuid::new_v4());
        let wf_input = RefundWorkflowInput {
            customer_line_id: "U-DEMO-CUSTOMER".to_owned(),
            trace_id: "trace-chaos-wf".to_owned(),
            timings: RefundWorkflowTimings::fast_for_test(),
        };

        common::send_customer_signal(
            &ctx.client,
            &ctx.task_queue,
            &workflow_id,
            &wf_input,
            "evt-chaos-1",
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

        let order = ctx
            .harness
            .orders
            .find_by_order_no("ORD-2026-002")
            .await?
            .ok_or("ORD-2026-002 missing")?;
        assert_eq!(order.status, OrderStatus::Refunded);

        let logs = ctx.harness.audit_logs.list_all_ordered(1_000).await?;
        verify_audit_chain(&logs)?;
        Ok(())
    })
    .await
    .unwrap();
}

#[tokio::test]
#[ignore = "requires running Temporal server (docker compose up -d temporal)"]
async fn live_temporal_payment_activity_exhausted_escalates_case_to_failed_manual_review() {
    common::run_with_live_worker("refund-pay-exhaust", |ctx| async move {
        // Exhaust all 3 retry attempts of execute_refund_payment with Transient503.
        for _ in 0..3 {
            ctx.harness.gateway.enqueue_fault(FaultMode::Transient503);
        }

        let workflow_id = format!("refund-pay-exhaust-wf-{}", Uuid::new_v4());
        let wf_input = RefundWorkflowInput {
            customer_line_id: "U-DEMO-CUSTOMER".to_owned(),
            trace_id: "trace-pay-exhaust".to_owned(),
            timings: RefundWorkflowTimings::fast_for_test(),
        };

        common::send_customer_signal(
            &ctx.client,
            &ctx.task_queue,
            &workflow_id,
            &wf_input,
            "evt-pay-exhaust-1",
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

        assert_eq!(output.final_status, RefundCaseStatus::FailedManualReview);
        let case_id = output.case_id.ok_or("missing case_id")?;
        let case = ctx
            .harness
            .cases
            .find_by_id(case_id)
            .await?
            .ok_or("missing persisted case")?;
        assert_eq!(case.status, RefundCaseStatus::FailedManualReview);
        assert_eq!(ctx.harness.gateway.committed_refund_count(), 0);
        Ok(())
    })
    .await
    .unwrap();
}

#[tokio::test]
#[ignore = "requires running Temporal server (docker compose up -d temporal)"]
async fn live_temporal_notification_failure_does_not_fail_completed_refund_workflow() {
    struct AlwaysFailingLineNotifier;

    #[async_trait]
    impl LineNotifier for AlwaysFailingLineNotifier {
        async fn reply_text(&self, _reply_token: &str, _text: &str) -> Result<(), DomainError> {
            Err(DomainError::Infrastructure("LINE reply outage".to_owned()))
        }

        async fn push_text(&self, _customer_line_id: &str, _text: &str) -> Result<(), DomainError> {
            Err(DomainError::Infrastructure("LINE push outage".to_owned()))
        }
    }

    let mut harness = common::setup_harness().await.unwrap();
    harness.activities.line_notifier = Arc::new(AlwaysFailingLineNotifier);

    common::run_with_live_worker_harness("refund-notify-fail", harness, |ctx| async move {
        let workflow_id = format!("refund-notify-fail-wf-{}", Uuid::new_v4());
        let wf_input = RefundWorkflowInput {
            customer_line_id: "U-DEMO-CUSTOMER".to_owned(),
            trace_id: "trace-notify-fail".to_owned(),
            timings: RefundWorkflowTimings::fast_for_test(),
        };

        common::send_customer_signal(
            &ctx.client,
            &ctx.task_queue,
            &workflow_id,
            &wf_input,
            "evt-notify-fail-1",
            "我要退款訂單 ORD-2026-002，買錯規格了",
            Some("reply-notify-fail"),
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
        let order = ctx
            .harness
            .orders
            .find_by_order_no("ORD-2026-002")
            .await?
            .ok_or("ORD-2026-002 missing")?;
        assert_eq!(order.status, OrderStatus::Refunded);

        // Verify the failed refund notification is durably retained in the outbox and can be
        // delivered asynchronously once LINE recovers.
        let case_id = output.case_id.ok_or("missing case_id")?;
        let entries = domain::NotificationOutboxRepository::list_by_case(
            ctx.harness.notification_outbox.as_ref(),
            case_id,
        )
        .await?;
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].status, domain::NotificationStatus::Pending);
        assert_eq!(
            entries[0].event_kind,
            domain::NotificationEventKind::RefundSucceeded
        );
        assert!(entries[0].attempt_count >= 1);

        let recovered_notifier = Arc::new(infrastructure::MockLineNotifier::new());
        let relay = infrastructure::NotificationOutboxService::new(
            ctx.harness.notification_outbox.clone(),
            recovered_notifier.clone(),
            ctx.harness.audit_logs.clone(),
            "chaos-recovery-relay",
            infrastructure::NotificationOutboxConfig::default(),
        );
        let entry_id = entries[0].id;
        domain::NotificationOutboxRepository::requeue_for_retry(
            ctx.harness.notification_outbox.as_ref(),
            entry_id,
            chrono::Utc::now(),
            3,
        )
        .await?;
        let batch = relay.process_due_batch().await?;
        assert_eq!(batch.sent, 1);
        assert_eq!(recovered_notifier.messages().len(), 1);
        let final_entry = domain::NotificationOutboxRepository::find_by_id(
            ctx.harness.notification_outbox.as_ref(),
            entry_id,
        )
        .await?
        .ok_or("missing outbox entry")?;
        assert_eq!(final_entry.status, domain::NotificationStatus::Sent);
        Ok(())
    })
    .await
    .unwrap();
}

#[tokio::test]
#[ignore = "requires running Temporal server (docker compose up -d temporal)"]
async fn live_temporal_llm_outage_degrades_gracefully_and_recovers_on_retry() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use agent::{
        AgentAnalysisInput, AgentAnalysisOutput, AgentError, MockRefundAgent, RefundAgent,
    };

    struct FlakyRefundAgent {
        failures_remaining: AtomicUsize,
        inner: MockRefundAgent,
    }

    #[async_trait]
    impl RefundAgent for FlakyRefundAgent {
        async fn analyze(
            &self,
            input: AgentAnalysisInput,
        ) -> Result<AgentAnalysisOutput, AgentError> {
            let remaining = self.failures_remaining.load(Ordering::Acquire);
            if remaining > 0
                && self
                    .failures_remaining
                    .compare_exchange(
                        remaining,
                        remaining - 1,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    )
                    .is_ok()
            {
                return Err(AgentError::Provider(
                    "rig model call timed out after 45s".to_owned(),
                ));
            }
            self.inner.analyze(input).await
        }
    }

    let mut harness = common::setup_harness().await.unwrap();
    let mock = MockRefundAgent::new(
        harness.orders.clone(),
        harness.cases.clone(),
        harness.audit_logs.clone(),
        harness.activities.policy.clone(),
    );
    // Exhaust all 4 retry attempts of the first message before recovering on the second message.
    harness.activities.agent = Arc::new(FlakyRefundAgent {
        failures_remaining: AtomicUsize::new(4),
        inner: mock,
    });

    common::run_with_live_worker_harness("refund-llm-outage", harness, |ctx| async move {
        let workflow_id = format!("refund-llm-outage-wf-{}", Uuid::new_v4());
        let wf_input = RefundWorkflowInput {
            customer_line_id: "U-DEMO-CUSTOMER".to_owned(),
            trace_id: "trace-llm-outage".to_owned(),
            timings: RefundWorkflowTimings::fast_for_test(),
        };

        common::send_customer_signal(
            &ctx.client,
            &ctx.task_queue,
            &workflow_id,
            &wf_input,
            "evt-llm-outage-1",
            "我要退款訂單 ORD-2026-002，買錯規格了",
            Some("reply-llm-outage-1"),
        )
        .await?;

        let waiting = common::poll_until_phase(
            &ctx.client,
            &workflow_id,
            &[RefundCaseStatus::WaitingCustomerInfo],
        )
        .await?;
        assert_eq!(waiting.clarification_turns, 0);
        let fallback_msgs = ctx.harness.line_notifier.messages();
        assert!(
            fallback_msgs
                .iter()
                .any(|m| m.text.contains("AI 客服系統較為忙碌")),
            "expected graceful fallback notification, got {fallback_msgs:?}"
        );

        common::send_customer_signal(
            &ctx.client,
            &ctx.task_queue,
            &workflow_id,
            &wf_input,
            "evt-llm-outage-2",
            "再試一次，訂單 ORD-2026-002 買錯規格了",
            Some("reply-llm-outage-2"),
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
        Ok(())
    })
    .await
    .unwrap();
}
