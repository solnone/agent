//! Activity-level unit tests verifying two-phase refund execution and timeout reconciliation.

mod common;

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use domain::{
    ApprovalDecisionKind, ApprovalStatus, ApprovalTaskRepository, AuditLogRepository,
    CaseAttachmentRepository, DomainError, EligibilityOutcome, GatewayRefundRequest, LineNotifier,
    OrderRepository, OrderStatus, PaymentGateway, RefundCaseRepository, RefundCaseStatus,
    RefundTransactionRepository, RefundTxStatus, canonical_provider_idempotency_key,
};
use infrastructure::FaultMode;
use temporalio_sdk::testing::ActivityEnvironment;
use uuid::Uuid;
use workflows::{
    RefundActivities,
    types::{
        ApplyHumanDecisionInput, EscalateApprovalInput, EvaluateCaseInput, EvaluateCaseOutput,
        ExecuteRefundActivityInput, ExecuteRefundActivityOutput, IngestLineImageInput,
        IngestLineImageOutput, MarkCaseTerminalInput, NotifyCustomerInput,
        ReconcileRefundActivityInput, ReconcileRefundActivityOutput,
    },
};

fn eval_input(tag: &str, order_no: &str, requested_minor: i64) -> EvaluateCaseInput {
    EvaluateCaseInput {
        workflow_id: format!("wf-{tag}"),
        run_id: format!("run-{tag}"),
        trace_id: format!("trace-{tag}"),
        customer_line_id: "U-DEMO-CUSTOMER".to_owned(),
        existing_case_id: None,
        order_no: order_no.to_owned(),
        requested_minor: Some(requested_minor),
        reason: format!("{tag} reason"),
        customer_summary: format!("{tag} summary"),
        approval_sla_secs: 60,
        evaluated_at: None,
        traceparent: None,
    }
}

fn exec_input(tag: &str, eval: &EvaluateCaseOutput) -> ExecuteRefundActivityInput {
    ExecuteRefundActivityInput {
        workflow_id: format!("wf-{tag}"),
        trace_id: format!("trace-{tag}"),
        case_id: eval.case_id,
        order_no: eval.order_no.clone(),
        amount: eval.requested_amount,
        reason: format!("{tag} reason"),
        provider_idempotency_key: canonical_provider_idempotency_key(eval.case_id),
        traceparent: None,
    }
}

fn reconcile_input(
    tag: &str,
    eval: &EvaluateCaseOutput,
    tx_id: Uuid,
) -> ReconcileRefundActivityInput {
    ReconcileRefundActivityInput {
        workflow_id: format!("wf-{tag}"),
        trace_id: format!("trace-{tag}"),
        case_id: eval.case_id,
        order_no: eval.order_no.clone(),
        tx_id,
        fail_on_not_found: false,
        traceparent: None,
    }
}

fn decision_input(
    tag: &str,
    case_id: Uuid,
    task_id: Uuid,
    decision: ApprovalDecisionKind,
    note: Option<&str>,
) -> ApplyHumanDecisionInput {
    ApplyHumanDecisionInput {
        workflow_id: format!("wf-{tag}"),
        trace_id: format!("trace-{tag}"),
        case_id,
        approval_task_id: task_id,
        actor_id: Uuid::new_v4(),
        decision,
        note: note.map(str::to_owned),
        traceparent: None,
    }
}

#[tokio::test]
async fn execute_after_commit_timeout_reconciles_without_double_refund() {
    let harness = common::setup_harness().await.unwrap();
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
                evaluated_at: None,
                traceparent: None,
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
                provider_idempotency_key: canonical_provider_idempotency_key(eval.case_id),
                traceparent: None,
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
                fail_on_not_found: false,
                traceparent: None,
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
    let harness = common::setup_harness().await.unwrap();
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
                evaluated_at: None,
                traceparent: None,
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
        provider_idempotency_key: canonical_provider_idempotency_key(eval.case_id),
        traceparent: None,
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
                fail_on_not_found: false,
                traceparent: None,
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
    let harness = common::setup_harness().await.unwrap();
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
        evaluated_at: None,
        traceparent: None,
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
    let harness = common::setup_harness().await.unwrap();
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
                evaluated_at: None,
                traceparent: None,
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
            traceparent: None,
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

#[tokio::test]
async fn evaluate_case_handles_ineligible_and_idor() {
    let harness = common::setup_harness().await.unwrap();
    let env = ActivityEnvironment::builder()
        .register_activities(harness.activities.clone())
        .build();

    let inelig = env
        .run(
            RefundActivities::evaluate_eligibility_and_prepare_case,
            eval_input("inelig", "ORD-2026-002", 9_999),
        )
        .await
        .unwrap();
    assert!(matches!(
        inelig.eligibility,
        EligibilityOutcome::Ineligible { .. }
    ));
    assert!(inelig.approval_task_id.is_none());
    assert_eq!(
        harness
            .cases
            .find_by_id(inelig.case_id)
            .await
            .unwrap()
            .unwrap()
            .status,
        RefundCaseStatus::AutoRejected
    );

    let mut idor_input = eval_input("idor", "ORD-2026-002", 1_200);
    idor_input.customer_line_id = "U-ATTACKER".to_owned();
    let idor_res = env
        .run(
            RefundActivities::evaluate_eligibility_and_prepare_case,
            idor_input,
        )
        .await;
    assert!(idor_res.is_err());
}

#[tokio::test]
async fn evaluate_case_handles_request_info_reevaluation() {
    let harness = common::setup_harness().await.unwrap();
    let env = ActivityEnvironment::builder()
        .register_activities(harness.activities.clone())
        .build();

    let eval1 = env
        .run(
            RefundActivities::evaluate_eligibility_and_prepare_case,
            eval_input("reqinfo", "ORD-2026-001", 3_500),
        )
        .await
        .unwrap();
    let task1 = eval1.approval_task_id.unwrap();

    env.run(
        RefundActivities::apply_human_decision,
        decision_input(
            "reqinfo",
            eval1.case_id,
            task1,
            ApprovalDecisionKind::RequestInfo,
            Some("請補充照片"),
        ),
    )
    .await
    .unwrap();
    assert_eq!(
        harness
            .cases
            .find_by_id(eval1.case_id)
            .await
            .unwrap()
            .unwrap()
            .status,
        RefundCaseStatus::WaitingCustomerInfo
    );

    let mut reeval_input = eval_input("reqinfo", "ORD-2026-001", 3_100);
    reeval_input.trace_id = "trace-reqinfo-2".to_owned();
    reeval_input.existing_case_id = Some(eval1.case_id);
    reeval_input.reason = "已補齊照片".to_owned();
    let eval2 = env
        .run(
            RefundActivities::evaluate_eligibility_and_prepare_case,
            reeval_input,
        )
        .await
        .unwrap();
    assert_eq!(eval2.case_id, eval1.case_id);
    assert!(eval2.approval_task_id.is_some());
    assert_ne!(eval2.approval_task_id, Some(task1));
    let persisted = harness
        .cases
        .find_by_id(eval1.case_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(persisted.status, RefundCaseStatus::PendingHumanApproval);
    assert_eq!(
        persisted.requested_amount.map(domain::Money::minor),
        Some(3_100)
    );
    assert_eq!(persisted.reason.as_deref(), Some("已補齊照片"));
}

#[tokio::test]
async fn apply_human_decision_handles_approve_and_idempotent_replay() {
    let harness = common::setup_harness().await.unwrap();
    let env = ActivityEnvironment::builder()
        .register_activities(harness.activities.clone())
        .build();

    let eval_approve = env
        .run(
            RefundActivities::evaluate_eligibility_and_prepare_case,
            eval_input("app", "ORD-2026-001", 3_500),
        )
        .await
        .unwrap();
    let task_id = eval_approve.approval_task_id.unwrap();

    let approve_input = decision_input(
        "app",
        eval_approve.case_id,
        task_id,
        ApprovalDecisionKind::Approve,
        Some("ok"),
    );
    env.run(
        RefundActivities::apply_human_decision,
        approve_input.clone(),
    )
    .await
    .unwrap();
    env.run(RefundActivities::apply_human_decision, approve_input)
        .await
        .unwrap();

    assert_eq!(
        harness
            .approvals
            .find_by_id(task_id)
            .await
            .unwrap()
            .unwrap()
            .status,
        ApprovalStatus::Approved
    );
    assert_eq!(
        harness
            .cases
            .find_by_id(eval_approve.case_id)
            .await
            .unwrap()
            .unwrap()
            .status,
        RefundCaseStatus::RefundExecuting
    );
}

#[tokio::test]
async fn apply_human_decision_rejects_conflicting_decision_without_transitioning_case() {
    let harness = common::setup_harness().await.unwrap();
    let env = ActivityEnvironment::builder()
        .register_activities(harness.activities.clone())
        .build();

    let eval_req = env
        .run(
            RefundActivities::evaluate_eligibility_and_prepare_case,
            eval_input("conf", "ORD-2026-001", 3_500),
        )
        .await
        .unwrap();
    let task_id = eval_req.approval_task_id.unwrap();

    // Reviewer 1 requests more info first -> task closed as REQUEST_INFO and case waits.
    env.run(
        RefundActivities::apply_human_decision,
        decision_input(
            "conf",
            eval_req.case_id,
            task_id,
            ApprovalDecisionKind::RequestInfo,
            Some("need receipt"),
        ),
    )
    .await
    .unwrap();

    // A stale/conflicting Approve on the same task_id must fail non-retryably and
    // leave the case in WaitingCustomerInfo instead of transitioning to RefundExecuting.
    let err = env
        .run(
            RefundActivities::apply_human_decision,
            decision_input(
                "conf",
                eval_req.case_id,
                task_id,
                ApprovalDecisionKind::Approve,
                Some("stale approve"),
            ),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            temporalio_sdk::testing::ActivityEnvironmentError::Activity(
                temporalio_sdk::activities::ActivityError::Application(ref app)
            ) if app.is_non_retryable()
        ),
        "expected non-retryable conflict error, got {err:?}"
    );
    assert_eq!(
        harness
            .cases
            .find_by_id(eval_req.case_id)
            .await
            .unwrap()
            .unwrap()
            .status,
        RefundCaseStatus::WaitingCustomerInfo
    );
}

#[tokio::test]
async fn apply_human_decision_handles_reject() {
    let harness = common::setup_harness().await.unwrap();
    let env = ActivityEnvironment::builder()
        .register_activities(harness.activities.clone())
        .build();

    let eval_reject = env
        .run(
            RefundActivities::evaluate_eligibility_and_prepare_case,
            eval_input("rej", "ORD-2026-003", 25_000),
        )
        .await
        .unwrap();
    let task_id = eval_reject.approval_task_id.unwrap();

    env.run(
        RefundActivities::apply_human_decision,
        decision_input(
            "rej",
            eval_reject.case_id,
            task_id,
            ApprovalDecisionKind::Reject,
            Some("policy rejected"),
        ),
    )
    .await
    .unwrap();

    assert_eq!(
        harness
            .approvals
            .find_by_id(task_id)
            .await
            .unwrap()
            .unwrap()
            .status,
        ApprovalStatus::Rejected
    );
    assert_eq!(
        harness
            .cases
            .find_by_id(eval_reject.case_id)
            .await
            .unwrap()
            .unwrap()
            .status,
        RefundCaseStatus::HumanRejected
    );
}

#[tokio::test]
async fn execute_hard_decline_and_replay_skip_gateway() {
    let harness = common::setup_harness().await.unwrap();
    let env = ActivityEnvironment::builder()
        .register_activities(harness.activities.clone())
        .build();

    let eval_decl = env
        .run(
            RefundActivities::evaluate_eligibility_and_prepare_case,
            eval_input("decl", "ORD-2026-002", 600),
        )
        .await
        .unwrap();

    harness
        .gateway
        .enqueue_fault(FaultMode::HardDecline("card expired".to_owned()));
    let decl_input = exec_input("decl", &eval_decl);
    let out_decl = env
        .run(RefundActivities::execute_refund_payment, decl_input.clone())
        .await
        .unwrap();
    let ExecuteRefundActivityOutput::HardDeclined { tx_id, reason } = out_decl else {
        panic!("expected HardDeclined, got {out_decl:?}");
    };
    assert_eq!(reason, "card expired");
    assert_eq!(
        harness
            .refund_txs
            .find_by_id(tx_id)
            .await
            .unwrap()
            .unwrap()
            .status,
        RefundTxStatus::Failed
    );
    assert_eq!(
        harness
            .cases
            .find_by_id(eval_decl.case_id)
            .await
            .unwrap()
            .unwrap()
            .status,
        RefundCaseStatus::FailedManualReview
    );
    let calls_before = harness.gateway.total_execute_calls();
    assert!(matches!(
        env.run(RefundActivities::execute_refund_payment, decl_input)
            .await
            .unwrap(),
        ExecuteRefundActivityOutput::HardDeclined { .. }
    ));
    assert_eq!(harness.gateway.total_execute_calls(), calls_before);
}

#[tokio::test]
async fn execute_success_replay_and_reconcile_already_succeeded() {
    let harness = common::setup_harness().await.unwrap();
    let env = ActivityEnvironment::builder()
        .register_activities(harness.activities.clone())
        .build();

    let eval_ok = env
        .run(
            RefundActivities::evaluate_eligibility_and_prepare_case,
            eval_input("ok", "ORD-2026-002", 600),
        )
        .await
        .unwrap();
    let ok_input = exec_input("ok", &eval_ok);
    let ExecuteRefundActivityOutput::Succeeded {
        tx_id: ok_tx_id,
        provider_tx_id,
        ..
    } = env
        .run(RefundActivities::execute_refund_payment, ok_input.clone())
        .await
        .unwrap()
    else {
        panic!("expected Succeeded");
    };
    let calls_after_ok = harness.gateway.total_execute_calls();
    assert!(matches!(
        env.run(RefundActivities::execute_refund_payment, ok_input)
            .await
            .unwrap(),
        ExecuteRefundActivityOutput::Succeeded {
            provider_tx_id: ref p,
            ..
        } if p == &provider_tx_id
    ));
    assert_eq!(harness.gateway.total_execute_calls(), calls_after_ok);
    assert_eq!(
        env.run(
            RefundActivities::reconcile_refund_payment,
            reconcile_input("ok", &eval_ok, ok_tx_id),
        )
        .await
        .unwrap(),
        ReconcileRefundActivityOutput::ConfirmedSucceeded { provider_tx_id }
    );
}

#[tokio::test]
async fn timeout_unknown_replay_skips_gateway() {
    let harness = common::setup_harness().await.unwrap();
    let env = ActivityEnvironment::builder()
        .register_activities(harness.activities.clone())
        .build();

    let eval_to = env
        .run(
            RefundActivities::evaluate_eligibility_and_prepare_case,
            eval_input("to", "ORD-2026-002", 600),
        )
        .await
        .unwrap();
    harness
        .gateway
        .enqueue_fault(FaultMode::TimeoutBeforeCommit);
    let to_input = exec_input("to", &eval_to);
    assert!(matches!(
        env.run(RefundActivities::execute_refund_payment, to_input.clone())
            .await
            .unwrap(),
        ExecuteRefundActivityOutput::TimeoutUnknown { .. }
    ));
    let calls_after_to = harness.gateway.total_execute_calls();
    assert!(matches!(
        env.run(RefundActivities::execute_refund_payment, to_input)
            .await
            .unwrap(),
        ExecuteRefundActivityOutput::TimeoutUnknown { .. }
    ));
    assert_eq!(harness.gateway.total_execute_calls(), calls_after_to);
}

#[tokio::test]
async fn reconcile_found_failed_marks_manual_review() {
    let harness = common::setup_harness().await.unwrap();
    let env = ActivityEnvironment::builder()
        .register_activities(harness.activities.clone())
        .build();

    let eval_to = env
        .run(
            RefundActivities::evaluate_eligibility_and_prepare_case,
            eval_input("fail-rec", "ORD-2026-002", 600),
        )
        .await
        .unwrap();

    let gw_failed_key = "wf-refund-found-failed";
    harness
        .gateway
        .enqueue_fault(FaultMode::HardDecline("acquirer rejected".to_owned()));
    let _ = harness
        .gateway
        .execute_refund(GatewayRefundRequest {
            provider_idempotency_key: gw_failed_key.to_owned(),
            order_no: "ORD-2026-002".to_owned(),
            amount: eval_to.requested_amount,
            reason: "seed fail".to_owned(),
        })
        .await;
    let tx_unknown = harness
        .refund_txs
        .create_pending(eval_to.case_id, gw_failed_key, eval_to.requested_amount)
        .await
        .unwrap();
    harness
        .refund_txs
        .update_status(
            tx_unknown.id,
            RefundTxStatus::UnknownTimeout,
            None,
            None,
            false,
            None,
        )
        .await
        .unwrap();
    let recon_fail = env
        .run(
            RefundActivities::reconcile_refund_payment,
            reconcile_input("fail-rec", &eval_to, tx_unknown.id),
        )
        .await
        .unwrap();
    assert_eq!(
        recon_fail,
        ReconcileRefundActivityOutput::ConfirmedFailed {
            reason: "acquirer rejected".to_owned()
        }
    );
    assert_eq!(
        harness
            .refund_txs
            .find_by_id(tx_unknown.id)
            .await
            .unwrap()
            .unwrap()
            .status,
        RefundTxStatus::Failed
    );
    assert_eq!(
        harness
            .cases
            .find_by_id(eval_to.case_id)
            .await
            .unwrap()
            .unwrap()
            .status,
        RefundCaseStatus::FailedManualReview
    );
}

#[tokio::test]
async fn notify_line_customer_falls_back_to_push_when_reply_token_fails() {
    struct FailingReplyNotifier {
        pushes: Arc<Mutex<Vec<(String, String)>>>,
    }

    #[async_trait]
    impl LineNotifier for FailingReplyNotifier {
        async fn reply_text(&self, _reply_token: &str, _text: &str) -> Result<(), DomainError> {
            Err(DomainError::Infrastructure("expired token".to_owned()))
        }

        async fn push_text(&self, customer_line_id: &str, text: &str) -> Result<(), DomainError> {
            self.pushes
                .lock()
                .unwrap()
                .push((customer_line_id.to_owned(), text.to_owned()));
            Ok(())
        }
    }

    let mut harness = common::setup_harness().await.unwrap();
    let pushes = Arc::new(Mutex::new(Vec::new()));
    harness.activities.line_notifier = Arc::new(FailingReplyNotifier {
        pushes: pushes.clone(),
    });

    let env = ActivityEnvironment::builder()
        .register_activities(harness.activities)
        .build();

    env.run(
        RefundActivities::notify_line_customer,
        NotifyCustomerInput {
            customer_line_id: "U-1".to_owned(),
            reply_token: Some("expired".to_owned()),
            message: "fallback message".to_owned(),
            outbox: None,
            traceparent: None,
        },
    )
    .await
    .unwrap();

    env.run(
        RefundActivities::notify_line_customer,
        NotifyCustomerInput {
            customer_line_id: "U-1".to_owned(),
            reply_token: None,
            message: "direct push".to_owned(),
            outbox: None,
            traceparent: None,
        },
    )
    .await
    .unwrap();

    let recorded = pushes.lock().unwrap().clone();
    assert_eq!(
        recorded,
        vec![
            ("U-1".to_owned(), "fallback message".to_owned()),
            ("U-1".to_owned(), "direct push".to_owned()),
        ]
    );
}

#[tokio::test]
async fn notify_line_customer_with_outbox_persists_failure_and_dedupes_sent() {
    use domain::{NotificationEventKind, NotificationOutboxRepository, NotificationStatus};
    use std::sync::atomic::{AtomicBool, Ordering};
    use workflows::NotifyOutboxMeta;

    struct FlakyNotifier {
        fail: AtomicBool,
        pushes: Mutex<Vec<String>>,
    }

    #[async_trait]
    impl LineNotifier for FlakyNotifier {
        async fn reply_text(&self, _reply_token: &str, _text: &str) -> Result<(), DomainError> {
            Err(DomainError::Infrastructure("reply expired".to_owned()))
        }

        async fn push_text(&self, _customer_line_id: &str, text: &str) -> Result<(), DomainError> {
            if self.fail.load(Ordering::Acquire) {
                return Err(DomainError::Infrastructure("LINE 503".to_owned()));
            }
            self.pushes.lock().unwrap().push(text.to_owned());
            Ok(())
        }
    }

    let mut harness = common::setup_harness().await.unwrap();
    let flaky = Arc::new(FlakyNotifier {
        fail: AtomicBool::new(true),
        pushes: Mutex::new(Vec::new()),
    });
    harness.activities.line_notifier = flaky.clone();
    let outbox = harness.notification_outbox.clone();

    let env = ActivityEnvironment::builder()
        .register_activities(harness.activities)
        .build();

    let case_id = Uuid::now_v7();
    let dedupe_key = format!("case:{case_id}:REFUND_SUCCEEDED");
    let input = NotifyCustomerInput {
        customer_line_id: "U-OUTBOX-1".to_owned(),
        reply_token: Some("tok-1".to_owned()),
        message: "refund done".to_owned(),
        outbox: Some(NotifyOutboxMeta {
            dedupe_key: dedupe_key.clone(),
            case_id: Some(case_id),
            workflow_id: "wf-outbox-1".to_owned(),
            trace_id: "trace-outbox-1".to_owned(),
            event_kind: NotificationEventKind::RefundSucceeded,
        }),
        traceparent: None,
    };

    // First attempt fails transiently at LINE, persists the row in PENDING with backoff,
    // and returns Ok(()) so Temporal does not immediately double-retry against the outbox.
    env.run(RefundActivities::notify_line_customer, input.clone())
        .await
        .unwrap();
    let failed = outbox
        .find_by_dedupe_key(&dedupe_key)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(failed.status, NotificationStatus::Pending);
    assert_eq!(failed.attempt_count, 1);

    flaky.fail.store(false, Ordering::Release);
    env.run(RefundActivities::notify_line_customer, input.clone())
        .await
        .unwrap();
    let sent = outbox
        .find_by_dedupe_key(&dedupe_key)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(sent.status, NotificationStatus::Sent);
    assert_eq!(sent.delivered_via.as_deref(), Some("LINE_PUSH"));
    assert_eq!(flaky.pushes.lock().unwrap().len(), 1);

    // Calling again with the same dedupe_key must NOT send a duplicate LINE push.
    env.run(RefundActivities::notify_line_customer, input)
        .await
        .unwrap();
    assert_eq!(flaky.pushes.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn partial_refund_retry_after_tx_succeeded_never_double_deducts_order() {
    let harness = common::setup_harness().await.unwrap();
    let env = ActivityEnvironment::builder()
        .register_activities(harness.activities.clone())
        .build();

    let eval = env
        .run(
            RefundActivities::evaluate_eligibility_and_prepare_case,
            eval_input("partial-retry", "ORD-2026-002", 400),
        )
        .await
        .unwrap();

    let exec_in = exec_input("partial-retry", &eval);
    let out1 = env
        .run(RefundActivities::execute_refund_payment, exec_in.clone())
        .await
        .unwrap();
    assert!(matches!(
        out1,
        ExecuteRefundActivityOutput::Succeeded { .. }
    ));

    // Re-running execute_refund_payment (e.g. Temporal retry after commit) must be idempotent
    // and must NOT deduct a second 400 from the remaining 800 balance.
    let out2 = env
        .run(RefundActivities::execute_refund_payment, exec_in)
        .await
        .unwrap();
    assert!(matches!(
        out2,
        ExecuteRefundActivityOutput::Succeeded { .. }
    ));

    let order = harness
        .orders
        .find_by_order_no("ORD-2026-002")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(order.refunded.minor(), 400);
    assert_eq!(order.status, OrderStatus::PartiallyRefunded);
}

#[tokio::test]
async fn worker_reconcile_rejects_gateway_amount_mismatch() {
    let harness = common::setup_harness().await.unwrap();
    let env = ActivityEnvironment::builder()
        .register_activities(harness.activities.clone())
        .build();

    let eval = env
        .run(
            RefundActivities::evaluate_eligibility_and_prepare_case,
            eval_input("amt-mismatch", "ORD-2026-002", 500),
        )
        .await
        .unwrap();

    let mismatched_key = "refund-case-amt-mismatch";
    harness
        .gateway
        .execute_refund(GatewayRefundRequest {
            provider_idempotency_key: mismatched_key.to_owned(),
            order_no: "ORD-2026-002".to_owned(),
            amount: domain::Money::new(900, domain::Currency::Twd).unwrap(),
            reason: "mismatch seed".to_owned(),
        })
        .await
        .unwrap();

    let tx = harness
        .refund_txs
        .create_pending(eval.case_id, mismatched_key, eval.requested_amount)
        .await
        .unwrap();
    harness
        .refund_txs
        .update_status(
            tx.id,
            RefundTxStatus::UnknownTimeout,
            None,
            None,
            false,
            None,
        )
        .await
        .unwrap();

    let err = env
        .run(
            RefundActivities::reconcile_refund_payment,
            reconcile_input("amt-mismatch", &eval, tx.id),
        )
        .await
        .unwrap_err();
    assert!(err.to_string().contains("does not match expected"));
}

#[tokio::test]
async fn ingest_line_image_activity_stores_valid_and_rejects_spoofed_images() {
    let harness = common::setup_harness().await.unwrap();
    let mut png_bytes = b"\x89PNG\r\n\x1A\n".to_vec();
    for (chunk_type, data) in [
        (b"IHDR", &[0u8; 13][..]),
        (b"IDAT", &[1u8, 2, 3, 4][..]),
        (b"IEND", &[][..]),
    ] {
        png_bytes.extend_from_slice(&u32::try_from(data.len()).unwrap().to_be_bytes());
        png_bytes.extend_from_slice(chunk_type);
        png_bytes.extend_from_slice(data);
        png_bytes.extend_from_slice(&[0u8; 4]);
    }
    harness
        .line_content_fetcher
        .insert_content("msg-act-img-ok", "image/png", png_bytes.clone());
    harness.line_content_fetcher.insert_content(
        "msg-act-img-bad",
        "image/png",
        b"<html><script>alert(1)</script></html>".to_vec(),
    );

    let env = ActivityEnvironment::builder()
        .register_activities(harness.activities.clone())
        .build();

    let ok_out = env
        .run(
            RefundActivities::ingest_line_image_attachment,
            IngestLineImageInput {
                trace_id: "trace-img-ok".to_owned(),
                event_id: "evt-img-ok".to_owned(),
                workflow_id: "wf-img-ok".to_owned(),
                case_id: None,
                customer_line_id: "U-DEMO-CUSTOMER".to_owned(),
                message_id: "msg-act-img-ok".to_owned(),
                traceparent: None,
            },
        )
        .await
        .unwrap();
    match ok_out {
        IngestLineImageOutput::Stored {
            attachment_id,
            summary_text,
        } => {
            assert!(summary_text.contains(&attachment_id.to_string()));
            let stored = harness
                .attachments
                .find_by_id(attachment_id)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(stored.content_type, "image/png");
            assert_eq!(stored.case_id, None);
            let logs = harness.audit_logs.list_all_ordered(10).await.unwrap();
            assert!(
                logs.iter()
                    .any(|l| l.action == "LINE_IMAGE_ATTACHMENT_RECEIVED")
            );

            // Evaluating a case on the same workflow links pre-case attachments to that case.
            let eval = env
                .run(
                    RefundActivities::evaluate_eligibility_and_prepare_case,
                    eval_input("img-ok", "ORD-2026-002", 500),
                )
                .await
                .unwrap();
            let linked = harness
                .attachments
                .find_by_id(attachment_id)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(linked.case_id, Some(eval.case_id));
        }
        IngestLineImageOutput::Rejected { reason } => {
            panic!("expected Stored outcome, got Rejected({reason})");
        }
    }

    let bad_out = env
        .run(
            RefundActivities::ingest_line_image_attachment,
            IngestLineImageInput {
                trace_id: "trace-img-bad".to_owned(),
                event_id: "evt-img-bad".to_owned(),
                workflow_id: "wf-img-bad".to_owned(),
                case_id: None,
                customer_line_id: "U-DEMO-CUSTOMER".to_owned(),
                message_id: "msg-act-img-bad".to_owned(),
                traceparent: None,
            },
        )
        .await
        .unwrap();
    assert!(matches!(bad_out, IngestLineImageOutput::Rejected { .. }));
    assert!(
        harness
            .attachments
            .find_by_line_message_id("msg-act-img-bad")
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn mark_case_terminal_preserves_approvals_on_illegal_transition_and_expires_on_terminal() {
    let harness = common::setup_harness().await.unwrap();
    let env = ActivityEnvironment::builder()
        .register_activities(harness.activities.clone())
        .build();

    let eval_review = env
        .run(
            RefundActivities::evaluate_eligibility_and_prepare_case,
            eval_input("term-ord", "ORD-2026-001", 3_500),
        )
        .await
        .unwrap();
    let task_id = eval_review.approval_task_id.unwrap();

    // Illegal PendingHumanApproval -> Expired must fail non-retryably and keep the approval open.
    let err = env
        .run(
            RefundActivities::mark_case_terminal,
            MarkCaseTerminalInput {
                trace_id: "trace-illegal".to_owned(),
                case_id: eval_review.case_id,
                target_status: RefundCaseStatus::Expired,
                reason: "illegal transition".to_owned(),
                traceparent: None,
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        temporalio_sdk::testing::ActivityEnvironmentError::Activity(
            temporalio_sdk::activities::ActivityError::Application(ref app)
        ) if app.is_non_retryable()
    ));
    assert_eq!(
        harness
            .approvals
            .find_by_id(task_id)
            .await
            .unwrap()
            .unwrap()
            .status,
        ApprovalStatus::Pending
    );

    // Escalate, then validly transition EscalatedApproval -> FailedManualReview;
    // the open approval task must now be marked Expired.
    env.run(
        RefundActivities::escalate_approval_task,
        workflows::types::EscalateApprovalInput {
            workflow_id: "wf-term-ord".to_owned(),
            trace_id: "trace-esc".to_owned(),
            case_id: eval_review.case_id,
            approval_task_id: task_id,
            traceparent: None,
        },
    )
    .await
    .unwrap();
    env.run(
        RefundActivities::mark_case_terminal,
        MarkCaseTerminalInput {
            trace_id: "trace-valid-term".to_owned(),
            case_id: eval_review.case_id,
            target_status: RefundCaseStatus::FailedManualReview,
            reason: "escalated timeout".to_owned(),
            traceparent: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(
        harness
            .cases
            .find_by_id(eval_review.case_id)
            .await
            .unwrap()
            .unwrap()
            .status,
        RefundCaseStatus::FailedManualReview
    );
    assert_eq!(
        harness
            .approvals
            .find_by_id(task_id)
            .await
            .unwrap()
            .unwrap()
            .status,
        ApprovalStatus::Expired
    );
}

#[tokio::test]
async fn mark_case_terminal_escalates_executing_and_reconciling_cases() {
    let harness = common::setup_harness().await.unwrap();
    let env = ActivityEnvironment::builder()
        .register_activities(harness.activities.clone())
        .build();

    // Case 1: RefundExecuting -> FailedManualReview
    let eval_exec = env
        .run(
            RefundActivities::evaluate_eligibility_and_prepare_case,
            eval_input("term-exec", "ORD-2026-002", 400),
        )
        .await
        .unwrap();
    env.run(
        RefundActivities::mark_case_terminal,
        MarkCaseTerminalInput {
            trace_id: "trace-term-exec".to_owned(),
            case_id: eval_exec.case_id,
            target_status: RefundCaseStatus::FailedManualReview,
            reason: "payment activity exhausted".to_owned(),
            traceparent: None,
        },
    )
    .await
    .unwrap();
    let case_exec = harness
        .cases
        .find_by_id(eval_exec.case_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(case_exec.status, RefundCaseStatus::FailedManualReview);

    // Case 2: Reconciling -> FailedManualReview
    let eval_rec = env
        .run(
            RefundActivities::evaluate_eligibility_and_prepare_case,
            eval_input("term-rec", "ORD-2026-002", 300),
        )
        .await
        .unwrap();
    let rec_case = harness
        .cases
        .find_by_id(eval_rec.case_id)
        .await
        .unwrap()
        .unwrap();
    harness
        .cases
        .update_status_optimistic(
            rec_case.id,
            rec_case.version,
            RefundCaseStatus::Reconciling,
            None,
        )
        .await
        .unwrap();
    env.run(
        RefundActivities::mark_case_terminal,
        MarkCaseTerminalInput {
            trace_id: "trace-term-rec".to_owned(),
            case_id: eval_rec.case_id,
            target_status: RefundCaseStatus::FailedManualReview,
            reason: "reconcile activity exhausted".to_owned(),
            traceparent: None,
        },
    )
    .await
    .unwrap();
    let updated_rec = harness
        .cases
        .find_by_id(eval_rec.case_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(updated_rec.status, RefundCaseStatus::FailedManualReview);
}

#[tokio::test]
async fn analyze_customer_message_records_progress_heartbeats() {
    use agent::{
        AgentAnalysisInput, AgentAnalysisOutput, AgentAnalysisProgress, AgentError,
        AgentProgressCallback, RefundAgent, RefundIntentDecision,
    };
    use workflows::types::AnalyzeMessageInput;

    struct ProgressReportingAgent;

    #[async_trait]
    impl RefundAgent for ProgressReportingAgent {
        async fn analyze(
            &self,
            _input: AgentAnalysisInput,
        ) -> Result<AgentAnalysisOutput, AgentError> {
            Ok(AgentAnalysisOutput {
                decision: RefundIntentDecision::NeedClarification {
                    missing_fields: vec!["order_no".to_owned()],
                    reply_text: "請提供訂單編號".to_owned(),
                },
                tool_calls: Vec::new(),
                injection_flagged: false,
            })
        }

        async fn analyze_with_progress(
            &self,
            input: AgentAnalysisInput,
            on_progress: Option<AgentProgressCallback>,
        ) -> Result<AgentAnalysisOutput, AgentError> {
            for (stage, turn) in [
                ("rig model call", 0),
                ("tool execution", 0),
                ("rig model call", 1),
            ] {
                if let Some(cb) = &on_progress {
                    cb(AgentAnalysisProgress {
                        stage: stage.to_owned(),
                        turn,
                    });
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            self.analyze(input).await
        }
    }

    let progress = |stage: &str, turn: usize| AgentAnalysisProgress {
        stage: stage.to_owned(),
        turn,
    };

    let mut harness = common::setup_harness().await.unwrap();
    harness.activities.agent = Arc::new(ProgressReportingAgent);

    let heartbeats = Arc::new(Mutex::new(Vec::<AgentAnalysisProgress>::new()));
    let env = ActivityEnvironment::builder()
        .register_activities(harness.activities.clone())
        .on_heartbeat({
            let heartbeats = Arc::clone(&heartbeats);
            move |details| {
                let item = details
                    .downcast::<AgentAnalysisProgress>()
                    .expect("expected AgentAnalysisProgress heartbeat payload");
                heartbeats.lock().unwrap().push(*item);
            }
        })
        .build();

    let output = env
        .run(
            RefundActivities::analyze_customer_message,
            AnalyzeMessageInput {
                analysis_input: AgentAnalysisInput {
                    customer_line_id: "U-DEMO-CUSTOMER".to_owned(),
                    trace_id: "trace-hb".to_owned(),
                    workflow_id: Some("wf-hb".to_owned()),
                    history: Vec::new(),
                    latest_message: "我要退款".to_owned(),
                },
                traceparent: None,
            },
        )
        .await
        .unwrap();

    assert!(matches!(
        output.output.decision,
        RefundIntentDecision::NeedClarification { .. }
    ));

    let recorded = heartbeats.lock().unwrap().clone();
    assert_eq!(recorded.first(), Some(&progress("starting", 0)));
    for expected in [
        progress("rig model call", 0),
        progress("tool execution", 0),
        progress("rig model call", 1),
    ] {
        assert!(
            recorded.contains(&expected),
            "expected heartbeat {expected:?} in {recorded:?}"
        );
    }
}

#[tokio::test]
async fn analyze_customer_message_respects_activity_cancellation() {
    use agent::{AgentAnalysisInput, AgentAnalysisOutput, AgentError, RefundAgent};
    use temporalio_sdk::{activities::ActivityError, testing::ActivityEnvironmentError};
    use tokio::sync::Notify;
    use workflows::types::AnalyzeMessageInput;

    struct HangingAgent {
        started: Arc<Notify>,
    }

    #[async_trait]
    impl RefundAgent for HangingAgent {
        async fn analyze(
            &self,
            _input: AgentAnalysisInput,
        ) -> Result<AgentAnalysisOutput, AgentError> {
            self.started.notify_one();
            std::future::pending().await
        }
    }

    let make_input = |tag: &str| AnalyzeMessageInput {
        analysis_input: AgentAnalysisInput {
            customer_line_id: "U-DEMO-CUSTOMER".to_owned(),
            trace_id: format!("trace-{tag}"),
            workflow_id: Some(format!("wf-{tag}")),
            history: Vec::new(),
            latest_message: "我要退款".to_owned(),
        },
        traceparent: None,
    };

    // 1. Pre-cancelled context returns Cancelled immediately.
    let mut pre_harness = common::setup_harness().await.unwrap();
    let pre_started = Arc::new(Notify::new());
    pre_harness.activities.agent = Arc::new(HangingAgent {
        started: pre_started,
    });
    let pre_env = ActivityEnvironment::builder()
        .register_activities(pre_harness.activities.clone())
        .build();
    pre_env.cancel();
    let pre_res = pre_env
        .run(
            RefundActivities::analyze_customer_message,
            make_input("pre"),
        )
        .await;
    assert!(
        matches!(
            pre_res,
            Err(ActivityEnvironmentError::Activity(
                ActivityError::Cancelled { .. }
            ))
        ),
        "expected pre-cancelled activity error, got {pre_res:?}"
    );

    // 2. Mid-flight cancellation interrupts a hanging LLM call promptly.
    let mut mid_harness = common::setup_harness().await.unwrap();
    let mid_started = Arc::new(Notify::new());
    mid_harness.activities.agent = Arc::new(HangingAgent {
        started: Arc::clone(&mid_started),
    });
    let mid_env = ActivityEnvironment::builder()
        .register_activities(mid_harness.activities.clone())
        .build();
    let (mid_res, ()) = tokio::join!(
        mid_env.run(
            RefundActivities::analyze_customer_message,
            make_input("mid")
        ),
        async {
            mid_started.notified().await;
            mid_env.cancel();
        }
    );
    assert!(
        matches!(
            mid_res,
            Err(ActivityEnvironmentError::Activity(
                ActivityError::Cancelled { .. }
            ))
        ),
        "expected mid-flight cancelled activity error, got {mid_res:?}"
    );
}
