//! Shared test harness for workflow activity, chaos, and live `Temporal` E2E tests.

#![allow(dead_code)]

use std::{future::Future, sync::Arc, time::Duration};

use agent::MockRefundAgent;
use domain::{RefundCaseStatus, RefundPolicyConfig};
use infrastructure::{
    InMemoryApprovalTaskRepository, InMemoryAttachmentStorage, InMemoryAuditLogRepository,
    InMemoryCaseAttachmentRepository, InMemoryNotificationOutboxRepository,
    InMemoryOrderRepository, InMemoryRefundCaseRepository, InMemoryRefundSettlementRepository,
    InMemoryRefundTransactionRepository, InMemoryUserRepository, MockLineContentFetcher,
    MockLineNotifier, MockPaymentGateway, NotificationOutboxConfig, seed_demo_data,
};
use temporalio_client::{
    Client, WorkflowIdReusePolicy, WorkflowQueryOptions, WorkflowStartOptions,
};
use temporalio_sdk::{Runtime, Worker, WorkerOptions, runtime::RuntimeOptions};
use tokio::task::LocalSet;
use uuid::Uuid;
use workflows::{
    CustomerMessageSignal, RefundActivities, RefundWorkflow, RefundWorkflowInput,
    WorkflowStatusSnapshot, connect_temporal_client,
};

pub type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

pub struct WorkflowTestHarness {
    pub activities: RefundActivities,
    pub orders: Arc<InMemoryOrderRepository>,
    pub cases: Arc<InMemoryRefundCaseRepository>,
    pub approvals: Arc<InMemoryApprovalTaskRepository>,
    pub refund_txs: Arc<InMemoryRefundTransactionRepository>,
    pub audit_logs: Arc<InMemoryAuditLogRepository>,
    pub attachments: Arc<InMemoryCaseAttachmentRepository>,
    pub attachment_storage: Arc<InMemoryAttachmentStorage>,
    pub line_content_fetcher: Arc<MockLineContentFetcher>,
    pub gateway: Arc<MockPaymentGateway>,
    pub line_notifier: Arc<MockLineNotifier>,
    pub notification_outbox: Arc<InMemoryNotificationOutboxRepository>,
}

pub struct LiveTemporalContext {
    pub client: Client,
    pub task_queue: String,
    pub harness: WorkflowTestHarness,
}

pub async fn setup_harness() -> TestResult<WorkflowTestHarness> {
    let users = Arc::new(InMemoryUserRepository::new());
    let orders = Arc::new(InMemoryOrderRepository::new());
    seed_demo_data(users.as_ref(), orders.as_ref()).await?;

    let cases = Arc::new(InMemoryRefundCaseRepository::new());
    let approvals = Arc::new(InMemoryApprovalTaskRepository::new());
    let refund_txs = Arc::new(InMemoryRefundTransactionRepository::new());
    let audit_logs = Arc::new(InMemoryAuditLogRepository::new());
    let notification_outbox = Arc::new(InMemoryNotificationOutboxRepository::new());
    let attachments = Arc::new(InMemoryCaseAttachmentRepository::new());
    let attachment_storage = Arc::new(InMemoryAttachmentStorage::new());
    let line_content_fetcher = Arc::new(MockLineContentFetcher::new());
    let settlement = Arc::new(
        InMemoryRefundSettlementRepository::new(
            orders.as_ref().clone(),
            cases.as_ref().clone(),
            refund_txs.as_ref().clone(),
        )
        .with_audit_logs(audit_logs.as_ref().clone())
        .with_notification_outbox(notification_outbox.as_ref().clone()),
    );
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
        settlement,
        audit_logs: audit_logs.clone(),
        attachments: attachments.clone(),
        attachment_storage: attachment_storage.clone(),
        line_content_fetcher: line_content_fetcher.clone(),
        payment_gateway: gateway.clone(),
        line_notifier: line_notifier.clone(),
        notification_outbox: notification_outbox.clone(),
        notification_config: NotificationOutboxConfig::default(),
        policy,
    };

    Ok(WorkflowTestHarness {
        activities,
        orders,
        cases,
        approvals,
        refund_txs,
        audit_logs,
        attachments,
        attachment_storage,
        line_content_fetcher,
        gateway,
        line_notifier,
        notification_outbox,
    })
}

pub async fn run_with_live_worker<F, Fut>(queue_prefix: &str, test_fn: F) -> TestResult
where
    F: FnOnce(LiveTemporalContext) -> Fut,
    Fut: Future<Output = TestResult>,
{
    let harness = setup_harness().await?;
    run_with_live_worker_harness(queue_prefix, harness, test_fn).await
}

pub async fn run_with_live_worker_harness<F, Fut>(
    queue_prefix: &str,
    harness: WorkflowTestHarness,
    test_fn: F,
) -> TestResult
where
    F: FnOnce(LiveTemporalContext) -> Fut,
    Fut: Future<Output = TestResult>,
{
    let target_url =
        std::env::var("TEMPORAL_TARGET_URL").unwrap_or_else(|_| "http://localhost:7233".to_owned());
    let namespace = std::env::var("TEMPORAL_NAMESPACE").unwrap_or_else(|_| "default".to_owned());
    let task_queue = format!("{queue_prefix}-{}", Uuid::new_v4());

    let runtime = Runtime::from_current_tokio(RuntimeOptions::default())?;
    let client = connect_temporal_client(&target_url, &namespace).await?;

    let worker_options = WorkerOptions::new(&task_queue)
        .register_workflow::<RefundWorkflow>()?
        .register_activities(harness.activities.clone())
        .build();
    let mut worker = Worker::new(&runtime, client.clone(), worker_options)?;
    let shutdown = worker.shutdown_handle();

    let ctx = LiveTemporalContext {
        client,
        task_queue,
        harness,
    };

    let local = LocalSet::new();
    local
        .run_until(async move {
            let worker_task = tokio::task::spawn_local(async move { worker.run().await });
            let res = test_fn(ctx).await;
            shutdown();
            match worker_task.await {
                Ok(Ok(())) => {}
                Ok(Err(err)) => {
                    if res.is_ok() {
                        return Err(format!("live Temporal worker exited with error: {err}").into());
                    }
                }
                Err(join_err) => {
                    if res.is_ok() {
                        return Err(
                            format!("live Temporal worker task panicked: {join_err}").into()
                        );
                    }
                }
            }
            res
        })
        .await
}

pub async fn send_customer_signal(
    client: &Client,
    task_queue: &str,
    workflow_id: &str,
    wf_input: &RefundWorkflowInput,
    event_id: &str,
    text: &str,
    reply_token: Option<&str>,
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
                reply_token: reply_token.map(str::to_owned),
                image_message_id: None,
                traceparent: None,
            },
            start_opts,
        )
        .await?;
    Ok(())
}

pub async fn poll_until_phase(
    client: &Client,
    workflow_id: &str,
    target: &[RefundCaseStatus],
) -> TestResult<WorkflowStatusSnapshot> {
    let handle = client.get_workflow_handle::<RefundWorkflow>(workflow_id);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    let mut last_phase = None;
    loop {
        if let Ok(snapshot) = handle
            .query(
                RefundWorkflow::get_status,
                (),
                WorkflowQueryOptions::default(),
            )
            .await
        {
            if target.contains(&snapshot.phase) {
                return Ok(snapshot);
            }
            last_phase = Some(snapshot.phase);
        }
        if tokio::time::Instant::now() >= deadline {
            break;
        }
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
    Err(format!(
        "timed out waiting for workflow {workflow_id} to reach {target:?} (last phase: {last_phase:?})"
    )
    .into())
}
