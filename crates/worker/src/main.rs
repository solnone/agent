//! Binary entrypoint for the Temporal Rust Worker hosting refund workflows and activities.

use std::sync::Arc;

use agent::build_refund_agent;
use anyhow::Context;
use domain::{LineNotifier, RefundPolicyConfig};
use infrastructure::{
    AppConfig, AppEnvironment, HttpLineNotifier, MockLineNotifier, MockPaymentGateway,
    PgApprovalTaskRepository, PgAuditLogRepository, PgOrderRepository, PgRefundCaseRepository,
    PgRefundTransactionRepository, PgUserRepository, connect_database, init_tracing,
    seed_demo_data,
};
use migration::{Migrator, MigratorTrait};
use secrecy::ExposeSecret;
use temporalio_sdk::{Runtime, Worker, WorkerOptions, runtime::RuntimeOptions};
use tracing::{error, info};
use workflows::{RefundActivities, RefundWorkflow, connect_temporal_client};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let config = AppConfig::from_env().context("failed to load worker configuration")?;
    init_tracing(config.log_format);

    let db = connect_database(&config)
        .await
        .context("failed to connect worker to PostgreSQL")?;

    Migrator::up(&db, None)
        .await
        .context("failed to run SeaORM database migrations")?;

    let users = Arc::new(PgUserRepository::new(db.clone()));
    let orders = Arc::new(PgOrderRepository::new(db.clone()));
    if config.app_env == AppEnvironment::Development {
        seed_demo_data(users.as_ref(), orders.as_ref())
            .await
            .context("failed to seed development demo data")?;
        info!("development demo users and orders seeded for worker");
    }

    let cases = Arc::new(PgRefundCaseRepository::new(db.clone()));
    let approvals = Arc::new(PgApprovalTaskRepository::new(db.clone()));
    let refund_txs = Arc::new(PgRefundTransactionRepository::new(db.clone()));
    let audit_logs = Arc::new(PgAuditLogRepository::new(db));
    let policy = RefundPolicyConfig::default();

    let agent = build_refund_agent(
        &config,
        orders.clone(),
        cases.clone(),
        audit_logs.clone(),
        policy.clone(),
    )
    .context("failed to initialize LLM RefundAgent")?;

    let line_notifier: Arc<dyn LineNotifier> = if config
        .line_channel_access_token
        .expose_secret()
        .trim()
        .is_empty()
    {
        Arc::new(MockLineNotifier::new())
    } else {
        Arc::new(
            HttpLineNotifier::new(config.line_channel_access_token.clone())
                .context("failed to initialize LINE HTTP notifier")?,
        )
    };

    let activities = RefundActivities {
        agent,
        orders,
        cases,
        approvals,
        refund_txs,
        audit_logs,
        payment_gateway: Arc::new(MockPaymentGateway::new()),
        line_notifier,
        policy,
    };

    let runtime = Runtime::from_current_tokio(RuntimeOptions::default())
        .context("failed to initialize Temporal worker runtime")?;
    let client = connect_temporal_client(&config.temporal_target_url, &config.temporal_namespace)
        .await
        .context("failed to connect worker to Temporal")?;

    let worker_options = WorkerOptions::new(&config.temporal_task_queue)
        .register_workflow::<RefundWorkflow>()
        .context("failed to register RefundWorkflow")?
        .register_activities(activities)
        .build();

    let mut worker = Worker::new(&runtime, client, worker_options)
        .context("failed to create Temporal Worker")?;

    let shutdown = worker.shutdown_handle();
    tokio::spawn(async move {
        if let Err(err) = tokio::signal::ctrl_c().await {
            error!(error = %err, "failed to install Ctrl+C signal handler");
            return;
        }
        info!("Ctrl+C received, initiating graceful Temporal worker shutdown");
        shutdown();
    });

    info!(
        temporal_target = %config.temporal_target_url,
        namespace = %config.temporal_namespace,
        task_queue = %config.temporal_task_queue,
        llm_provider = ?config.llm_provider,
        "refund-worker started and polling Temporal task queue"
    );

    worker
        .run()
        .await
        .context("Temporal worker exited with error")?;

    info!("refund-worker shut down cleanly");
    Ok(())
}
