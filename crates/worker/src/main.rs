//! Binary entrypoint for the Temporal Rust Worker hosting refund workflows and activities.

use std::sync::Arc;

use agent::build_refund_agent;
use anyhow::Context;
use domain::LineNotifier;
use infrastructure::{
    AppConfig, AppEnvironment, HttpLineNotifier, MockLineNotifier, PaymentGatewayKind,
    PgApprovalTaskRepository, PgAuditLogRepository, PgCaseAttachmentRepository, PgOrderRepository,
    PgRefundCaseRepository, PgRefundSettlementRepository, PgRefundTransactionRepository,
    PgUserRepository, build_attachment_storage, build_line_content_fetcher, build_payment_gateway,
    connect_database, init_tracing, seed_demo_data,
};
use migration::run_locked_migrations;
use secrecy::ExposeSecret;
use temporalio_sdk::{Runtime, Worker, WorkerOptions, runtime::RuntimeOptions};
use tracing::{error, info, warn};
use workflows::{RefundActivities, RefundWorkflow, connect_temporal_client};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let config = AppConfig::from_env().context("failed to load worker configuration")?;
    init_tracing(config.log_format);

    let activities = init_activities(&config).await?;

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
        if let Err(err) = wait_for_shutdown_signal().await {
            error!(error = %err, "failed to listen for shutdown signal");
            return;
        }
        info!("shutdown signal received, initiating graceful Temporal worker shutdown");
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

async fn init_activities(config: &AppConfig) -> anyhow::Result<RefundActivities> {
    let db = connect_database(config)
        .await
        .context("failed to connect worker to PostgreSQL")?;

    run_locked_migrations(&db)
        .await
        .context("failed to run SeaORM database migrations")?;

    let orders = Arc::new(PgOrderRepository::new(db.clone()));
    if config.app_env == AppEnvironment::Development {
        let users = PgUserRepository::new(db.clone());
        seed_demo_data(&users, orders.as_ref())
            .await
            .context("failed to seed development demo data")?;
        info!("development demo users and orders seeded for worker");
    }

    if config.app_env == AppEnvironment::Production && config.audit_hmac_key.is_none() {
        warn!("AUDIT_HMAC_KEY is not set in production; audit chain is using unkeyed SHA-256");
    }

    let cases = Arc::new(PgRefundCaseRepository::new(db.clone()));
    let approvals = Arc::new(PgApprovalTaskRepository::new(db.clone()));
    let refund_txs = Arc::new(PgRefundTransactionRepository::new(db.clone()));
    let settlement = Arc::new(
        PgRefundSettlementRepository::with_audit_shards(db.clone(), config.audit_chain_shards)
            .with_audit_hmac_key(config.audit_hmac_key.clone()),
    );
    let attachments = Arc::new(PgCaseAttachmentRepository::new(db.clone()));
    let attachment_storage =
        build_attachment_storage(config).context("failed to initialize attachment storage")?;
    let audit_logs = Arc::new(
        PgAuditLogRepository::with_shards(db, config.audit_chain_shards)
            .with_hmac_key(config.audit_hmac_key.clone()),
    );
    let policy = config.refund_policy.clone();

    let agent = build_refund_agent(
        config,
        orders.clone(),
        cases.clone(),
        audit_logs.clone(),
        policy.clone(),
    )
    .context("failed to initialize LLM RefundAgent")?;

    let line_notifier = build_line_notifier(config)?;
    let line_content_fetcher =
        build_line_content_fetcher(config).context("failed to initialize LINE content fetcher")?;

    if config.app_env == AppEnvironment::Production
        && config.payment_gateway_provider == PaymentGatewayKind::Mock
    {
        warn!("MockPaymentGateway is active in production; no real PSP payouts will occur");
    }
    let payment_gateway =
        build_payment_gateway(config).context("failed to initialize payment gateway")?;

    Ok(RefundActivities {
        agent,
        orders,
        cases,
        approvals,
        refund_txs,
        settlement,
        audit_logs,
        attachments,
        attachment_storage,
        line_content_fetcher,
        payment_gateway,
        line_notifier,
        policy,
    })
}

fn build_line_notifier(config: &AppConfig) -> anyhow::Result<Arc<dyn LineNotifier>> {
    if config
        .line_channel_access_token
        .expose_secret()
        .trim()
        .is_empty()
    {
        if config.app_env == AppEnvironment::Production {
            warn!(
                "LINE_CHANNEL_ACCESS_TOKEN is empty in production; falling back to MockLineNotifier"
            );
        }
        return Ok(Arc::new(MockLineNotifier::new()));
    }
    Ok(Arc::new(
        HttpLineNotifier::new(config.line_channel_access_token.clone())
            .context("failed to initialize LINE HTTP notifier")?,
    ))
}

async fn wait_for_shutdown_signal() -> std::io::Result<()> {
    #[cfg(unix)]
    {
        let mut sigterm =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        tokio::select! {
            res = tokio::signal::ctrl_c() => res,
            _ = sigterm.recv() => Ok(()),
        }
    }
    #[cfg(not(unix))]
    {
        tokio::signal::ctrl_c().await
    }
}
