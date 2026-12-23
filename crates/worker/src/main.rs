//! Binary entrypoint for the Temporal Rust Worker hosting refund workflows and activities.

mod probes;

use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use agent::build_refund_agent;
use anyhow::Context;
use infrastructure::{
    AppConfig, AppEnvironment, NotificationOutboxService, PgApprovalTaskRepository,
    PgAuditLogRepository, PgCaseAttachmentRepository, PgNotificationOutboxRepository,
    PgOrderRepository, PgRefundCaseRepository, PgRefundSettlementRepository,
    PgRefundTransactionRepository, PgUserRepository, build_attachment_storage,
    build_line_content_fetcher, build_line_notifier, build_payment_gateway, connect_database,
    init_tracing_with_file, seed_demo_data, wait_for_shutdown_signal,
};
use metrics_exporter_prometheus::{PrometheusBuilder, PrometheusHandle};
use migration::run_locked_migrations;
use sea_orm::DatabaseConnection;
use temporalio_sdk::{Runtime, Worker, WorkerOptions, runtime::RuntimeOptions};
use tokio::{net::TcpListener, sync::watch};
use tracing::{error, info, warn};
use workflows::{RefundActivities, RefundWorkflow, connect_temporal_client};

use probes::{DbReadinessProbe, WorkerProbeState, build_worker_probe_router};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let config = AppConfig::from_env().context("failed to load worker configuration")?;
    let _log_guard = init_tracing_with_file(config.log_format, "refund-worker", &config.log_file)
        .context("failed to initialize worker logging")?;

    let metrics_handle = PrometheusBuilder::new()
        .install_recorder()
        .context("failed to install worker Prometheus metrics recorder")?;

    let (db, activities) = init_activities(&config).await?;

    let relay_service = Arc::new(NotificationOutboxService::new(
        Arc::clone(&activities.notification_outbox),
        Arc::clone(&activities.line_notifier),
        Arc::clone(&activities.audit_logs),
        format!("worker-outbox-relay-{}", uuid::Uuid::now_v7()),
        config.notification_outbox,
    ));

    let ready = Arc::new(AtomicBool::new(false));
    let (probe_shutdown_tx, probe_shutdown_rx) = watch::channel(false);
    let relay_task = if config.notification_outbox.enabled {
        info!(
            poll_interval_secs = config.notification_outbox.poll_interval_secs,
            batch_size = config.notification_outbox.batch_size,
            max_attempts = config.notification_outbox.max_attempts,
            "starting worker notification outbox relay loop"
        );
        Some(relay_service.spawn_relay_loop(probe_shutdown_rx.clone()))
    } else {
        info!("NOTIFICATION_OUTBOX_ENABLED=false; skipping worker notification outbox relay");
        None
    };
    let probe_task = spawn_probe_server(
        config.worker_metrics_bind_addr.as_deref(),
        Arc::clone(&ready),
        db,
        metrics_handle,
        config.metrics_bearer_token.clone(),
        probe_shutdown_rx,
    )
    .await?;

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
    let ready_for_signal = Arc::clone(&ready);
    tokio::spawn(async move {
        if let Err(err) = wait_for_shutdown_signal().await {
            error!(error = %err, "failed to listen for shutdown signal");
            return;
        }
        info!("shutdown signal received, initiating graceful Temporal worker shutdown");
        // Mark not_ready immediately so orchestrators stop routing traffic while in-flight
        // activities drain; keep /metrics alive until worker.run() finishes.
        ready_for_signal.store(false, Ordering::Release);
        shutdown();
    });

    ready.store(true, Ordering::Release);
    info!(
        temporal_target = %config.temporal_target_url,
        namespace = %config.temporal_namespace,
        task_queue = %config.temporal_task_queue,
        db_max_connections = config.db_pool.max_connections,
        llm_provider = ?config.llm_provider,
        llm_call_timeout_secs = config.llm_call_timeout_secs,
        llm_max_tokens = ?config.llm_max_tokens,
        llm_max_history_turns = config.llm_max_history_turns,
        llm_max_turn_chars = config.llm_max_turn_chars,
        llm_fallback_provider = ?config.llm_fallback_provider,
        "refund-worker started and polling Temporal task queue"
    );

    let run_res = worker
        .run()
        .await
        .context("Temporal worker exited with error");

    ready.store(false, Ordering::Release);
    let _ = probe_shutdown_tx.send(true);
    if let Some(handle) = relay_task {
        let _ = handle.await;
    }
    if let Some(handle) = probe_task {
        let _ = handle.await;
    }

    run_res?;
    info!("refund-worker shut down cleanly");
    Ok(())
}

async fn spawn_probe_server(
    bind_addr: Option<&str>,
    ready: Arc<AtomicBool>,
    db: DatabaseConnection,
    metrics_handle: PrometheusHandle,
    metrics_bearer_token: Option<secrecy::SecretString>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> anyhow::Result<Option<tokio::task::JoinHandle<()>>> {
    let Some(addr) = bind_addr else {
        info!("WORKER_METRICS_BIND_ADDR disabled; skipping worker probe HTTP server");
        return Ok(None);
    };

    let listener = TcpListener::bind(addr)
        .await
        .with_context(|| format!("failed to bind worker probe listener on {addr}"))?;
    let app = build_worker_probe_router(WorkerProbeState {
        ready,
        readiness: Arc::new(DbReadinessProbe::new(db)),
        metrics_handle,
        metrics_bearer_token,
    });
    info!(bind_addr = %addr, "refund-worker probe and metrics server listening");

    let task = tokio::spawn(async move {
        let server = axum::serve(listener, app).with_graceful_shutdown(async move {
            let _ = shutdown_rx.wait_for(|shutting_down| *shutting_down).await;
        });
        if let Err(err) = server.await {
            error!(error = %err, "worker probe HTTP server exited with error");
        }
    });
    Ok(Some(task))
}

async fn init_activities(
    config: &AppConfig,
) -> anyhow::Result<(DatabaseConnection, RefundActivities)> {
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
        PgAuditLogRepository::with_shards(db.clone(), config.audit_chain_shards)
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

    let line_notifier =
        build_line_notifier(config).context("failed to initialize LINE notifier")?;
    let notification_outbox = Arc::new(PgNotificationOutboxRepository::new(db.clone()));
    let line_content_fetcher =
        build_line_content_fetcher(config).context("failed to initialize LINE content fetcher")?;

    let payment_gateway =
        build_payment_gateway(config).context("failed to initialize payment gateway")?;

    let activities = RefundActivities {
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
        notification_outbox,
        notification_config: config.notification_outbox,
        policy,
    };
    Ok((db, activities))
}
