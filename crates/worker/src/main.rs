//! Binary entrypoint for the Temporal Rust Worker hosting refund workflows and activities.

mod probes;

use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use agent::build_refund_agent;
use anyhow::Context;
use infrastructure::{
    AUDIT_MONITOR_LEADER_LOCK_KEY, AppConfig, AuditChainMonitor, CoreInfrastructure,
    NotificationOutboxService, PgAdvisoryLeaderLock, PgAuditVerifyCheckpointStore,
    connect_database, init_telemetry, install_prometheus_recorder, wait_for_shutdown_signal,
};
use metrics_exporter_prometheus::PrometheusHandle;
use migration::run_locked_migrations;
use sea_orm::DatabaseConnection;
use temporalio_sdk::{Runtime, Worker, WorkerOptions, runtime::RuntimeOptions};
use tokio::{net::TcpListener, sync::watch};
use tracing::{error, info, warn};
use workflows::{
    RefundActivities, RefundWorkflow, TemporalReadinessProbe, connect_temporal_client,
};

use probes::{
    CompositeReadinessProbe, PgReadinessProbe, ReadinessProbe, WorkerProbeState,
    build_worker_probe_router,
};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let config = AppConfig::from_env().context("failed to load worker configuration")?;
    let _telemetry_guard = init_telemetry(
        config.log_format,
        "refund-worker",
        &config.log_file,
        &config.otel,
    )
    .context("failed to initialize worker telemetry")?;

    let metrics_handle = install_prometheus_recorder()
        .context("failed to install worker Prometheus metrics recorder")?;

    let (db, activities) = init_activities(&config).await?;

    let runtime = Runtime::from_current_tokio(RuntimeOptions::default())
        .context("failed to initialize Temporal worker runtime")?;
    let client = connect_temporal_client(&config.temporal_target_url, &config.temporal_namespace)
        .await
        .context("failed to connect worker to Temporal")?;
    let probe_client = client.clone();

    let worker_options = WorkerOptions::new(&config.temporal_task_queue)
        .graceful_shutdown_period(Duration::from_secs(25))
        .register_workflow::<RefundWorkflow>()
        .context("failed to register RefundWorkflow")?
        .register_activities(activities.clone())
        .build();

    let mut worker = Worker::new(&runtime, client, worker_options)
        .context("failed to create Temporal Worker")?;

    let ready = Arc::new(AtomicBool::new(false));
    let (bg_shutdown_tx, bg_shutdown_rx) = watch::channel(false);
    let (probe_shutdown_tx, probe_shutdown_rx) = watch::channel(false);
    let (relay_task, audit_monitor_task) =
        spawn_background_tasks(&config, &db, &activities, &bg_shutdown_rx);
    let probe_task = spawn_probe_server(
        config.worker_metrics_bind_addr.as_deref(),
        Arc::clone(&ready),
        db,
        probe_client,
        metrics_handle,
        config.metrics_bearer_token.clone(),
        probe_shutdown_rx,
    )
    .await?;

    let shutdown = worker.shutdown_handle();
    let ready_for_signal = Arc::clone(&ready);
    let bg_shutdown_for_signal = bg_shutdown_tx.clone();
    tokio::spawn(async move {
        if let Err(err) = wait_for_shutdown_signal().await {
            error!(error = %err, "failed to listen for shutdown signal");
            return;
        }
        info!("shutdown signal received, initiating graceful Temporal worker shutdown");
        // Mark not_ready immediately and stop background loops from claiming new work
        // in parallel with Temporal draining; keep /metrics alive until worker.run() finishes.
        ready_for_signal.store(false, Ordering::Release);
        let _ = bg_shutdown_for_signal.send(true);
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
    let _ = bg_shutdown_tx.send(true);
    let _ = probe_shutdown_tx.send(true);
    await_shutdown_tasks(
        relay_task,
        audit_monitor_task,
        probe_task,
        Duration::from_secs(10),
    )
    .await;

    run_res?;
    info!("refund-worker shut down cleanly");
    Ok(())
}

async fn await_shutdown_task(
    name: &'static str,
    handle: Option<tokio::task::JoinHandle<()>>,
    timeout: Duration,
) {
    if let Some(handle) = handle
        && tokio::time::timeout(timeout, handle).await.is_err()
    {
        warn!(
            task = name,
            timeout_secs = timeout.as_secs(),
            "worker task did not shut down within timeout"
        );
    }
}

async fn await_shutdown_tasks(
    relay_task: Option<tokio::task::JoinHandle<()>>,
    audit_monitor_task: Option<tokio::task::JoinHandle<()>>,
    probe_task: Option<tokio::task::JoinHandle<()>>,
    timeout: Duration,
) {
    tokio::join!(
        await_shutdown_task("notification_outbox_relay", relay_task, timeout),
        await_shutdown_task("audit_chain_monitor", audit_monitor_task, timeout),
        await_shutdown_task("worker_probe_server", probe_task, timeout),
    );
}

type BackgroundTasks = (
    Option<tokio::task::JoinHandle<()>>,
    Option<tokio::task::JoinHandle<()>>,
);

fn spawn_background_tasks(
    config: &AppConfig,
    db: &DatabaseConnection,
    activities: &RefundActivities,
    shutdown_rx: &watch::Receiver<bool>,
) -> BackgroundTasks {
    let relay_task = if config.notification_outbox.enabled {
        let relay_service = Arc::new(NotificationOutboxService::new(
            Arc::clone(&activities.notification_outbox),
            Arc::clone(&activities.line_notifier),
            Arc::clone(&activities.audit_logs),
            format!("worker-outbox-relay-{}", uuid::Uuid::now_v7()),
            config.notification_outbox,
        ));
        info!(
            poll_interval_secs = config.notification_outbox.poll_interval_secs,
            batch_size = config.notification_outbox.batch_size,
            max_attempts = config.notification_outbox.max_attempts,
            "starting worker notification outbox relay loop"
        );
        Some(relay_service.spawn_relay_loop(shutdown_rx.clone()))
    } else {
        info!("NOTIFICATION_OUTBOX_ENABLED=false; skipping worker notification outbox relay");
        None
    };

    let audit_monitor_task = if config.audit_monitor.enabled {
        info!(
            interval_secs = config.audit_monitor.interval_secs,
            max_entries_per_tick = config.audit_monitor.max_entries_per_tick,
            "starting periodic audit chain integrity monitor"
        );
        Some(
            AuditChainMonitor::new(
                Arc::clone(&activities.audit_logs),
                config.audit_hmac_key.clone(),
                config.audit_monitor,
            )
            .with_case_backlog(Arc::clone(&activities.cases))
            .with_checkpoint_store(Arc::new(PgAuditVerifyCheckpointStore::new(db.clone())))
            .with_leader_lock(Arc::new(PgAdvisoryLeaderLock::new(
                db.clone(),
                AUDIT_MONITOR_LEADER_LOCK_KEY,
            )))
            .spawn_loop(shutdown_rx.clone()),
        )
    } else {
        info!("AUDIT_MONITOR_ENABLED=false; skipping periodic audit chain monitor");
        None
    };

    (relay_task, audit_monitor_task)
}

async fn spawn_probe_server(
    bind_addr: Option<&str>,
    ready: Arc<AtomicBool>,
    db: DatabaseConnection,
    temporal_client: temporalio_client::Client,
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
    let readiness = CompositeReadinessProbe::new([
        (
            "postgres",
            Arc::new(PgReadinessProbe::single(db)) as Arc<dyn ReadinessProbe>,
        ),
        (
            "temporal",
            Arc::new(TemporalReadinessProbe::new(temporal_client)) as Arc<dyn ReadinessProbe>,
        ),
    ]);
    let app = build_worker_probe_router(WorkerProbeState {
        ready,
        readiness: Arc::new(readiness),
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

    if config.run_migrations_on_startup {
        run_locked_migrations(&db)
            .await
            .context("failed to run SeaORM database migrations")?;
    } else {
        info!("RUN_MIGRATIONS_ON_STARTUP=false; skipping worker startup database migrations");
    }

    let infra = CoreInfrastructure::from_config(config, &db)
        .await
        .context("failed to initialize core infrastructure")?;
    let policy = config.refund_policy.clone();

    let agent = build_refund_agent(
        config,
        Arc::clone(&infra.orders),
        Arc::clone(&infra.cases),
        Arc::clone(&infra.audit_logs),
        policy.clone(),
    )
    .context("failed to initialize LLM RefundAgent")?;

    let activities = RefundActivities {
        agent,
        orders: infra.orders,
        cases: infra.cases,
        approvals: infra.approvals,
        refund_txs: infra.refund_txs,
        settlement: infra.settlement,
        audit_logs: infra.audit_logs,
        attachments: infra.attachments,
        attachment_storage: infra.attachment_storage,
        line_content_fetcher: infra.line_content_fetcher,
        payment_gateway: infra.payment_gateway,
        line_notifier: infra.line_notifier,
        notification_outbox: infra.notification_outbox,
        notification_config: config.notification_outbox,
        policy,
    };
    Ok((db, activities))
}
