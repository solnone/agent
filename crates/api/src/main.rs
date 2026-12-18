//! Binary entrypoint for the Axum Business API server.

use std::sync::Arc;

use anyhow::Context;
use api::{
    RecordingWorkflowDispatcher, TemporalWorkflowDispatcher, WorkflowDispatcher, build_router,
    state::AppState,
};
use domain::RefundPolicyConfig;
use infrastructure::{
    AppConfig, AppEnvironment, JwtService, MockPaymentGateway, PgApprovalTaskRepository,
    PgAuditLogRepository, PgIdempotencyStore, PgOrderRepository, PgRefundCaseRepository,
    PgRefundTransactionRepository, PgUserRepository, connect_database, init_tracing,
    seed_demo_data,
};
use metrics_exporter_prometheus::PrometheusBuilder;
use migration::run_locked_migrations;
use tokio::net::TcpListener;
use tracing::info;
use workflows::connect_temporal_client;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let config = AppConfig::from_env().context("failed to load application configuration")?;
    init_tracing(config.log_format);

    let metrics_handle = PrometheusBuilder::new()
        .install_recorder()
        .context("failed to install Prometheus metrics recorder")?;

    let db = connect_database(&config)
        .await
        .context("failed to connect to PostgreSQL")?;

    run_locked_migrations(&db)
        .await
        .context("failed to run SeaORM database migrations")?;

    let users = Arc::new(PgUserRepository::new(db.clone()));
    let orders = Arc::new(PgOrderRepository::new(db.clone()));
    if config.app_env == AppEnvironment::Development {
        seed_demo_data(users.as_ref(), orders.as_ref())
            .await
            .context("failed to seed development demo data")?;
        info!("development demo users and orders seeded");
    }

    let jwt_service =
        JwtService::new(config.jwt_secret.clone()).context("invalid JWT secret configuration")?;

    let workflow_dispatcher: Arc<dyn WorkflowDispatcher> = if config.temporal_enabled {
        let client =
            connect_temporal_client(&config.temporal_target_url, &config.temporal_namespace)
                .await
                .context("failed to connect API to Temporal")?;
        info!(
            temporal_target = %config.temporal_target_url,
            namespace = %config.temporal_namespace,
            task_queue = %config.temporal_task_queue,
            "connected API WorkflowDispatcher to Temporal"
        );
        Arc::new(TemporalWorkflowDispatcher::new(
            client,
            config.temporal_task_queue.clone(),
        ))
    } else {
        info!("TEMPORAL_ENABLED=false; using RecordingWorkflowDispatcher");
        Arc::new(RecordingWorkflowDispatcher::new())
    };

    let state = AppState {
        users,
        orders,
        cases: Arc::new(PgRefundCaseRepository::new(db.clone())),
        approvals: Arc::new(PgApprovalTaskRepository::new(db.clone())),
        refund_txs: Arc::new(PgRefundTransactionRepository::new(db.clone())),
        idempotency: Arc::new(PgIdempotencyStore::new(db.clone())),
        audit_logs: Arc::new(PgAuditLogRepository::new(db)),
        payment_gateway: Arc::new(MockPaymentGateway::new()),
        workflow_dispatcher,
        jwt_service,
        policy: RefundPolicyConfig::default(),
        line_channel_secret: config.line_channel_secret,
        enable_line_simulator: config.enable_line_simulator,
        cors_allowed_origins: config.cors_allowed_origins,
        metrics_handle: Some(metrics_handle),
    };

    let app = build_router(state);
    let listener = TcpListener::bind(&config.api_bind_addr)
        .await
        .with_context(|| format!("failed to bind API listener on {}", config.api_bind_addr))?;

    info!(bind_addr = %config.api_bind_addr, "refund-api server listening");

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .context("refund-api server exited with error")?;

    info!("refund-api server shut down cleanly");
    Ok(())
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        let mut sigterm = match tokio::signal::unix::signal(
            tokio::signal::unix::SignalKind::terminate(),
        ) {
            Ok(s) => s,
            Err(err) => {
                tracing::error!(error = %err, "failed to install SIGTERM signal handler");
                if let Err(ctrl_err) = tokio::signal::ctrl_c().await {
                    tracing::error!(error = %ctrl_err, "failed to install Ctrl+C signal handler");
                }
                return;
            }
        };
        tokio::select! {
            res = tokio::signal::ctrl_c() => {
                if let Err(err) = res {
                    tracing::error!(error = %err, "failed to install Ctrl+C signal handler");
                }
            }
            _ = sigterm.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        if let Err(err) = tokio::signal::ctrl_c().await {
            tracing::error!(error = %err, "failed to install Ctrl+C signal handler");
        }
    }
}
