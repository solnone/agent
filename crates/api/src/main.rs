//! Binary entrypoint for the Axum Business API server.

use std::sync::Arc;

use anyhow::Context;
use api::{
    RecordingWorkflowDispatcher, TemporalWorkflowDispatcher, WorkflowDispatcher, build_router,
    state::AppState,
};
use domain::{LineNotifier, RefundPolicyConfig};
use infrastructure::{
    AppConfig, AppEnvironment, HttpLineNotifier, JwtService, MockLineNotifier, MockPaymentGateway,
    PgApprovalTaskRepository, PgAuditLogRepository, PgIdempotencyStore, PgOrderRepository,
    PgRefundCaseRepository, PgRefundTransactionRepository, PgUserRepository, connect_database,
    init_tracing, seed_demo_data,
};
use metrics_exporter_prometheus::PrometheusBuilder;
use migration::{Migrator, MigratorTrait};
use secrecy::ExposeSecret;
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

    Migrator::up(&db, None)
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
        line_notifier,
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
    if let Err(err) = tokio::signal::ctrl_c().await {
        tracing::error!(error = %err, "failed to install Ctrl+C signal handler");
    }
}
