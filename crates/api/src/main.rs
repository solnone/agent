//! Binary entrypoint for the Axum Business API server.

use std::{net::SocketAddr, sync::Arc, time::Duration};

use anyhow::Context;
use api::{
    RecordingWorkflowDispatcher, TemporalWorkflowDispatcher, WorkflowDispatcher, build_router,
    middleware::LoginRateLimiter, state::AppState,
};
use chrono::Utc;
use domain::{CustomerSessionLock, IdempotencyStore, RateLimitStore};
use infrastructure::{
    AppConfig, AppEnvironment, JwtService, PgApprovalTaskRepository, PgAuditLogRepository,
    PgCaseAttachmentRepository, PgCustomerSessionLock, PgIdempotencyStore, PgOrderRepository,
    PgRateLimitStore, PgRefundCaseRepository, PgRefundSettlementRepository,
    PgRefundTransactionRepository, PgUserRepository, build_attachment_storage,
    build_line_content_fetcher, build_payment_gateway, connect_database, init_tracing,
    seed_demo_data,
};
use metrics_exporter_prometheus::PrometheusBuilder;
use migration::run_locked_migrations;
use tokio::{net::TcpListener, sync::watch};
use tracing::{info, warn};
use workflows::connect_temporal_client;

const BACKGROUND_GC_INTERVAL_SECS: u64 = 900;
const BACKGROUND_GC_BATCH_LIMIT: u64 = 1_000;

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

    let workflow_dispatcher = build_workflow_dispatcher(&config).await?;

    let payment_gateway =
        build_payment_gateway(&config).context("failed to initialize payment gateway")?;
    let line_content_fetcher =
        build_line_content_fetcher(&config).context("failed to initialize LINE content fetcher")?;
    let attachment_storage =
        build_attachment_storage(&config).context("failed to initialize attachment storage")?;
    let idempotency: Arc<dyn IdempotencyStore> = Arc::new(PgIdempotencyStore::new(db.clone()));
    let session_lock: Arc<dyn CustomerSessionLock> =
        Arc::new(PgCustomerSessionLock::new(db.clone()));
    let rate_limit_store: Arc<dyn RateLimitStore> = Arc::new(PgRateLimitStore::new(db.clone()));
    let login_rate_limiter = LoginRateLimiter::with_default_limits(Arc::clone(&rate_limit_store));
    let (gc_shutdown_tx, gc_shutdown_rx) = watch::channel(false);
    let gc_task = spawn_background_gc_task(
        Arc::clone(&idempotency),
        Arc::clone(&rate_limit_store),
        gc_shutdown_rx,
    );

    if config.app_env == AppEnvironment::Production && config.audit_hmac_key.is_none() {
        warn!("AUDIT_HMAC_KEY is not set in production; audit chain is using unkeyed SHA-256");
    }

    let state = AppState {
        users,
        orders,
        cases: Arc::new(PgRefundCaseRepository::new(db.clone())),
        attachments: Arc::new(PgCaseAttachmentRepository::new(db.clone())),
        attachment_storage,
        line_content_fetcher,
        approvals: Arc::new(PgApprovalTaskRepository::new(db.clone())),
        refund_txs: Arc::new(PgRefundTransactionRepository::new(db.clone())),
        settlement: Arc::new(
            PgRefundSettlementRepository::with_audit_shards(db.clone(), config.audit_chain_shards)
                .with_audit_hmac_key(config.audit_hmac_key.clone()),
        ),
        idempotency,
        session_lock,
        audit_logs: Arc::new(
            PgAuditLogRepository::with_shards(db, config.audit_chain_shards)
                .with_hmac_key(config.audit_hmac_key.clone()),
        ),
        audit_hmac_key: config.audit_hmac_key,
        payment_gateway,
        workflow_dispatcher,
        jwt_service,
        policy: config.refund_policy,
        line_channel_secret: config.line_channel_secret,
        enable_line_simulator: config.enable_line_simulator,
        operational_endpoints: config.operational_endpoints,
        cors_allowed_origins: config.cors_allowed_origins,
        trusted_proxy_cidrs: config.trusted_proxy_cidrs,
        login_rate_limiter,
        metrics_handle: Some(metrics_handle),
    };

    let app = build_router(state);
    let listener = TcpListener::bind(&config.api_bind_addr)
        .await
        .with_context(|| format!("failed to bind API listener on {}", config.api_bind_addr))?;

    info!(bind_addr = %config.api_bind_addr, "refund-api server listening");

    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await
    .context("refund-api server exited with error")?;

    let _ = gc_shutdown_tx.send(true);
    let _ = gc_task.await;

    info!("refund-api server shut down cleanly");
    Ok(())
}

async fn build_workflow_dispatcher(
    config: &AppConfig,
) -> anyhow::Result<Arc<dyn WorkflowDispatcher>> {
    if config.temporal_enabled {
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
        Ok(Arc::new(TemporalWorkflowDispatcher::new(
            client,
            config.temporal_task_queue.clone(),
        )))
    } else {
        if config.app_env == infrastructure::AppEnvironment::Production {
            warn!(
                "TEMPORAL_ENABLED=false in production via ALLOW_PROD_MOCKS override; using RecordingWorkflowDispatcher"
            );
        } else {
            info!("TEMPORAL_ENABLED=false; using RecordingWorkflowDispatcher");
        }
        Ok(Arc::new(RecordingWorkflowDispatcher::new()))
    }
}

fn spawn_background_gc_task(
    idempotency: Arc<dyn IdempotencyStore>,
    rate_limits: Arc<dyn RateLimitStore>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(BACKGROUND_GC_INTERVAL_SECS));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        // Skip immediate startup tick so normal boot doesn't contend on cold connections.
        interval.tick().await;
        loop {
            tokio::select! {
                _ = interval.tick() => {
                    let now = Utc::now();
                    match idempotency.purge_expired(now, BACKGROUND_GC_BATCH_LIMIT).await {
                        Ok(purged) if purged > 0 => {
                            info!(purged, "purged expired idempotency keys");
                        }
                        Ok(_) => {}
                        Err(err) => {
                            warn!(error = %err, "idempotency key purge failed");
                        }
                    }
                    match rate_limits.purge_expired(now, BACKGROUND_GC_BATCH_LIMIT).await {
                        Ok(purged) if purged > 0 => {
                            info!(purged, "purged expired rate-limit buckets");
                        }
                        Ok(_) => {}
                        Err(err) => {
                            warn!(error = %err, "rate-limit bucket purge failed");
                        }
                    }
                }
                _ = shutdown_rx.changed() => {
                    break;
                }
            }
        }
    })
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
