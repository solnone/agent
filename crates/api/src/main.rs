//! Binary entrypoint for the Axum Business API server.

use std::{net::SocketAddr, sync::Arc, time::Duration};

use anyhow::Context;
use api::{
    RecordingWorkflowDispatcher, TemporalWorkflowDispatcher, WorkflowDispatcher, build_router,
    middleware::LoginRateLimiter, state::AppState,
};
use chrono::Utc;
use domain::{CustomerSessionLock, IdempotencyStore, RateLimitStore, TokenRevocationStore};
use infrastructure::{
    AppConfig, AppEnvironment, JwtService, PgApprovalTaskRepository, PgAuditLogRepository,
    PgCaseAttachmentRepository, PgCustomerSessionLock, PgIdempotencyStore,
    PgNotificationOutboxRepository, PgOrderRepository, PgRateLimitStore, PgRefundCaseRepository,
    PgRefundSettlementRepository, PgRefundTransactionRepository, PgTokenRevocationStore,
    PgUserRepository, build_attachment_storage, build_line_content_fetcher, build_line_notifier,
    build_payment_gateway, connect_database, connect_session_lock_database, init_tracing_with_file,
    seed_demo_data, shutdown_signal,
};
use metrics_exporter_prometheus::PrometheusBuilder;
use migration::run_locked_migrations;
use tokio::{net::TcpListener, sync::watch};
use tracing::{info, warn};
use workflows::connect_temporal_client;

const BACKGROUND_GC_INTERVAL_SECS: u64 = 900;
const BACKGROUND_GC_BATCH_LIMIT: u64 = 1_000;
const ROOT_USAGE: &str = "\
Usage:
  refund-api                                   Start the Business API HTTP server
  refund-api bootstrap-admin [options]         Create or update the initial ADMIN account
  refund-api --help                            Print this help message
";

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let mut args = std::env::args().skip(1);
    if let Some(first) = args.next() {
        return match first.as_str() {
            "bootstrap-admin" => api::bootstrap::run_bootstrap_cli(args.collect()).await,
            "-h" | "--help" => {
                print!("{ROOT_USAGE}");
                Ok(())
            }
            other => anyhow::bail!("unknown subcommand '{other}'; run with --help for usage"),
        };
    }

    let config = AppConfig::from_env().context("failed to load application configuration")?;
    let _log_guard = init_tracing_with_file(config.log_format, "refund-api", &config.log_file)
        .context("failed to initialize application logging")?;

    let metrics_handle = PrometheusBuilder::new()
        .install_recorder()
        .context("failed to install Prometheus metrics recorder")?;

    let db = connect_database(&config)
        .await
        .context("failed to connect to PostgreSQL")?;
    let session_lock_db = connect_session_lock_database(&config)
        .await
        .context("failed to connect session lock pool to PostgreSQL")?;

    run_locked_migrations(&db)
        .await
        .context("failed to run SeaORM database migrations")?;

    let (state, idempotency, rate_limit_store, token_revocations) =
        build_app_state(config.clone(), db, session_lock_db, metrics_handle).await?;

    let (gc_shutdown_tx, gc_shutdown_rx) = watch::channel(false);
    let gc_task = spawn_background_gc_task(
        idempotency,
        rate_limit_store,
        token_revocations,
        gc_shutdown_rx.clone(),
    );
    let outbox_relay_task = if state.notification_outbox_config.enabled {
        let relay_service = Arc::new(state.notification_outbox_service("api-outbox-relay"));
        info!(
            poll_interval_secs = state.notification_outbox_config.poll_interval_secs,
            batch_size = state.notification_outbox_config.batch_size,
            max_attempts = state.notification_outbox_config.max_attempts,
            "starting API notification outbox relay loop"
        );
        Some(relay_service.spawn_relay_loop(gc_shutdown_rx))
    } else {
        info!("NOTIFICATION_OUTBOX_ENABLED=false; skipping API notification outbox relay");
        None
    };

    let app = build_router(state);
    let listener = TcpListener::bind(&config.api_bind_addr)
        .await
        .with_context(|| format!("failed to bind API listener on {}", config.api_bind_addr))?;

    info!(
        bind_addr = %config.api_bind_addr,
        db_max_connections = config.db_pool.max_connections,
        session_lock_max_connections = config.db_pool.session_lock_max_connections,
        "refund-api server listening"
    );

    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await
    .context("refund-api server exited with error")?;

    let _ = gc_shutdown_tx.send(true);
    let _ = gc_task.await;
    if let Some(handle) = outbox_relay_task {
        let _ = handle.await;
    }

    info!("refund-api server shut down cleanly");
    Ok(())
}

type BuiltAppState = (
    AppState,
    Arc<dyn IdempotencyStore>,
    Arc<dyn RateLimitStore>,
    Arc<dyn TokenRevocationStore>,
);

async fn build_app_state(
    config: AppConfig,
    db: infrastructure::DatabaseConnection,
    session_lock_db: infrastructure::DatabaseConnection,
    metrics_handle: metrics_exporter_prometheus::PrometheusHandle,
) -> anyhow::Result<BuiltAppState> {
    let users = Arc::new(PgUserRepository::new(db.clone()));
    let orders = Arc::new(PgOrderRepository::new(db.clone()));
    if config.app_env == AppEnvironment::Development {
        seed_demo_data(users.as_ref(), orders.as_ref())
            .await
            .context("failed to seed development demo data")?;
        info!("development demo users and orders seeded");
    }

    let jwt_service = JwtService::with_key_rotation(
        config.jwt_key_id.clone(),
        config.jwt_secret.clone(),
        config.jwt_previous_secrets.clone(),
    )
    .context("invalid JWT secret configuration")?;
    let token_revocations: Arc<dyn TokenRevocationStore> =
        Arc::new(PgTokenRevocationStore::new(db.clone()));
    let workflow_dispatcher = build_workflow_dispatcher(&config).await?;
    let payment_gateway =
        build_payment_gateway(&config).context("failed to initialize payment gateway")?;
    let line_content_fetcher =
        build_line_content_fetcher(&config).context("failed to initialize LINE content fetcher")?;
    let line_notifier =
        build_line_notifier(&config).context("failed to initialize LINE notifier")?;
    let notification_outbox = Arc::new(PgNotificationOutboxRepository::new(db.clone()));
    let attachment_storage =
        build_attachment_storage(&config).context("failed to initialize attachment storage")?;
    let idempotency: Arc<dyn IdempotencyStore> = Arc::new(PgIdempotencyStore::new(db.clone()));
    let session_lock: Arc<dyn CustomerSessionLock> = Arc::new(
        PgCustomerSessionLock::new(session_lock_db)
            .with_lock_timeout_ms(config.db_pool.session_lock_timeout_ms),
    );
    let rate_limit_store: Arc<dyn RateLimitStore> = Arc::new(PgRateLimitStore::new(db.clone()));
    let login_rate_limiter = LoginRateLimiter::with_default_limits(Arc::clone(&rate_limit_store));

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
        line_notifier,
        notification_outbox,
        notification_outbox_config: config.notification_outbox,
        approvals: Arc::new(PgApprovalTaskRepository::new(db.clone())),
        refund_txs: Arc::new(PgRefundTransactionRepository::new(db.clone())),
        settlement: Arc::new(
            PgRefundSettlementRepository::with_audit_shards(db.clone(), config.audit_chain_shards)
                .with_audit_hmac_key(config.audit_hmac_key.clone()),
        ),
        idempotency: Arc::clone(&idempotency),
        session_lock,
        audit_logs: Arc::new(
            PgAuditLogRepository::with_shards(db, config.audit_chain_shards)
                .with_hmac_key(config.audit_hmac_key.clone()),
        ),
        audit_hmac_key: config.audit_hmac_key,
        payment_gateway,
        workflow_dispatcher,
        jwt_service,
        token_revocations: Arc::clone(&token_revocations),
        policy: config.refund_policy,
        line_channel_secret: config.line_channel_secret,
        enable_line_simulator: config.enable_line_simulator,
        operational_endpoints: config.operational_endpoints,
        cors_allowed_origins: config.cors_allowed_origins,
        trusted_proxy_cidrs: config.trusted_proxy_cidrs,
        login_rate_limiter,
        metrics_handle: Some(metrics_handle),
        metrics_bearer_token: config.metrics_bearer_token,
    };

    Ok((state, idempotency, rate_limit_store, token_revocations))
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
        return Ok(Arc::new(TemporalWorkflowDispatcher::new(
            client,
            config.temporal_task_queue.clone(),
        )));
    }

    if config.app_env == infrastructure::AppEnvironment::Production {
        anyhow::bail!("TEMPORAL_ENABLED must be true in production");
    }
    info!("TEMPORAL_ENABLED=false; using RecordingWorkflowDispatcher");
    Ok(Arc::new(RecordingWorkflowDispatcher::new()))
}

fn spawn_background_gc_task(
    idempotency: Arc<dyn IdempotencyStore>,
    rate_limits: Arc<dyn RateLimitStore>,
    token_revocations: Arc<dyn TokenRevocationStore>,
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
                    match token_revocations.purge_expired(now, BACKGROUND_GC_BATCH_LIMIT).await {
                        Ok(purged) if purged > 0 => {
                            info!(purged, "purged expired revoked tokens");
                        }
                        Ok(_) => {}
                        Err(err) => {
                            warn!(error = %err, "revoked token purge failed");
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

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn production_rejects_recording_workflow_dispatcher() {
        let mut config = AppConfig::from_lookup(|_| None).unwrap();
        assert!(build_workflow_dispatcher(&config).await.is_ok());
        config.app_env = AppEnvironment::Production;
        assert!(build_workflow_dispatcher(&config).await.is_err());
    }
}
