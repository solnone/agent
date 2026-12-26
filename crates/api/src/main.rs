//! Binary entrypoint for the Axum Business API server.

mod background_gc;

use std::{net::SocketAddr, sync::Arc, time::Duration};

use anyhow::Context;
use api::{
    RecordingWorkflowDispatcher, TemporalWorkflowDispatcher, WorkflowDispatcher, build_router,
    rate_limiters::{CustomerWebhookRateLimiter, LoginRateLimiter, MfaRateLimiter},
    state::AppState,
};
use background_gc::{BackgroundGcTargets, spawn_background_gc_task};
use domain::{CustomerSessionLock, IdempotencyStore, RateLimitStore, TokenRevocationStore};
use infrastructure::{
    AppConfig, BACKGROUND_GC_LEADER_LOCK_KEY, CoreInfrastructure, JwtService, MfaSecretCipher,
    PgAdvisoryLeaderLock, PgCustomerSessionLock, PgIdempotencyStore, PgRateLimitStore,
    PgReadinessProbe, PgTokenRevocationStore, connect_database, connect_session_lock_database,
    init_telemetry, install_prometheus_recorder, shutdown_signal,
};
use migration::run_locked_migrations;
use tokio::{net::TcpListener, sync::watch};
use tracing::{info, warn};
use workflows::connect_temporal_client;

const ROOT_USAGE: &str = "\
Usage:
  refund-api                                   Start the Business API HTTP server
  refund-api migrate                           Run pending database migrations and exit
  refund-api bootstrap-admin [options]         Create or update the initial ADMIN account
  refund-api --help                            Print this help message
";
const MIGRATE_USAGE: &str = "\
Usage:
  refund-api migrate                           Run pending SeaORM migrations under an advisory lock

Options:
  -h, --help                                   Print this help message
";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MigrateCliAction {
    Help(&'static str),
    Run,
}

fn parse_migrate_args<I, S>(args: I) -> anyhow::Result<MigrateCliAction>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    let mut iter = args.into_iter().map(Into::into);
    match iter.next() {
        None => Ok(MigrateCliAction::Run),
        Some(arg) if matches!(arg.as_str(), "-h" | "--help") => {
            Ok(MigrateCliAction::Help(MIGRATE_USAGE))
        }
        Some(other) => {
            anyhow::bail!("unknown migrate argument '{other}'; run with --help for usage")
        }
    }
}

async fn run_migrate_cli(args: Vec<String>) -> anyhow::Result<()> {
    match parse_migrate_args(args)? {
        MigrateCliAction::Help(usage) => {
            print!("{usage}");
            Ok(())
        }
        MigrateCliAction::Run => {
            let config =
                AppConfig::from_env().context("failed to load application configuration")?;
            let _log_guard = init_telemetry(
                config.log_format,
                "refund-migrate",
                &config.log_file,
                &config.otel,
            )
            .context("failed to initialize migration telemetry")?;
            let db = connect_database(&config)
                .await
                .context("failed to connect to PostgreSQL")?;
            run_locked_migrations(&db)
                .await
                .context("failed to run SeaORM database migrations")?;
            info!("database migrations completed successfully");
            Ok(())
        }
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let mut args = std::env::args().skip(1);
    if let Some(first) = args.next() {
        return match first.as_str() {
            "migrate" => run_migrate_cli(args.collect()).await,
            "bootstrap-admin" => api::bootstrap::run_bootstrap_cli(args.collect()).await,
            "-h" | "--help" => {
                print!("{ROOT_USAGE}");
                Ok(())
            }
            other => anyhow::bail!("unknown subcommand '{other}'; run with --help for usage"),
        };
    }

    let config = AppConfig::from_env().context("failed to load application configuration")?;
    let _telemetry_guard = init_telemetry(
        config.log_format,
        "refund-api",
        &config.log_file,
        &config.otel,
    )
    .context("failed to initialize application telemetry")?;

    let metrics_handle =
        install_prometheus_recorder().context("failed to install Prometheus metrics recorder")?;

    let db = connect_database(&config)
        .await
        .context("failed to connect to PostgreSQL")?;
    let session_lock_db = connect_session_lock_database(&config)
        .await
        .context("failed to connect session lock pool to PostgreSQL")?;

    if config.run_migrations_on_startup {
        run_locked_migrations(&db)
            .await
            .context("failed to run SeaORM database migrations")?;
    } else {
        info!("RUN_MIGRATIONS_ON_STARTUP=false; skipping startup database migrations");
    }

    let db_for_gc = db.clone();
    let (state, idempotency, rate_limit_store, token_revocations) =
        build_app_state(config.clone(), db, session_lock_db, metrics_handle).await?;

    let (gc_shutdown_tx, gc_shutdown_rx) = watch::channel(false);
    let gc_targets = BackgroundGcTargets {
        leader_lock: Arc::new(PgAdvisoryLeaderLock::new(
            db_for_gc,
            BACKGROUND_GC_LEADER_LOCK_KEY,
        )),
        idempotency,
        rate_limits: rate_limit_store,
        token_revocations,
        notification_outbox: Arc::clone(&state.notification_outbox),
        attachments: Arc::clone(&state.attachments),
        attachment_storage: Arc::clone(&state.attachment_storage),
        audit_logs: Arc::clone(&state.audit_logs),
        outbox_retention_days: state.notification_outbox_config.retention_days,
        orphan_attachment_retention_days: state
            .notification_outbox_config
            .orphan_attachment_retention_days,
    };
    let gc_task = spawn_background_gc_task(gc_targets, gc_shutdown_rx.clone());
    let outbox_relay_task = if state.notification_outbox_config.enabled
        && state.notification_outbox_config.api_relay_enabled
    {
        let relay_service = Arc::new(state.notification_outbox_service("api-outbox-relay"));
        info!(
            poll_interval_secs = state.notification_outbox_config.poll_interval_secs,
            batch_size = state.notification_outbox_config.batch_size,
            max_attempts = state.notification_outbox_config.max_attempts,
            "starting API notification outbox relay loop"
        );
        Some(relay_service.spawn_relay_loop(gc_shutdown_rx))
    } else {
        info!(
            enabled = state.notification_outbox_config.enabled,
            api_relay_enabled = state.notification_outbox_config.api_relay_enabled,
            "API notification outbox relay disabled (delegated to refund-worker)"
        );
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
    shutdown_background_tasks(gc_task, outbox_relay_task).await;

    info!("refund-api server shut down cleanly");
    Ok(())
}

async fn shutdown_background_tasks(
    gc_task: tokio::task::JoinHandle<()>,
    outbox_relay_task: Option<tokio::task::JoinHandle<()>>,
) {
    let shutdown_timeout = Duration::from_secs(10);
    let gc_join = async {
        if tokio::time::timeout(shutdown_timeout, gc_task)
            .await
            .is_err()
        {
            warn!(
                timeout_secs = shutdown_timeout.as_secs(),
                "background GC task did not exit before shutdown timeout"
            );
        }
    };
    let relay_join = async {
        if let Some(handle) = outbox_relay_task
            && tokio::time::timeout(shutdown_timeout, handle)
                .await
                .is_err()
        {
            warn!(
                timeout_secs = shutdown_timeout.as_secs(),
                "API notification outbox relay task did not exit before shutdown timeout"
            );
        }
    };
    tokio::join!(gc_join, relay_join);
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
    let infra = CoreInfrastructure::from_config(&config, &db)
        .await
        .context("failed to initialize core infrastructure")?;

    let jwt_service = JwtService::with_key_rotation(
        config.jwt_key_id.clone(),
        config.jwt_secret.clone(),
        config.jwt_previous_secrets.clone(),
    )
    .context("invalid JWT secret configuration")?;
    let mfa_cipher = MfaSecretCipher::with_key_rotation(
        &config.mfa.key_id,
        config.effective_mfa_encryption_key(),
        &config.mfa.previous_encryption_keys,
    )
    .context("invalid MFA encryption key configuration")?;
    let token_revocations: Arc<dyn TokenRevocationStore> =
        Arc::new(PgTokenRevocationStore::new(db.clone()));
    let workflow_dispatcher = build_workflow_dispatcher(&config).await?;
    let idempotency: Arc<dyn IdempotencyStore> = Arc::new(PgIdempotencyStore::new(db.clone()));
    let session_lock: Arc<dyn CustomerSessionLock> = Arc::new(
        PgCustomerSessionLock::new(session_lock_db.clone())
            .with_lock_timeout_ms(config.db_pool.session_lock_timeout_ms),
    );
    let rate_limit_store: Arc<dyn RateLimitStore> = Arc::new(PgRateLimitStore::new(db.clone()));
    let db_readiness: Arc<dyn infrastructure::ReadinessProbe> =
        Arc::new(PgReadinessProbe::single(db));
    let login_rate_limiter = LoginRateLimiter::with_default_limits(Arc::clone(&rate_limit_store));
    let mfa_rate_limiter = MfaRateLimiter::with_default_limits(Arc::clone(&rate_limit_store));
    let webhook_rate_limiter =
        CustomerWebhookRateLimiter::with_default_limits(Arc::clone(&rate_limit_store));

    let state = AppState {
        users: infra.users,
        orders: infra.orders,
        cases: infra.cases,
        attachments: infra.attachments,
        attachment_storage: infra.attachment_storage,
        line_content_fetcher: infra.line_content_fetcher,
        line_notifier: infra.line_notifier,
        notification_outbox: infra.notification_outbox,
        notification_outbox_config: config.notification_outbox,
        approvals: infra.approvals,
        refund_txs: infra.refund_txs,
        settlement: infra.settlement,
        idempotency: Arc::clone(&idempotency),
        session_lock,
        audit_logs: infra.audit_logs,
        audit_hmac_key: config.audit_hmac_key,
        payment_gateway: infra.payment_gateway,
        workflow_dispatcher,
        db_readiness,
        jwt_service,
        mfa_cipher,
        require_mfa_for_privileged_roles: config.mfa.require_for_privileged_roles,
        token_revocations: Arc::clone(&token_revocations),
        policy: config.refund_policy,
        line_channel_secret: config.line_channel_secret,
        enable_line_simulator: config.enable_line_simulator,
        operational_endpoints: config.operational_endpoints,
        cors_allowed_origins: config.cors_allowed_origins,
        trusted_proxy_cidrs: config.trusted_proxy_cidrs,
        login_rate_limiter,
        mfa_rate_limiter,
        webhook_rate_limiter,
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
        return Ok(Arc::new(
            TemporalWorkflowDispatcher::new(client, config.temporal_task_queue.clone())
                .with_timings(config.workflow_timings.clone()),
        ));
    }

    if config.app_env == infrastructure::AppEnvironment::Production {
        anyhow::bail!("TEMPORAL_ENABLED must be true in production");
    }
    info!("TEMPORAL_ENABLED=false; using RecordingWorkflowDispatcher");
    Ok(Arc::new(RecordingWorkflowDispatcher::new()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use infrastructure::AppEnvironment;

    #[tokio::test]
    async fn production_rejects_recording_workflow_dispatcher() {
        let mut config = AppConfig::from_lookup(|_| None).unwrap();
        assert!(build_workflow_dispatcher(&config).await.is_ok());
        config.app_env = AppEnvironment::Production;
        assert!(build_workflow_dispatcher(&config).await.is_err());
    }

    #[test]
    fn parse_migrate_args_handles_run_help_and_unknown_flag() {
        assert_eq!(
            parse_migrate_args(Vec::<String>::new()).unwrap(),
            MigrateCliAction::Run
        );
        assert_eq!(
            parse_migrate_args(["--help"]).unwrap(),
            MigrateCliAction::Help(MIGRATE_USAGE)
        );
        assert_eq!(
            parse_migrate_args(["-h"]).unwrap(),
            MigrateCliAction::Help(MIGRATE_USAGE)
        );
        assert!(parse_migrate_args(["--bogus"]).is_err());
    }
}
