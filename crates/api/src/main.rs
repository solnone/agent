//! Binary entrypoint for the Axum Business API server.

use std::{net::SocketAddr, sync::Arc, time::Duration};

use anyhow::Context;
use api::{
    RecordingWorkflowDispatcher, TemporalWorkflowDispatcher, WorkflowDispatcher, build_router,
    rate_limiters::{CustomerWebhookRateLimiter, LoginRateLimiter, MfaRateLimiter},
    state::AppState,
};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use domain::{
    AttachmentStorage, AuditLogRepository, CaseAttachmentRepository, CustomerSessionLock,
    IdempotencyStore, NotificationOutboxRepository, RateLimitStore, TokenRevocationStore,
};
use infrastructure::{
    AppConfig, AttachmentIngestionService, BACKGROUND_GC_LEADER_LOCK_KEY, BackgroundLeaderLock,
    CoreInfrastructure, JwtService, MfaSecretCipher, PgAdvisoryLeaderLock, PgCustomerSessionLock,
    PgIdempotencyStore, PgRateLimitStore, PgReadinessProbe, PgTokenRevocationStore,
    connect_database, connect_session_lock_database, init_telemetry, install_prometheus_recorder,
    shutdown_signal,
};
use migration::run_locked_migrations;
use tokio::{net::TcpListener, sync::watch};
use tracing::{info, warn};
use workflows::connect_temporal_client;

const BACKGROUND_GC_INTERVAL_SECS: u64 = 900;
const BACKGROUND_GC_BATCH_LIMIT: u64 = 1_000;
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
    let _ = tokio::time::timeout(Duration::from_secs(10), gc_task).await;
    if let Some(handle) = outbox_relay_task {
        let _ = tokio::time::timeout(Duration::from_secs(10), handle).await;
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

struct BackgroundGcTargets {
    leader_lock: Arc<dyn BackgroundLeaderLock>,
    idempotency: Arc<dyn IdempotencyStore>,
    rate_limits: Arc<dyn RateLimitStore>,
    token_revocations: Arc<dyn TokenRevocationStore>,
    notification_outbox: Arc<dyn NotificationOutboxRepository>,
    attachments: Arc<dyn CaseAttachmentRepository>,
    attachment_storage: Arc<dyn AttachmentStorage>,
    audit_logs: Arc<dyn AuditLogRepository>,
    outbox_retention_days: u64,
    orphan_attachment_retention_days: u64,
}

const BACKGROUND_GC_MAX_BATCHES_PER_TICK: usize = 10;

async fn drain_gc_table<F, Fut>(label: &'static str, mut purge_once: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<u64, domain::DomainError>>,
{
    let mut total = 0_u64;
    for _ in 0..BACKGROUND_GC_MAX_BATCHES_PER_TICK {
        match purge_once().await {
            Ok(purged) => {
                total = total.saturating_add(purged);
                if purged < BACKGROUND_GC_BATCH_LIMIT {
                    break;
                }
            }
            Err(err) => {
                warn!(target = label, error = %err, "background GC purge failed");
                break;
            }
        }
    }
    if total > 0 {
        info!(
            purged = total,
            target = label,
            "background GC purged records"
        );
    }
}

async fn run_background_gc_cycle(targets: &BackgroundGcTargets, now: DateTime<Utc>) {
    let lease = match targets.leader_lock.try_acquire().await {
        Ok(Some(lease)) => lease,
        Ok(None) => {
            tracing::debug!("skipping background GC cycle; another replica holds the leader lock");
            metrics::counter!("background_gc_skipped_total", "reason" => "not_leader").increment(1);
            return;
        }
        Err(err) => {
            warn!(error = %err, "failed to acquire background GC leader lock; skipping cycle");
            return;
        }
    };

    drain_gc_table("idempotency_keys", || {
        targets
            .idempotency
            .purge_expired(now, BACKGROUND_GC_BATCH_LIMIT)
    })
    .await;
    drain_gc_table("rate_limit_buckets", || {
        targets
            .rate_limits
            .purge_expired(now, BACKGROUND_GC_BATCH_LIMIT)
    })
    .await;
    drain_gc_table("revoked_tokens", || {
        targets
            .token_revocations
            .purge_expired(now, BACKGROUND_GC_BATCH_LIMIT)
    })
    .await;

    let outbox_days = i64::try_from(targets.outbox_retention_days).unwrap_or(30);
    let outbox_cutoff = now - ChronoDuration::days(outbox_days);
    drain_gc_table("notification_outbox", || {
        targets
            .notification_outbox
            .purge_terminal_before(outbox_cutoff, BACKGROUND_GC_BATCH_LIMIT)
    })
    .await;

    let orphan_days = i64::try_from(targets.orphan_attachment_retention_days).unwrap_or(7);
    let orphan_cutoff = now - ChronoDuration::days(orphan_days);
    let attachment_gc = AttachmentIngestionService::new(
        Arc::clone(&targets.attachments),
        Arc::clone(&targets.attachment_storage),
        Arc::clone(&targets.audit_logs),
    );
    drain_gc_table("orphan_case_attachments", || {
        attachment_gc.purge_expired_orphans(orphan_cutoff, BACKGROUND_GC_BATCH_LIMIT)
    })
    .await;

    lease.release().await;
}

fn spawn_background_gc_task(
    targets: BackgroundGcTargets,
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
                    run_background_gc_cycle(&targets, Utc::now()).await;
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

    #[tokio::test]
    async fn background_gc_cycle_skips_when_leader_lock_held_and_runs_after_release() {
        let lock = Arc::new(infrastructure::InMemoryLeaderLock::new());
        let attachments = Arc::new(infrastructure::InMemoryCaseAttachmentRepository::new());
        let storage = Arc::new(infrastructure::InMemoryAttachmentStorage::new());
        let now = Utc::now();

        let orphan = attachments
            .create(domain::CreateCaseAttachment {
                case_id: None,
                workflow_id: "wf-gc-test".to_owned(),
                customer_line_id: "U-GC".to_owned(),
                line_message_id: "msg-gc-1".to_owned(),
                content_type: "image/png".to_owned(),
                size_bytes: 4,
                sha256: "0".repeat(64),
                storage_key: "evidence/U-GC/old.png".to_owned(),
            })
            .await
            .unwrap();
        storage
            .put("evidence/U-GC/old.png", "image/png", vec![1, 2, 3, 4])
            .await
            .unwrap();
        assert_eq!(
            attachments
                .list_orphans_older_than(now + ChronoDuration::seconds(1), 10)
                .await
                .unwrap()
                .len(),
            1
        );

        let targets = BackgroundGcTargets {
            leader_lock: Arc::clone(&lock) as Arc<dyn BackgroundLeaderLock>,
            idempotency: Arc::new(infrastructure::InMemoryIdempotencyStore::new()),
            rate_limits: Arc::new(infrastructure::InMemoryRateLimitStore::new()),
            token_revocations: Arc::new(infrastructure::InMemoryTokenRevocationStore::new()),
            notification_outbox: Arc::new(
                infrastructure::InMemoryNotificationOutboxRepository::new(),
            ),
            attachments: Arc::clone(&attachments) as Arc<dyn CaseAttachmentRepository>,
            attachment_storage: Arc::clone(&storage) as Arc<dyn AttachmentStorage>,
            audit_logs: Arc::new(infrastructure::InMemoryAuditLogRepository::new()),
            outbox_retention_days: 30,
            orphan_attachment_retention_days: 7,
        };

        // Use a future `now` so the newly created orphan falls past the 7-day retention window.
        let future_now = now + ChronoDuration::days(10);
        let held = lock.try_acquire().await.unwrap().expect("external leader");
        run_background_gc_cycle(&targets, future_now).await;
        assert!(attachments.find_by_id(orphan.id).await.unwrap().is_some());
        assert!(
            storage
                .get("evidence/U-GC/old.png")
                .await
                .unwrap()
                .is_some()
        );
        held.release().await;

        run_background_gc_cycle(&targets, future_now).await;
        assert!(attachments.find_by_id(orphan.id).await.unwrap().is_none());
        assert!(
            storage
                .get("evidence/U-GC/old.png")
                .await
                .unwrap()
                .is_none()
        );
    }
}
