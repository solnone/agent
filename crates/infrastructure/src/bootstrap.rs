//! Shared composition root assembling PostgreSQL repositories and external adapters
//! used identically by both `refund-api` and `refund-worker`.

use std::sync::Arc;

use domain::{
    ApprovalTaskRepository, AttachmentStorage, AuditLogRepository, CaseAttachmentRepository,
    DomainError, LineContentFetcher, LineNotifier, NotificationOutboxRepository, OrderRepository,
    PaymentGateway, RefundCaseRepository, RefundSettlementRepository, RefundTransactionRepository,
    UserRepository,
};
use sea_orm::DatabaseConnection;
use thiserror::Error;
use tracing::{info, warn};

use crate::{
    audit::PgAuditLogRepository,
    config::{AppConfig, AppEnvironment, ConfigError},
    line::{build_line_content_fetcher, build_line_notifier},
    payment_gateway::build_payment_gateway,
    repositories::{
        PgApprovalTaskRepository, PgCaseAttachmentRepository, PgNotificationOutboxRepository,
        PgOrderRepository, PgRefundCaseRepository, PgRefundSettlementRepository,
        PgRefundTransactionRepository, PgUserRepository,
    },
    seed::seed_demo_data,
    storage::build_attachment_storage,
};

/// Error emitted while assembling shared infrastructure dependencies.
#[derive(Debug, Error)]
pub enum BootstrapError {
    /// Invalid or insecure adapter configuration.
    #[error(transparent)]
    Config(#[from] ConfigError),

    /// Repository seeding or adapter initialization error.
    #[error(transparent)]
    Domain(#[from] DomainError),
}

/// Core repositories and external adapters shared by `refund-api` and `refund-worker`.
#[derive(Clone)]
pub struct CoreInfrastructure {
    pub users: Arc<dyn UserRepository>,
    pub orders: Arc<dyn OrderRepository>,
    pub cases: Arc<dyn RefundCaseRepository>,
    pub approvals: Arc<dyn ApprovalTaskRepository>,
    pub refund_txs: Arc<dyn RefundTransactionRepository>,
    pub settlement: Arc<dyn RefundSettlementRepository>,
    pub attachments: Arc<dyn CaseAttachmentRepository>,
    pub attachment_storage: Arc<dyn AttachmentStorage>,
    pub audit_logs: Arc<dyn AuditLogRepository>,
    pub notification_outbox: Arc<dyn NotificationOutboxRepository>,
    pub line_notifier: Arc<dyn LineNotifier>,
    pub line_content_fetcher: Arc<dyn LineContentFetcher>,
    pub payment_gateway: Arc<dyn PaymentGateway>,
}

impl CoreInfrastructure {
    /// Builds shared repositories and external adapters from `config` and an open `db` pool.
    ///
    /// In `Development` mode, seeds demo users and orders idempotently.
    pub async fn from_config(
        config: &AppConfig,
        db: &DatabaseConnection,
    ) -> Result<Self, BootstrapError> {
        let users: Arc<dyn UserRepository> = Arc::new(PgUserRepository::new(db.clone()));
        let orders: Arc<dyn OrderRepository> = Arc::new(PgOrderRepository::new(db.clone()));
        if config.app_env == AppEnvironment::Development {
            seed_demo_data(users.as_ref(), orders.as_ref()).await?;
            info!("development demo users and orders seeded");
        }

        if config.app_env == AppEnvironment::Production && config.audit_hmac_key.is_none() {
            warn!("AUDIT_HMAC_KEY is not set in production; audit chain is using unkeyed SHA-256");
        }

        let cases: Arc<dyn RefundCaseRepository> =
            Arc::new(PgRefundCaseRepository::new(db.clone()));
        let approvals: Arc<dyn ApprovalTaskRepository> =
            Arc::new(PgApprovalTaskRepository::new(db.clone()));
        let refund_txs: Arc<dyn RefundTransactionRepository> =
            Arc::new(PgRefundTransactionRepository::new(db.clone()));
        let settlement: Arc<dyn RefundSettlementRepository> = Arc::new(
            PgRefundSettlementRepository::with_audit_shards(db.clone(), config.audit_chain_shards)
                .with_audit_hmac_key(config.audit_hmac_key.clone()),
        );
        let attachments: Arc<dyn CaseAttachmentRepository> =
            Arc::new(PgCaseAttachmentRepository::new(db.clone()));
        let audit_logs: Arc<dyn AuditLogRepository> = Arc::new(
            PgAuditLogRepository::with_shards(db.clone(), config.audit_chain_shards)
                .with_hmac_key(config.audit_hmac_key.clone()),
        );
        let notification_outbox: Arc<dyn NotificationOutboxRepository> =
            Arc::new(PgNotificationOutboxRepository::new(db.clone()));

        let attachment_storage = build_attachment_storage(config)?;
        let line_notifier = build_line_notifier(config)?;
        let line_content_fetcher = build_line_content_fetcher(config)?;
        let payment_gateway = build_payment_gateway(config)?;

        Ok(Self {
            users,
            orders,
            cases,
            approvals,
            refund_txs,
            settlement,
            attachments,
            attachment_storage,
            audit_logs,
            notification_outbox,
            line_notifier,
            line_content_fetcher,
            payment_gateway,
        })
    }
}
