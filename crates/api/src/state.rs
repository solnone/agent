//! Shared application state injected into Axum handlers and middleware.

use std::sync::Arc;

use domain::{
    ApprovalTaskRepository, AttachmentStorage, AuditLogRepository, CaseAttachmentRepository,
    CustomerSessionLock, IdempotencyStore, LineContentFetcher, LineNotifier,
    NotificationOutboxRepository, OrderRepository, PaymentGateway, RefundCaseRepository,
    RefundPolicyConfig, RefundSettlementRepository, RefundTransactionRepository,
    TokenRevocationStore, UserRepository,
};
use infrastructure::{
    AttachmentIngestionService, JwtService, MfaSecretCipher, NotificationOutboxConfig,
    NotificationOutboxService, OperationalEndpointsConfig, ReadinessProbe, RefundExecutionService,
    TrustedProxyCidr,
};
use metrics_exporter_prometheus::PrometheusHandle;
use secrecy::SecretString;

use crate::{
    rate_limiters::{CustomerWebhookRateLimiter, LoginRateLimiter, MfaRateLimiter},
    workflow_port::WorkflowDispatcher,
};

/// Shared dependency container passed to Axum via `Router::with_state`.
#[derive(Clone)]
pub struct AppState {
    pub users: Arc<dyn UserRepository>,
    pub orders: Arc<dyn OrderRepository>,
    pub cases: Arc<dyn RefundCaseRepository>,
    pub attachments: Arc<dyn CaseAttachmentRepository>,
    pub attachment_storage: Arc<dyn AttachmentStorage>,
    pub line_content_fetcher: Arc<dyn LineContentFetcher>,
    pub line_notifier: Arc<dyn LineNotifier>,
    pub notification_outbox: Arc<dyn NotificationOutboxRepository>,
    pub notification_outbox_config: NotificationOutboxConfig,
    pub approvals: Arc<dyn ApprovalTaskRepository>,
    pub refund_txs: Arc<dyn RefundTransactionRepository>,
    pub settlement: Arc<dyn RefundSettlementRepository>,
    pub idempotency: Arc<dyn IdempotencyStore>,
    pub session_lock: Arc<dyn CustomerSessionLock>,
    pub audit_logs: Arc<dyn AuditLogRepository>,
    pub audit_hmac_key: Option<SecretString>,
    pub payment_gateway: Arc<dyn PaymentGateway>,
    pub workflow_dispatcher: Arc<dyn WorkflowDispatcher>,
    pub db_readiness: Arc<dyn ReadinessProbe>,
    pub jwt_service: JwtService,
    pub mfa_cipher: MfaSecretCipher,
    pub require_mfa_for_privileged_roles: bool,
    pub token_revocations: Arc<dyn TokenRevocationStore>,
    pub policy: RefundPolicyConfig,
    pub line_channel_secret: SecretString,
    pub enable_line_simulator: bool,
    pub operational_endpoints: OperationalEndpointsConfig,
    pub cors_allowed_origins: Vec<String>,
    pub trusted_proxy_cidrs: Vec<TrustedProxyCidr>,
    pub login_rate_limiter: LoginRateLimiter,
    pub mfa_rate_limiter: MfaRateLimiter,
    pub webhook_rate_limiter: CustomerWebhookRateLimiter,
    pub metrics_handle: Option<PrometheusHandle>,
    pub metrics_bearer_token: Option<SecretString>,
}

/// Convenience bundle exposing concrete test doubles backing `AppState::in_memory_for_test`.
#[cfg(any(test, feature = "test-support"))]
pub struct InMemoryTestContext {
    pub state: AppState,
    pub users: infrastructure::InMemoryUserRepository,
    pub orders: infrastructure::InMemoryOrderRepository,
    pub cases: infrastructure::InMemoryRefundCaseRepository,
    pub attachments: infrastructure::InMemoryCaseAttachmentRepository,
    pub attachment_storage: infrastructure::InMemoryAttachmentStorage,
    pub line_content_fetcher: infrastructure::MockLineContentFetcher,
    pub line_notifier: infrastructure::MockLineNotifier,
    pub notification_outbox: infrastructure::InMemoryNotificationOutboxRepository,
    pub approvals: infrastructure::InMemoryApprovalTaskRepository,
    pub refund_txs: infrastructure::InMemoryRefundTransactionRepository,
    pub settlement: infrastructure::InMemoryRefundSettlementRepository,
    pub idempotency: infrastructure::InMemoryIdempotencyStore,
    pub session_lock: infrastructure::InMemoryCustomerSessionLock,
    pub audit_logs: infrastructure::InMemoryAuditLogRepository,
    pub payment_gateway: infrastructure::MockPaymentGateway,
    pub workflow_dispatcher: crate::workflow_port::RecordingWorkflowDispatcher,
    pub db_readiness: infrastructure::StubReadinessProbe,
    pub token_revocations: infrastructure::InMemoryTokenRevocationStore,
}

impl AppState {
    /// Builds an isolated in-memory `AppState` for deterministic contract tests.
    #[cfg(any(test, feature = "test-support"))]
    pub fn in_memory_for_test(
        jwt_secret: &str,
        line_channel_secret: &str,
        enable_line_simulator: bool,
    ) -> Result<InMemoryTestContext, domain::DomainError> {
        use infrastructure::{
            InMemoryApprovalTaskRepository, InMemoryAttachmentStorage, InMemoryAuditLogRepository,
            InMemoryCaseAttachmentRepository, InMemoryCustomerSessionLock,
            InMemoryIdempotencyStore, InMemoryNotificationOutboxRepository,
            InMemoryOrderRepository, InMemoryRefundCaseRepository,
            InMemoryRefundSettlementRepository, InMemoryRefundTransactionRepository,
            InMemoryTokenRevocationStore, InMemoryUserRepository, MockLineContentFetcher,
            MockLineNotifier, MockPaymentGateway,
        };

        let users = InMemoryUserRepository::new();
        let orders = InMemoryOrderRepository::new();
        let cases = InMemoryRefundCaseRepository::new();
        let attachments = InMemoryCaseAttachmentRepository::new();
        let attachment_storage = InMemoryAttachmentStorage::new();
        let line_content_fetcher = MockLineContentFetcher::new();
        let line_notifier = MockLineNotifier::new();
        let notification_outbox = InMemoryNotificationOutboxRepository::new();
        let approvals = InMemoryApprovalTaskRepository::new();
        let refund_txs = InMemoryRefundTransactionRepository::new();
        let idempotency = InMemoryIdempotencyStore::new();
        let session_lock = InMemoryCustomerSessionLock::new();
        let audit_logs = InMemoryAuditLogRepository::new();
        let settlement = InMemoryRefundSettlementRepository::new(
            orders.clone(),
            cases.clone(),
            refund_txs.clone(),
        )
        .with_audit_logs(audit_logs.clone())
        .with_notification_outbox(notification_outbox.clone());
        let payment_gateway = MockPaymentGateway::new();
        let workflow_dispatcher = crate::workflow_port::RecordingWorkflowDispatcher::new();
        let db_readiness = infrastructure::StubReadinessProbe::ok();
        let token_revocations = InMemoryTokenRevocationStore::new();
        let jwt_secret = SecretString::from(jwt_secret.to_owned());
        let mfa_cipher = MfaSecretCipher::from_master_key(&jwt_secret)?;
        let jwt_service = JwtService::new(jwt_secret)?;

        let state = Self {
            users: Arc::new(users.clone()),
            orders: Arc::new(orders.clone()),
            cases: Arc::new(cases.clone()),
            attachments: Arc::new(attachments.clone()),
            attachment_storage: Arc::new(attachment_storage.clone()),
            line_content_fetcher: Arc::new(line_content_fetcher.clone()),
            line_notifier: Arc::new(line_notifier.clone()),
            notification_outbox: Arc::new(notification_outbox.clone()),
            notification_outbox_config: NotificationOutboxConfig::default(),
            approvals: Arc::new(approvals.clone()),
            refund_txs: Arc::new(refund_txs.clone()),
            settlement: Arc::new(settlement.clone()),
            idempotency: Arc::new(idempotency.clone()),
            session_lock: Arc::new(session_lock.clone()),
            audit_logs: Arc::new(audit_logs.clone()),
            audit_hmac_key: None,
            payment_gateway: Arc::new(payment_gateway.clone()),
            workflow_dispatcher: Arc::new(workflow_dispatcher.clone()),
            db_readiness: Arc::new(db_readiness.clone()),
            jwt_service,
            mfa_cipher,
            require_mfa_for_privileged_roles: false,
            token_revocations: Arc::new(token_revocations.clone()),
            policy: RefundPolicyConfig::default(),
            line_channel_secret: SecretString::from(line_channel_secret.to_owned()),
            enable_line_simulator,
            operational_endpoints: OperationalEndpointsConfig::all_enabled(),
            cors_allowed_origins: vec!["http://localhost:3000".to_owned()],
            trusted_proxy_cidrs: Vec::new(),
            login_rate_limiter: LoginRateLimiter::default(),
            mfa_rate_limiter: MfaRateLimiter::default(),
            webhook_rate_limiter: CustomerWebhookRateLimiter::default(),
            metrics_handle: None,
            metrics_bearer_token: None,
        };

        Ok(InMemoryTestContext {
            state,
            users,
            orders,
            cases,
            attachments,
            attachment_storage,
            line_content_fetcher,
            line_notifier,
            notification_outbox,
            approvals,
            refund_txs,
            settlement,
            idempotency,
            session_lock,
            audit_logs,
            payment_gateway,
            workflow_dispatcher,
            db_readiness,
            token_revocations,
        })
    }

    /// Builds a shared [`RefundExecutionService`] wired to the state's repositories and gateway.
    pub fn refund_executor(&self) -> RefundExecutionService {
        RefundExecutionService::new(
            Arc::clone(&self.orders),
            Arc::clone(&self.cases),
            Arc::clone(&self.refund_txs),
            Arc::clone(&self.settlement),
            Arc::clone(&self.audit_logs),
            Arc::clone(&self.payment_gateway),
        )
        .with_notification_max_attempts(self.notification_outbox_config.max_attempts)
    }

    /// Returns `true` when `user` must complete MFA enrollment before accessing protected routes.
    pub fn is_mfa_setup_required(&self, user: &domain::User) -> bool {
        self.require_mfa_for_privileged_roles
            && user.role.is_privileged_human()
            && !user.mfa_enabled
    }

    /// Builds an [`AttachmentIngestionService`] wired to the state's storage and repositories.
    pub fn attachment_ingestion_service(&self) -> AttachmentIngestionService {
        AttachmentIngestionService::new(
            Arc::clone(&self.attachments),
            Arc::clone(&self.attachment_storage),
            Arc::clone(&self.audit_logs),
        )
    }

    /// Builds a [`NotificationOutboxService`] with a unique per-invocation lease owner ID
    /// prefixed by `worker_prefix`.
    pub fn notification_outbox_service(&self, worker_prefix: &str) -> NotificationOutboxService {
        NotificationOutboxService::new(
            Arc::clone(&self.notification_outbox),
            Arc::clone(&self.line_notifier),
            Arc::clone(&self.audit_logs),
            format!("{worker_prefix}-{}", uuid::Uuid::now_v7()),
            self.notification_outbox_config,
        )
    }
}
