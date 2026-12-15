//! Shared application state injected into Axum handlers and middleware.

use std::sync::Arc;

use domain::{
    ApprovalTaskRepository, AuditLogRepository, IdempotencyStore, LineNotifier, OrderRepository,
    PaymentGateway, RefundCaseRepository, RefundPolicyConfig, RefundTransactionRepository,
    UserRepository,
};
use infrastructure::{
    InMemoryApprovalTaskRepository, InMemoryAuditLogRepository, InMemoryIdempotencyStore,
    InMemoryOrderRepository, InMemoryRefundCaseRepository, InMemoryRefundTransactionRepository,
    InMemoryUserRepository, JwtService, MockLineNotifier, MockPaymentGateway,
};
use metrics_exporter_prometheus::PrometheusHandle;
use secrecy::SecretString;

use crate::workflow_port::{RecordingWorkflowDispatcher, WorkflowDispatcher};

/// Shared dependency container passed to Axum via `Router::with_state`.
#[derive(Clone)]
pub struct AppState {
    pub users: Arc<dyn UserRepository>,
    pub orders: Arc<dyn OrderRepository>,
    pub cases: Arc<dyn RefundCaseRepository>,
    pub approvals: Arc<dyn ApprovalTaskRepository>,
    pub refund_txs: Arc<dyn RefundTransactionRepository>,
    pub idempotency: Arc<dyn IdempotencyStore>,
    pub audit_logs: Arc<dyn AuditLogRepository>,
    pub payment_gateway: Arc<dyn PaymentGateway>,
    pub line_notifier: Arc<dyn LineNotifier>,
    pub workflow_dispatcher: Arc<dyn WorkflowDispatcher>,
    pub jwt_service: JwtService,
    pub policy: RefundPolicyConfig,
    pub line_channel_secret: SecretString,
    pub enable_line_simulator: bool,
    pub cors_allowed_origins: Vec<String>,
    pub metrics_handle: Option<PrometheusHandle>,
}

/// Convenience bundle exposing concrete test doubles backing `AppState::in_memory_for_test`.
pub struct InMemoryTestContext {
    pub state: AppState,
    pub users: InMemoryUserRepository,
    pub orders: InMemoryOrderRepository,
    pub cases: InMemoryRefundCaseRepository,
    pub approvals: InMemoryApprovalTaskRepository,
    pub refund_txs: InMemoryRefundTransactionRepository,
    pub idempotency: InMemoryIdempotencyStore,
    pub audit_logs: InMemoryAuditLogRepository,
    pub payment_gateway: MockPaymentGateway,
    pub line_notifier: MockLineNotifier,
    pub workflow_dispatcher: RecordingWorkflowDispatcher,
}

impl AppState {
    /// Builds an isolated in-memory `AppState` for deterministic contract tests.
    pub fn in_memory_for_test(
        jwt_secret: &str,
        line_channel_secret: &str,
        enable_line_simulator: bool,
    ) -> Result<InMemoryTestContext, domain::DomainError> {
        let users = InMemoryUserRepository::new();
        let orders = InMemoryOrderRepository::new();
        let cases = InMemoryRefundCaseRepository::new();
        let approvals = InMemoryApprovalTaskRepository::new();
        let refund_txs = InMemoryRefundTransactionRepository::new();
        let idempotency = InMemoryIdempotencyStore::new();
        let audit_logs = InMemoryAuditLogRepository::new();
        let payment_gateway = MockPaymentGateway::new();
        let line_notifier = MockLineNotifier::new();
        let workflow_dispatcher = RecordingWorkflowDispatcher::new();
        let jwt_service = JwtService::new(SecretString::from(jwt_secret.to_owned()))?;

        let state = Self {
            users: Arc::new(users.clone()),
            orders: Arc::new(orders.clone()),
            cases: Arc::new(cases.clone()),
            approvals: Arc::new(approvals.clone()),
            refund_txs: Arc::new(refund_txs.clone()),
            idempotency: Arc::new(idempotency.clone()),
            audit_logs: Arc::new(audit_logs.clone()),
            payment_gateway: Arc::new(payment_gateway.clone()),
            line_notifier: Arc::new(line_notifier.clone()),
            workflow_dispatcher: Arc::new(workflow_dispatcher.clone()),
            jwt_service,
            policy: RefundPolicyConfig::default(),
            line_channel_secret: SecretString::from(line_channel_secret.to_owned()),
            enable_line_simulator,
            cors_allowed_origins: vec!["http://localhost:3000".to_owned()],
            metrics_handle: None,
        };

        Ok(InMemoryTestContext {
            state,
            users,
            orders,
            cases,
            approvals,
            refund_txs,
            idempotency,
            audit_logs,
            payment_gateway,
            line_notifier,
            workflow_dispatcher,
        })
    }
}
