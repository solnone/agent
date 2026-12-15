//! Payment gateway adapter with injectable timeout and failure modes for reconciliation testing.

use std::{
    collections::{HashMap, VecDeque},
    sync::{Arc, Mutex},
};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use domain::{
    GatewayError, GatewayQueryResult, GatewayRefundRequest, GatewayRefundResponse, PaymentGateway,
};
use uuid::Uuid;

/// Scriptable fault behaviors for simulating real-world payment gateway failure modes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FaultMode {
    /// Normal immediate success.
    Normal,
    /// Gateway commits the refund internally, then times out before sending HTTP response.
    TimeoutAfterCommit,
    /// Network timeout before request reaches the gateway ledger.
    TimeoutBeforeCommit,
    /// Transient HTTP 503 unavailability.
    Transient503,
    /// Permanent business/bank decline.
    HardDecline(String),
}

#[derive(Debug, Clone)]
struct CommittedRefund {
    provider_tx_id: String,
    amount_minor: i64,
    settled_at: DateTime<Utc>,
}

#[derive(Debug)]
struct MockGatewayState {
    default_mode: FaultMode,
    scripted_faults: VecDeque<FaultMode>,
    committed: HashMap<String, CommittedRefund>,
    declined: HashMap<String, String>,
    total_execute_calls: usize,
}

impl Default for MockGatewayState {
    fn default() -> Self {
        Self {
            default_mode: FaultMode::Normal,
            scripted_faults: VecDeque::new(),
            committed: HashMap::new(),
            declined: HashMap::new(),
            total_execute_calls: 0,
        }
    }
}

/// Fault-injecting payment gateway double verifying idempotency and timeout reconciliation.
#[derive(Debug, Default, Clone)]
pub struct MockPaymentGateway {
    state: Arc<Mutex<MockGatewayState>>,
}

impl MockPaymentGateway {
    /// Creates a new gateway defaulting to `FaultMode::Normal`.
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the fallback fault mode when the scripted queue is empty.
    pub fn set_default_mode(&self, mode: FaultMode) {
        if let Ok(mut guard) = self.state.lock() {
            guard.default_mode = mode;
        }
    }

    /// Enqueues a one-shot fault mode for the next `execute_refund` invocation.
    pub fn enqueue_fault(&self, mode: FaultMode) {
        if let Ok(mut guard) = self.state.lock() {
            guard.scripted_faults.push_back(mode);
        }
    }

    /// Returns the total number of distinct refunds committed on the gateway ledger.
    pub fn committed_refund_count(&self) -> usize {
        self.state.lock().map_or(0, |guard| guard.committed.len())
    }

    /// Returns total `execute_refund` invocations received.
    pub fn total_execute_calls(&self) -> usize {
        self.state
            .lock()
            .map_or(0, |guard| guard.total_execute_calls)
    }
}

#[async_trait]
impl PaymentGateway for MockPaymentGateway {
    async fn execute_refund(
        &self,
        req: GatewayRefundRequest,
    ) -> Result<GatewayRefundResponse, GatewayError> {
        let mut guard = self.state.lock().map_err(|err| {
            GatewayError::TransientUnavailable(format!("gateway lock poisoned: {err}"))
        })?;
        guard.total_execute_calls += 1;

        if let Some(existing) = guard.committed.get(&req.provider_idempotency_key) {
            return Ok(GatewayRefundResponse {
                provider_tx_id: existing.provider_tx_id.clone(),
                settled_at: existing.settled_at,
            });
        }

        if let Some(reason) = guard.declined.get(&req.provider_idempotency_key) {
            return Err(GatewayError::PermanentDecline(reason.clone()));
        }

        let mode = guard
            .scripted_faults
            .pop_front()
            .unwrap_or_else(|| guard.default_mode.clone());

        match mode {
            FaultMode::Normal => {
                let provider_tx_id = format!("pgw-tx-{}", Uuid::new_v4());
                let settled_at = Utc::now();
                guard.committed.insert(
                    req.provider_idempotency_key,
                    CommittedRefund {
                        provider_tx_id: provider_tx_id.clone(),
                        amount_minor: req.amount.minor(),
                        settled_at,
                    },
                );
                Ok(GatewayRefundResponse {
                    provider_tx_id,
                    settled_at,
                })
            }
            FaultMode::TimeoutAfterCommit => {
                let provider_tx_id = format!("pgw-tx-{}", Uuid::new_v4());
                let settled_at = Utc::now();
                guard.committed.insert(
                    req.provider_idempotency_key,
                    CommittedRefund {
                        provider_tx_id,
                        amount_minor: req.amount.minor(),
                        settled_at,
                    },
                );
                Err(GatewayError::TimeoutUnknownOutcome(
                    "gateway timed out after committing refund".to_owned(),
                ))
            }
            FaultMode::TimeoutBeforeCommit => Err(GatewayError::TimeoutUnknownOutcome(
                "network connection timed out before reaching gateway".to_owned(),
            )),
            FaultMode::Transient503 => Err(GatewayError::TransientUnavailable(
                "gateway returned HTTP 503 Service Unavailable".to_owned(),
            )),
            FaultMode::HardDecline(reason) => {
                guard
                    .declined
                    .insert(req.provider_idempotency_key, reason.clone());
                Err(GatewayError::PermanentDecline(reason))
            }
        }
    }

    async fn query_refund_by_idempotency_key(
        &self,
        provider_idempotency_key: &str,
    ) -> Result<GatewayQueryResult, GatewayError> {
        let guard = self.state.lock().map_err(|err| {
            GatewayError::TransientUnavailable(format!("gateway lock poisoned: {err}"))
        })?;

        if let Some(committed) = guard.committed.get(provider_idempotency_key) {
            return Ok(GatewayQueryResult::FoundSucceeded {
                provider_tx_id: committed.provider_tx_id.clone(),
                amount_minor: committed.amount_minor,
            });
        }

        if let Some(reason) = guard.declined.get(provider_idempotency_key) {
            return Ok(GatewayQueryResult::FoundFailed {
                reason: reason.clone(),
            });
        }

        Ok(GatewayQueryResult::NotFound)
    }
}
