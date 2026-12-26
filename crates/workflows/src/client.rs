//! Temporal gRPC client connection and bounded readiness probe helpers.

use std::{str::FromStr, time::Duration};

use anyhow::Context;
use async_trait::async_trait;
use infrastructure::ReadinessProbe;
use temporalio_client::{
    Client, ClientOptions, Connection, ConnectionOptions, Url, WorkflowCountOptions,
};

/// Default timeout for bounded Temporal readiness checks.
pub const DEFAULT_TEMPORAL_READINESS_TIMEOUT: Duration = Duration::from_secs(3);

/// Connects to a `Temporal` server and returns a namespace-scoped [`Client`].
pub async fn connect_temporal_client(target_url: &str, namespace: &str) -> anyhow::Result<Client> {
    let url = Url::from_str(target_url)
        .with_context(|| format!("invalid Temporal target URL '{target_url}'"))?;
    let connection = Connection::connect(ConnectionOptions::new(url).build())
        .await
        .with_context(|| format!("failed to connect to Temporal at {target_url}"))?;
    Client::new(connection, ClientOptions::new(namespace).build())
        .with_context(|| format!("failed to build Temporal client for namespace '{namespace}'"))
}

/// Checks Temporal connectivity with a bounded `count_workflows` RPC.
pub async fn check_temporal_health(client: &Client, timeout: Duration) -> Result<(), String> {
    tokio::time::timeout(
        timeout,
        client.count_workflows("", WorkflowCountOptions::default()),
    )
    .await
    .map_err(|_| {
        format!(
            "Temporal health check timed out after {}ms",
            timeout.as_millis()
        )
    })?
    .map(|_| ())
    .map_err(|err| format!("Temporal health check failed: {err}"))
}

/// Temporal connectivity probe issuing a bounded `count_workflows` RPC.
#[derive(Clone)]
pub struct TemporalReadinessProbe {
    client: Client,
    timeout: Duration,
}

impl TemporalReadinessProbe {
    /// Wraps a connected Temporal [`Client`] as a readiness probe with the default timeout.
    pub const fn new(client: Client) -> Self {
        Self {
            client,
            timeout: DEFAULT_TEMPORAL_READINESS_TIMEOUT,
        }
    }

    /// Overrides the timeout applied to each readiness RPC.
    #[must_use]
    pub const fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }
}

#[async_trait]
impl ReadinessProbe for TemporalReadinessProbe {
    async fn check(&self) -> Result<(), String> {
        check_temporal_health(&self.client, self.timeout).await
    }
}
