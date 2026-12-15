//! Temporal gRPC client connection helper.

use std::str::FromStr;

use anyhow::Context;
use temporalio_client::{Client, ClientOptions, Connection, ConnectionOptions, Url};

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
