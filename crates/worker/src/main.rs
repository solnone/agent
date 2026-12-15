//! Binary entrypoint for the Temporal Rust Worker hosting refund workflows and activities.

use anyhow::Context;
use infrastructure::{AppConfig, init_tracing};
use tracing::info;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let config = AppConfig::from_env().context("failed to load worker configuration")?;
    init_tracing(config.log_format);

    info!(
        temporal_target = %config.temporal_target_url,
        namespace = %config.temporal_namespace,
        task_queue = %config.temporal_task_queue,
        "refund-worker initialized (Phase 0 skeleton); awaiting Ctrl+C"
    );

    if let Err(err) = tokio::signal::ctrl_c().await {
        tracing::error!(error = %err, "failed to install Ctrl+C signal handler");
    }

    info!("refund-worker shut down cleanly");
    Ok(())
}
