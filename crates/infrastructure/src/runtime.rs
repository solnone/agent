//! Shared graceful shutdown signal helpers for API and Worker binaries.

/// Waits for `Ctrl+C` (and `SIGTERM` on Unix) to initiate graceful shutdown.
pub async fn wait_for_shutdown_signal() -> std::io::Result<()> {
    #[cfg(unix)]
    {
        let mut sigterm =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        tokio::select! {
            res = tokio::signal::ctrl_c() => res,
            _ = sigterm.recv() => Ok(()),
        }
    }
    #[cfg(not(unix))]
    {
        tokio::signal::ctrl_c().await
    }
}

/// Infallible graceful shutdown future logging signal listener errors for server hooks.
pub async fn shutdown_signal() {
    if let Err(err) = wait_for_shutdown_signal().await {
        tracing::error!(error = %err, "failed to listen for shutdown signal");
    }
}

/// Awaits an optional background task up to `timeout`, logging a warning if it does not finish.
pub async fn await_shutdown_task(
    name: &'static str,
    handle: Option<tokio::task::JoinHandle<()>>,
    timeout: std::time::Duration,
) {
    if let Some(handle) = handle
        && tokio::time::timeout(timeout, handle).await.is_err()
    {
        tracing::warn!(
            task = name,
            timeout_secs = timeout.as_secs(),
            "background task did not shut down within timeout"
        );
    }
}
