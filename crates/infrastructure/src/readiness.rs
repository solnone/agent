//! Shared backing-dependency readiness probes for API and Worker `/readyz` endpoints.

use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use async_trait::async_trait;
use sea_orm::DatabaseConnection;

const DEFAULT_READINESS_PING_TIMEOUT: Duration = Duration::from_secs(3);

/// Health probe verifying backing dependencies are reachable and responsive.
#[async_trait]
pub trait ReadinessProbe: Send + Sync {
    /// Returns `Ok(())` when every configured backing dependency passes its check.
    async fn check(&self) -> Result<(), String>;
}

/// PostgreSQL connectivity probe pinging one or more named pools concurrently with a timeout.
#[derive(Clone)]
pub struct PgReadinessProbe {
    pools: Vec<(&'static str, DatabaseConnection)>,
    timeout: Duration,
}

impl PgReadinessProbe {
    /// Wraps a single `SeaORM` database pool as a readiness probe.
    pub fn single(db: DatabaseConnection) -> Self {
        Self::with_pools([("main", db)])
    }

    /// Wraps multiple named `SeaORM` database pools checked concurrently on each probe.
    pub fn with_pools(pools: impl IntoIterator<Item = (&'static str, DatabaseConnection)>) -> Self {
        Self {
            pools: pools.into_iter().collect(),
            timeout: DEFAULT_READINESS_PING_TIMEOUT,
        }
    }

    /// Overrides the per-pool ping timeout (clamped to at least 100ms).
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout.max(Duration::from_millis(100));
        self
    }
}

#[async_trait]
impl ReadinessProbe for PgReadinessProbe {
    async fn check(&self) -> Result<(), String> {
        let timeout = self.timeout;
        let checks = self.pools.iter().map(|(name, db)| async move {
            tokio::time::timeout(timeout, db.ping())
                .await
                .map_err(|_| {
                    format!(
                        "pool '{name}' ping timed out after {}ms",
                        timeout.as_millis()
                    )
                })?
                .map_err(|err| format!("pool '{name}' ping failed: {err}"))
        });
        let _ = futures::future::try_join_all(checks).await?;
        Ok(())
    }
}

/// Aggregates multiple named [`ReadinessProbe`] checks concurrently.
#[derive(Clone)]
pub struct CompositeReadinessProbe {
    probes: Vec<(&'static str, Arc<dyn ReadinessProbe>)>,
}

impl CompositeReadinessProbe {
    /// Constructs a composite probe running all supplied probes concurrently.
    pub fn new(probes: impl IntoIterator<Item = (&'static str, Arc<dyn ReadinessProbe>)>) -> Self {
        Self {
            probes: probes.into_iter().collect(),
        }
    }
}

#[async_trait]
impl ReadinessProbe for CompositeReadinessProbe {
    async fn check(&self) -> Result<(), String> {
        let checks = self.probes.iter().map(|(name, probe)| async move {
            probe.check().await.map_err(|err| format!("{name}: {err}"))
        });
        let _ = futures::future::try_join_all(checks).await?;
        Ok(())
    }
}

/// Controllable in-memory [`ReadinessProbe`] for contract and unit tests.
#[derive(Debug, Default, Clone)]
pub struct StubReadinessProbe {
    error: Arc<Mutex<Option<String>>>,
}

impl StubReadinessProbe {
    /// Creates a healthy probe returning `Ok(())`.
    pub fn ok() -> Self {
        Self::default()
    }

    /// Creates a failing probe returning `Err(err)`.
    pub fn failing(err: impl Into<String>) -> Self {
        let probe = Self::default();
        probe.set_error(Some(err.into()));
        probe
    }

    /// Sets or clears the synthetic error returned by [`ReadinessProbe::check`].
    pub fn set_error(&self, err: Option<String>) {
        if let Ok(mut guard) = self.error.lock() {
            *guard = err;
        }
    }
}

#[async_trait]
impl ReadinessProbe for StubReadinessProbe {
    async fn check(&self) -> Result<(), String> {
        let guard = self
            .error
            .lock()
            .map_err(|err| format!("stub readiness probe lock poisoned: {err}"))?;
        match guard.as_deref() {
            Some(msg) => Err(msg.to_owned()),
            None => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn composite_readiness_probe_aggregates_all_checks() {
        let db = StubReadinessProbe::ok();
        let temporal = StubReadinessProbe::ok();
        let composite = CompositeReadinessProbe::new([
            ("postgres", Arc::new(db.clone()) as Arc<dyn ReadinessProbe>),
            (
                "temporal",
                Arc::new(temporal.clone()) as Arc<dyn ReadinessProbe>,
            ),
        ]);
        assert!(composite.check().await.is_ok());

        temporal.set_error(Some("connection refused".to_owned()));
        let err = composite.check().await.unwrap_err();
        assert!(err.contains("temporal") && err.contains("connection refused"));
    }
}
