//! `PostgreSQL` database connection pool helpers using `SeaORM` 2.0.

use std::time::Duration;

use domain::DomainError;
pub use sea_orm::DatabaseConnection;
use sea_orm::{ConnectOptions, Database};
use secrecy::ExposeSecret;

use crate::config::{AppConfig, DatabasePoolConfig};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const ACQUIRE_TIMEOUT: Duration = Duration::from_secs(10);
const IDLE_TIMEOUT: Duration = Duration::from_secs(300);

/// Builds bounded `SeaORM` connection options for the given pool sizing.
pub fn build_connect_options(
    database_url: &str,
    max_connections: u32,
    min_connections: u32,
) -> ConnectOptions {
    let mut opts = ConnectOptions::new(database_url);
    opts.max_connections(max_connections)
        .min_connections(min_connections)
        .connect_timeout(CONNECT_TIMEOUT)
        .acquire_timeout(ACQUIRE_TIMEOUT)
        .idle_timeout(IDLE_TIMEOUT)
        .sqlx_logging(false);
    opts
}

/// Connects to the main `PostgreSQL` pool using configured bounds from `AppConfig`.
pub async fn connect_database(config: &AppConfig) -> Result<DatabaseConnection, DomainError> {
    let opts = build_connect_options(
        config.database_url.expose_secret(),
        config.db_pool.max_connections,
        config.db_pool.min_connections,
    );
    Database::connect(opts)
        .await
        .map_err(|err| DomainError::Infrastructure(format!("database connection failed: {err}")))
}

/// Connects to an isolated `PostgreSQL` pool dedicated to per-customer advisory session locks.
///
/// Keeping session locks off the main pool prevents slow external Temporal RPCs from
/// starving core business queries, login, and readiness probes.
pub async fn connect_session_lock_database(
    config: &AppConfig,
) -> Result<DatabaseConnection, DomainError> {
    let max_conns = config.db_pool.session_lock_max_connections;
    let min_conns = 1.min(max_conns);
    let opts = build_connect_options(config.database_url.expose_secret(), max_conns, min_conns);
    Database::connect(opts).await.map_err(|err| {
        DomainError::Infrastructure(format!("session lock database connection failed: {err}"))
    })
}

/// Connects to `PostgreSQL` given a raw connection URL using default pool bounds.
pub async fn connect_database_url(database_url: &str) -> Result<DatabaseConnection, DomainError> {
    let defaults = DatabasePoolConfig::default();
    let opts = build_connect_options(
        database_url,
        defaults.max_connections,
        defaults.min_connections,
    );
    Database::connect(opts)
        .await
        .map_err(|err| DomainError::Infrastructure(format!("database connection failed: {err}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_connect_options_applies_pool_sizing_and_timeouts() {
        let opts = build_connect_options("postgres://user:pass@localhost:5432/db", 40, 5);
        assert_eq!(opts.get_max_connections(), Some(40));
        assert_eq!(opts.get_min_connections(), Some(5));
        assert_eq!(opts.get_connect_timeout(), Some(CONNECT_TIMEOUT));
        assert_eq!(opts.get_acquire_timeout(), Some(ACQUIRE_TIMEOUT));
        assert_eq!(opts.get_idle_timeout(), Some(Some(IDLE_TIMEOUT)));
        assert!(!opts.get_sqlx_logging());
    }
}
