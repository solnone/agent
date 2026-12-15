//! `PostgreSQL` database connection pool helper using `SeaORM` 2.0.

use std::time::Duration;

use domain::DomainError;
use sea_orm::{ConnectOptions, Database, DatabaseConnection};
use secrecy::ExposeSecret;

use crate::config::AppConfig;

/// Connects to `PostgreSQL` with bounded pooling and timeouts.
pub async fn connect_database(config: &AppConfig) -> Result<DatabaseConnection, DomainError> {
    connect_database_url(config.database_url.expose_secret()).await
}

/// Connects to `PostgreSQL` given a raw connection URL.
pub async fn connect_database_url(database_url: &str) -> Result<DatabaseConnection, DomainError> {
    let mut opts = ConnectOptions::new(database_url);
    opts.max_connections(20)
        .min_connections(2)
        .connect_timeout(Duration::from_secs(10))
        .acquire_timeout(Duration::from_secs(10))
        .idle_timeout(Duration::from_secs(300))
        .sqlx_logging(false);

    Database::connect(opts)
        .await
        .map_err(|err| DomainError::Infrastructure(format!("database connection failed: {err}")))
}
