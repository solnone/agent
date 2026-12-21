//! Structured logging and tracing initialization with optional rotating log files.

use std::fs;

use thiserror::Error;
use tracing_appender::{
    non_blocking::{NonBlocking, WorkerGuard},
    rolling::{InitError, RollingFileAppender, Rotation},
};
use tracing_subscriber::{EnvFilter, fmt, layer::SubscriberExt, util::SubscriberInitExt};

use crate::config::{LogFileConfig, LogFormat, LogRotation};

/// Errors encountered while initializing rotating file logging.
#[derive(Debug, Error)]
pub enum TelemetryError {
    /// Configured log file prefix is empty or contains path separators.
    #[error(
        "invalid log file prefix '{prefix}': must be non-empty and must not contain path separators"
    )]
    InvalidPrefix { prefix: String },

    /// Failed to create the configured log directory.
    #[error("failed to create log directory '{dir}': {source}")]
    CreateDir {
        dir: String,
        #[source]
        source: std::io::Error,
    },

    /// Failed to initialize the rolling file appender.
    #[error("failed to initialize rolling log file appender in '{dir}': {source}")]
    RollingInit {
        dir: String,
        #[source]
        source: InitError,
    },
}

/// Initializes global `tracing` subscriber using `RUST_LOG` and the configured format (stdout only).
///
/// Safe to invoke more than once across tests; subsequent calls become no-ops.
pub fn init_tracing(format: LogFormat) {
    let _ = install_subscriber(format, None);
}

/// Initializes global `tracing` subscriber outputting to stdout and optionally to a rotating file.
///
/// Returns `Ok(None)` when file logging is disabled (`dir` is `None` or blank) or when a global
/// subscriber was already installed. Keep the returned [`WorkerGuard`] alive for the lifetime of
/// `main()` so buffered log entries are flushed before process exit.
pub fn init_tracing_with_file(
    format: LogFormat,
    file_prefix: &str,
    file_config: &LogFileConfig,
) -> Result<Option<WorkerGuard>, TelemetryError> {
    let Some(dir) = file_config
        .dir
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        init_tracing(format);
        return Ok(None);
    };

    let prefix = validate_file_prefix(file_prefix)?;
    let appender = build_rolling_appender(dir, prefix, file_config)?;
    let (non_blocking, guard) = tracing_appender::non_blocking(appender);
    let installed = install_subscriber(format, Some(non_blocking));

    Ok(installed.then_some(guard))
}

fn validate_file_prefix(file_prefix: &str) -> Result<&str, TelemetryError> {
    let prefix = file_prefix.trim();
    if prefix.is_empty() || prefix.contains('/') || prefix.contains('\\') || prefix.contains("..") {
        return Err(TelemetryError::InvalidPrefix {
            prefix: file_prefix.to_owned(),
        });
    }
    Ok(prefix)
}

fn install_subscriber(format: LogFormat, file_writer: Option<NonBlocking>) -> bool {
    let filter = default_env_filter();
    let registry = tracing_subscriber::registry().with(filter);

    match format {
        LogFormat::Json => {
            let file_layer = file_writer.map(|writer| {
                fmt::layer()
                    .json()
                    .with_ansi(false)
                    .with_target(true)
                    .with_writer(writer)
            });
            registry
                .with(fmt::layer().json().with_target(true))
                .with(file_layer)
                .try_init()
                .is_ok()
        }
        LogFormat::Pretty => {
            let file_layer = file_writer.map(|writer| {
                fmt::layer()
                    .with_ansi(false)
                    .with_target(true)
                    .with_writer(writer)
            });
            registry
                .with(fmt::layer().pretty().with_target(true))
                .with(file_layer)
                .try_init()
                .is_ok()
        }
    }
}

fn default_env_filter() -> EnvFilter {
    EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("info,tower_http=info,sqlx=warn"))
}

fn build_rolling_appender(
    dir: &str,
    file_prefix: &str,
    file_config: &LogFileConfig,
) -> Result<RollingFileAppender, TelemetryError> {
    fs::create_dir_all(dir).map_err(|source| TelemetryError::CreateDir {
        dir: dir.to_owned(),
        source,
    })?;

    let rotation = match file_config.rotation {
        LogRotation::Daily => Rotation::DAILY,
        LogRotation::Hourly => Rotation::HOURLY,
        LogRotation::Minutely => Rotation::MINUTELY,
        LogRotation::Never => Rotation::NEVER,
    };

    let mut builder = RollingFileAppender::builder()
        .rotation(rotation)
        .filename_prefix(file_prefix)
        .filename_suffix("log");

    if let Some(max_files) = file_config.max_files.filter(|&n| n > 0) {
        builder = builder.max_log_files(max_files);
    }

    builder
        .build(dir)
        .map_err(|source| TelemetryError::RollingInit {
            dir: dir.to_owned(),
            source,
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use uuid::Uuid;

    fn unique_temp_path(label: &str) -> PathBuf {
        std::env::temp_dir().join(format!("refund-agent-{label}-{}", Uuid::new_v4()))
    }

    #[test]
    fn rolling_appender_writes_plain_and_json_without_ansi() {
        let dir = unique_temp_path("telemetry-json");
        let dir_str = dir.to_str().unwrap();
        let file_config = LogFileConfig {
            dir: Some(dir_str.to_owned()),
            rotation: LogRotation::Never,
            max_files: Some(3),
        };

        let appender = build_rolling_appender(dir_str, "test-svc", &file_config).unwrap();
        let (non_blocking, guard) = tracing_appender::non_blocking(appender);
        let subscriber = tracing_subscriber::registry().with(
            fmt::layer()
                .json()
                .with_ansi(false)
                .with_target(true)
                .with_writer(non_blocking),
        );

        tracing::subscriber::with_default(subscriber, || {
            tracing::info!(order_id = "ORD-1", "test file event");
        });
        drop(guard);

        let entries: Vec<PathBuf> = fs::read_dir(&dir)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect();
        assert_eq!(entries.len(), 1);

        let contents = fs::read_to_string(&entries[0]).unwrap();
        assert!(contents.contains("test file event"));
        assert!(contents.contains("ORD-1"));
        assert!(!contents.contains("\x1b["));
        let parsed: serde_json::Value = serde_json::from_str(contents.trim()).unwrap();
        assert_eq!(parsed["fields"]["message"], "test file event");
        assert_eq!(parsed["fields"]["order_id"], "ORD-1");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn init_tracing_with_file_rejects_invalid_prefix() {
        let dir = unique_temp_path("telemetry-invalid-prefix");
        let file_config = LogFileConfig {
            dir: Some(dir.to_str().unwrap().to_owned()),
            ..LogFileConfig::default()
        };

        for bad_prefix in ["", "   ", "../evil", "a/b", "a\\b"] {
            let err = init_tracing_with_file(LogFormat::Json, bad_prefix, &file_config);
            assert!(
                matches!(err, Err(TelemetryError::InvalidPrefix { .. })),
                "expected InvalidPrefix for '{bad_prefix}'"
            );
        }
        assert!(!dir.exists());
    }

    #[test]
    fn build_rolling_appender_fails_when_dir_is_regular_file() {
        let file_path = unique_temp_path("telemetry-file-conflict");
        fs::write(&file_path, b"not a directory").unwrap();

        let file_config = LogFileConfig {
            dir: Some(file_path.to_str().unwrap().to_owned()),
            ..LogFileConfig::default()
        };
        let err = build_rolling_appender(file_path.to_str().unwrap(), "test-svc", &file_config);
        assert!(matches!(err, Err(TelemetryError::CreateDir { .. })));

        let _ = fs::remove_file(&file_path);
    }

    #[test]
    fn init_tracing_with_file_treats_blank_dir_as_disabled() {
        let file_config = LogFileConfig {
            dir: Some("   ".to_owned()),
            ..LogFileConfig::default()
        };
        let guard = init_tracing_with_file(LogFormat::Pretty, "test-svc", &file_config).unwrap();
        assert!(guard.is_none());
    }
}
