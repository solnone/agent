//! Structured logging, rotating log files, and optional OpenTelemetry OTLP tracing initialization.

use std::{collections::HashMap, fs};

use opentelemetry::{
    Context, global,
    propagation::TextMapPropagator as _,
    trace::{TraceContextExt as _, TracerProvider as _},
};
use opentelemetry_otlp::WithExportConfig as _;
use opentelemetry_sdk::{
    Resource,
    propagation::TraceContextPropagator,
    trace::{Sampler, SdkTracerProvider},
};
use thiserror::Error;
use tracing_appender::{
    non_blocking::{NonBlocking, WorkerGuard},
    rolling::{InitError, RollingFileAppender, Rotation},
};
use tracing_opentelemetry::OpenTelemetrySpanExt as _;
use tracing_subscriber::{EnvFilter, fmt, layer::SubscriberExt, util::SubscriberInitExt};

use crate::config::{LogFileConfig, LogFormat, LogRotation, OtelConfig};

/// Errors encountered while initializing rotating file logging or OpenTelemetry export.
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

    /// Failed to initialize the OpenTelemetry OTLP exporter or tracer provider.
    #[error("failed to initialize OpenTelemetry tracing: {0}")]
    OtelInit(String),
}

/// Lifetime guard flushing buffered file logs and OpenTelemetry spans on process shutdown.
pub struct TelemetryGuard {
    _file_guard: Option<WorkerGuard>,
    tracer_provider: Option<SdkTracerProvider>,
}

impl TelemetryGuard {
    /// Returns `true` when an OpenTelemetry OTLP tracer provider was installed and active.
    pub const fn otel_enabled(&self) -> bool {
        self.tracer_provider.is_some()
    }
}

impl Drop for TelemetryGuard {
    fn drop(&mut self) {
        if let Some(provider) = self.tracer_provider.take() {
            let _ = provider.shutdown();
        }
    }
}

/// Initializes global `tracing` subscriber using `RUST_LOG` and the configured format (stdout only).
///
/// Safe to invoke more than once across tests; subsequent calls become no-ops.
pub fn init_tracing(format: LogFormat) {
    let _ = install_subscriber(format, None, None);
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
    let Some((non_blocking, guard)) = prepare_file_writer(file_prefix, file_config)? else {
        init_tracing(format);
        return Ok(None);
    };
    let installed = install_subscriber(format, Some(non_blocking), None);
    Ok(installed.then_some(guard))
}

/// Initializes structured stdout logging, optional rotating log file output, and optional
/// OpenTelemetry OTLP trace export.
///
/// Keep the returned [`TelemetryGuard`] alive for the duration of `main()` so buffered logs and
/// pending trace spans are flushed cleanly on shutdown.
pub fn init_telemetry(
    format: LogFormat,
    default_service_name: &str,
    file_config: &LogFileConfig,
    otel_config: &OtelConfig,
) -> Result<TelemetryGuard, TelemetryError> {
    global::set_text_map_propagator(TraceContextPropagator::new());
    let file_writer_pair = prepare_file_writer(default_service_name, file_config)?;
    let (file_writer, file_guard) = match file_writer_pair {
        Some((writer, guard)) => (Some(writer), Some(guard)),
        None => (None, None),
    };

    let service_name = otel_config
        .service_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(default_service_name);

    let tracer_provider = match otel_config
        .otlp_endpoint
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(endpoint) => Some(build_tracer_provider(
            endpoint,
            service_name,
            otel_config.sample_ratio,
        )?),
        None => None,
    };

    let otel_layer = tracer_provider.as_ref().map(|provider| {
        tracing_opentelemetry::layer().with_tracer(provider.tracer(service_name.to_owned()))
    });

    let installed = install_subscriber(format, file_writer, otel_layer);
    if !installed {
        if let Some(provider) = tracer_provider {
            let _ = provider.shutdown();
        }
        return Ok(TelemetryGuard {
            _file_guard: None,
            tracer_provider: None,
        });
    }

    Ok(TelemetryGuard {
        _file_guard: file_guard,
        tracer_provider,
    })
}

/// Extracts an `OpenTelemetry` parent [`Context`] from optional W3C `traceparent` / `tracestate`
/// headers. Empty or malformed values yield an empty (invalid) context without failing.
pub fn extract_context_from_trace_headers(
    traceparent: Option<&str>,
    tracestate: Option<&str>,
) -> Context {
    let mut carrier = HashMap::new();
    if let Some(tp) = traceparent.map(str::trim).filter(|s| !s.is_empty()) {
        carrier.insert("traceparent".to_owned(), tp.to_owned());
    }
    if let Some(ts) = tracestate.map(str::trim).filter(|s| !s.is_empty()) {
        carrier.insert("tracestate".to_owned(), ts.to_owned());
    }
    TraceContextPropagator::new().extract(&carrier)
}

/// Attaches a valid W3C parent trace context parsed from `traceparent`/`tracestate` onto `span`.
///
/// Silently ignores absent or malformed headers so callers can invoke this unconditionally on
/// ingress requests and Temporal activity spans.
pub fn attach_parent_trace_context(
    span: &tracing::Span,
    traceparent: Option<&str>,
    tracestate: Option<&str>,
) {
    let parent_cx = extract_context_from_trace_headers(traceparent, tracestate);
    if parent_cx.span().span_context().is_valid() {
        let _ = span.set_parent(parent_cx);
    }
}

/// Attaches a valid W3C `traceparent` header as the parent of `span`.
pub fn attach_parent_traceparent(span: &tracing::Span, traceparent: Option<&str>) {
    attach_parent_trace_context(span, traceparent, None);
}

/// Serializes the active `tracing` span's W3C Trace Context headers (`traceparent`, optional
/// `tracestate`). Returns an empty list when no valid `OTel` span context is active.
pub fn current_trace_headers() -> Vec<(String, String)> {
    let mut carrier = HashMap::new();
    let cx = tracing::Span::current().context();
    TraceContextPropagator::new().inject_context(&cx, &mut carrier);
    carrier
        .into_iter()
        .filter(|(_, value)| !value.trim().is_empty())
        .collect()
}

/// Returns the active `tracing` span's W3C `traceparent` value, if valid.
pub fn current_traceparent() -> Option<String> {
    current_trace_headers()
        .into_iter()
        .find(|(key, _)| key.eq_ignore_ascii_case("traceparent"))
        .map(|(_, value)| value)
}

/// Injects the active span's W3C `traceparent` (and optional `tracestate`) headers onto an
/// outbound `reqwest` request builder.
pub fn inject_current_trace_headers(mut req: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
    for (key, value) in current_trace_headers() {
        req = req.header(key, value);
    }
    req
}

fn prepare_file_writer(
    file_prefix: &str,
    file_config: &LogFileConfig,
) -> Result<Option<(NonBlocking, WorkerGuard)>, TelemetryError> {
    let Some(dir) = file_config
        .dir
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Ok(None);
    };

    let prefix = validate_file_prefix(file_prefix)?;
    let appender = build_rolling_appender(dir, prefix, file_config)?;
    Ok(Some(tracing_appender::non_blocking(appender)))
}

fn build_tracer_provider(
    endpoint: &str,
    service_name: &str,
    sample_ratio: f64,
) -> Result<SdkTracerProvider, TelemetryError> {
    let exporter = opentelemetry_otlp::SpanExporter::builder()
        .with_http()
        .with_endpoint(endpoint)
        .build()
        .map_err(|err| TelemetryError::OtelInit(err.to_string()))?;

    let resource = Resource::builder()
        .with_service_name(service_name.to_owned())
        .build();

    let sampler = Sampler::ParentBased(Box::new(Sampler::TraceIdRatioBased(sample_ratio)));

    Ok(SdkTracerProvider::builder()
        .with_resource(resource)
        .with_sampler(sampler)
        .with_batch_exporter(exporter)
        .build())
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

fn install_subscriber(
    format: LogFormat,
    file_writer: Option<NonBlocking>,
    otel_layer: Option<
        tracing_opentelemetry::OpenTelemetryLayer<
            tracing_subscriber::layer::Layered<EnvFilter, tracing_subscriber::Registry>,
            opentelemetry_sdk::trace::Tracer,
        >,
    >,
) -> bool {
    let filter = default_env_filter();
    let registry = tracing_subscriber::registry().with(filter).with(otel_layer);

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
#[allow(clippy::unwrap_used)]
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

    #[test]
    fn init_telemetry_without_endpoint_disables_otel() {
        let guard = init_telemetry(
            LogFormat::Pretty,
            "test-svc",
            &LogFileConfig::default(),
            &OtelConfig::default(),
        )
        .unwrap();
        assert!(!guard.otel_enabled());
    }

    #[test]
    fn build_tracer_provider_constructs_and_shuts_down_cleanly() {
        let provider =
            build_tracer_provider("http://127.0.0.1:4318/v1/traces", "refund-test", 0.5).unwrap();
        let _tracer = provider.tracer("refund-test");
        let _ = provider.shutdown();
    }

    #[test]
    fn traceparent_round_trips_trace_id_across_span_boundaries() {
        let provider = SdkTracerProvider::builder().build();
        let tracer = provider.tracer("traceparent-test");
        let subscriber =
            tracing_subscriber::registry().with(tracing_opentelemetry::layer().with_tracer(tracer));

        tracing::subscriber::with_default(subscriber, || {
            let parent_span = tracing::info_span!("parent");
            let parent_entered = parent_span.enter();
            let tp = current_traceparent().expect("active OTel span should emit traceparent");
            let parent_sc = tracing::Span::current()
                .context()
                .span()
                .span_context()
                .clone();
            assert!(parent_sc.is_valid());
            assert!(tp.starts_with("00-"));
            drop(parent_entered);

            let child_span = tracing::info_span!("child");
            attach_parent_traceparent(&child_span, Some(&tp));
            let child_entered = child_span.enter();
            let child_sc = tracing::Span::current()
                .context()
                .span()
                .span_context()
                .clone();
            assert_eq!(child_sc.trace_id(), parent_sc.trace_id());
            assert_ne!(child_sc.span_id(), parent_sc.span_id());
            drop(child_entered);

            // Malformed or empty traceparent headers are safely ignored without panicking.
            let isolated_span = tracing::info_span!("isolated");
            attach_parent_traceparent(&isolated_span, Some("not-a-valid-traceparent"));
            attach_parent_traceparent(&isolated_span, Some(""));
            let iso_entered = isolated_span.enter();
            let iso_sc = tracing::Span::current()
                .context()
                .span()
                .span_context()
                .clone();
            assert_ne!(iso_sc.trace_id(), parent_sc.trace_id());
            drop(iso_entered);
        });

        let _ = provider.shutdown();
    }

    #[tokio::test]
    async fn inject_current_trace_headers_sends_w3c_traceparent_over_http() {
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::TcpListener,
        };
        use tracing::Instrument as _;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = [0_u8; 4096];
            let n = stream.read(&mut buf).await.unwrap();
            let req_text = String::from_utf8_lossy(&buf[..n]).into_owned();
            let resp = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            let _ = stream.write_all(resp.as_bytes()).await;
            req_text
        });

        let provider = SdkTracerProvider::builder().build();
        let tracer = provider.tracer("http-prop-test");
        let subscriber =
            tracing_subscriber::registry().with(tracing_opentelemetry::layer().with_tracer(tracer));
        let dispatch = tracing::Dispatch::new(subscriber);
        let _default = tracing::dispatcher::set_default(&dispatch);

        let span = tracing::info_span!("outbound_http");
        let expected_trace_id = span.context().span().span_context().trace_id().to_string();

        let client = reqwest::Client::new();
        let url = format!("http://{addr}/probe");
        let resp = async move { inject_current_trace_headers(client.get(url)).send().await }
            .instrument(span)
            .await
            .unwrap();
        assert!(resp.status().is_success());

        let raw_req = server.await.unwrap();
        let lower = raw_req.to_ascii_lowercase();
        let tp_line = lower
            .lines()
            .find(|line| line.starts_with("traceparent:"))
            .unwrap_or_else(|| panic!("missing traceparent header in request:\n{raw_req}"));
        assert!(
            tp_line.contains(&expected_trace_id),
            "expected trace_id {expected_trace_id} in header '{tp_line}'"
        );

        let _ = provider.shutdown();
    }
}
