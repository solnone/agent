//! Structured logging, rotating log files, and optional OpenTelemetry OTLP tracing initialization.

#[cfg(test)]
mod tests;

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

fn extract_context_from_trace_headers(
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
