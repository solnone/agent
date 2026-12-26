use std::path::PathBuf;

use uuid::Uuid;

use super::*;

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
fn init_telemetry_rejects_invalid_prefix() {
    let dir = unique_temp_path("telemetry-invalid-prefix");
    let file_config = LogFileConfig {
        dir: Some(dir.to_str().unwrap().to_owned()),
        ..LogFileConfig::default()
    };

    for bad_prefix in ["", "   ", "../evil", "a/b", "a\\b"] {
        let err = init_telemetry(
            LogFormat::Json,
            bad_prefix,
            &file_config,
            &OtelConfig::default(),
        );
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
fn init_telemetry_treats_blank_dir_as_disabled() {
    let file_config = LogFileConfig {
        dir: Some("   ".to_owned()),
        ..LogFileConfig::default()
    };
    let guard = init_telemetry(
        LogFormat::Pretty,
        "test-svc",
        &file_config,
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
