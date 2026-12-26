use axum::{
    body::{Body, to_bytes},
    http::Request,
};
use infrastructure::StubReadinessProbe;
use metrics_exporter_prometheus::PrometheusBuilder;
use serde_json::Value;
use tower::ServiceExt;

use super::*;

async fn read_json(resp: Response) -> (StatusCode, Value) {
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    let json = serde_json::from_slice(&bytes).unwrap();
    (status, json)
}

#[tokio::test]
async fn healthz_returns_ok_worker_payload() {
    let recorder = PrometheusBuilder::new().build_recorder();
    let app = build_worker_probe_router(WorkerProbeState {
        ready: Arc::new(AtomicBool::new(false)),
        readiness: Arc::new(StubReadinessProbe::ok()),
        metrics_handle: recorder.handle(),
        metrics_bearer_token: None,
    });

    let resp = app
        .oneshot(
            Request::builder()
                .uri("/healthz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let (status, body) = read_json(resp).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["status"], "ok");
    assert_eq!(body["service"], "refund-worker");
}

#[tokio::test]
async fn readyz_tracks_worker_flag_and_hides_internal_probe_errors() {
    let recorder = PrometheusBuilder::new().build_recorder();
    let ready = Arc::new(AtomicBool::new(false));
    let ok_app = build_worker_probe_router(WorkerProbeState {
        ready: Arc::clone(&ready),
        readiness: Arc::new(StubReadinessProbe::ok()),
        metrics_handle: recorder.handle(),
        metrics_bearer_token: None,
    });

    let resp = ok_app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/readyz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let (status, body) = read_json(resp).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body["status"], "not_ready");

    ready.store(true, Ordering::Release);
    let resp = ok_app
        .oneshot(
            Request::builder()
                .uri("/readyz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let (status, body) = read_json(resp).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["status"], "ready");

    let failing_app = build_worker_probe_router(WorkerProbeState {
        ready: Arc::new(AtomicBool::new(true)),
        readiness: Arc::new(StubReadinessProbe::failing("secret-db-password@host")),
        metrics_handle: recorder.handle(),
        metrics_bearer_token: None,
    });
    let resp = failing_app
        .oneshot(
            Request::builder()
                .uri("/readyz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let (status, body) = read_json(resp).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body["reason"], "backing dependencies unavailable");
    assert!(!body.to_string().contains("secret-db-password"));
}

#[tokio::test]
async fn metrics_endpoint_renders_recorded_worker_counters() {
    let recorder = PrometheusBuilder::new().build_recorder();
    let handle = recorder.handle();
    metrics::with_local_recorder(&recorder, || {
        metrics::counter!("llm_calls_total", "stage" => "rig model call", "outcome" => "ok")
            .increment(2);
        metrics::counter!(
            "llm_tokens_total",
            "provider" => "openai",
            "model" => "gpt-test",
            "stage" => "rig model call",
            "token_type" => "input"
        )
        .increment(1_200);
        metrics::histogram!(
            "llm_call_tokens",
            "provider" => "openai",
            "stage" => "rig model call",
            "token_type" => "input"
        )
        .record(1_200.0);
        metrics::counter!(
            "llm_usage_missing_total",
            "provider" => "sidrune",
            "model" => "sidrune-test",
            "stage" => "rig model call"
        )
        .increment(1);
    });

    let app = build_worker_probe_router(WorkerProbeState {
        ready: Arc::new(AtomicBool::new(true)),
        readiness: Arc::new(StubReadinessProbe::ok()),
        metrics_handle: handle,
        metrics_bearer_token: None,
    });

    let resp = app
        .oneshot(
            Request::builder()
                .uri("/metrics")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let content_type = resp
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    assert!(content_type.starts_with("text/plain"));
    let bytes = to_bytes(resp.into_body(), usize::MAX).await.unwrap();
    let body = String::from_utf8(bytes.to_vec()).unwrap();
    assert!(body.contains("llm_calls_total"));
    assert!(body.contains("rig model call"));
    assert!(body.contains("llm_tokens_total"));
    assert!(body.contains("llm_call_tokens"));
    assert!(body.contains("llm_usage_missing_total"));
}

#[tokio::test]
async fn metrics_endpoint_enforces_bearer_token_when_configured() {
    let recorder = PrometheusBuilder::new().build_recorder();
    let app = build_worker_probe_router(WorkerProbeState {
        ready: Arc::new(AtomicBool::new(true)),
        readiness: Arc::new(StubReadinessProbe::ok()),
        metrics_handle: recorder.handle(),
        metrics_bearer_token: Some(SecretString::from(
            "worker-metrics-bearer-token-at-least-32-bytes".to_owned(),
        )),
    });

    let missing = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/metrics")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(missing.status(), StatusCode::UNAUTHORIZED);

    let wrong = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/metrics")
                .header(header::AUTHORIZATION, "Bearer wrong-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(wrong.status(), StatusCode::UNAUTHORIZED);

    let valid = app
        .oneshot(
            Request::builder()
                .uri("/metrics")
                .header(
                    header::AUTHORIZATION,
                    "Bearer worker-metrics-bearer-token-at-least-32-bytes",
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(valid.status(), StatusCode::OK);
}

#[tokio::test]
async fn readyz_returns_503_when_any_composite_dependency_fails() {
    let recorder = PrometheusBuilder::new().build_recorder();
    let composite = infrastructure::CompositeReadinessProbe::new([
        (
            "postgres",
            Arc::new(StubReadinessProbe::ok()) as Arc<dyn ReadinessProbe>,
        ),
        (
            "temporal",
            Arc::new(StubReadinessProbe::failing("grpc unavailable")) as Arc<dyn ReadinessProbe>,
        ),
    ]);
    let app = build_worker_probe_router(WorkerProbeState {
        ready: Arc::new(AtomicBool::new(true)),
        readiness: Arc::new(composite),
        metrics_handle: recorder.handle(),
        metrics_bearer_token: None,
    });

    let resp = app
        .oneshot(
            Request::builder()
                .uri("/readyz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
}
