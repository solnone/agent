//! Lightweight internal HTTP server exposing Worker liveness, readiness, and Prometheus metrics.

#[cfg(test)]
mod tests;

use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use axum::{
    Json, Router,
    extract::State,
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use infrastructure::{PROMETHEUS_CONTENT_TYPE, ReadinessProbe, verify_bearer_secret};
use metrics_exporter_prometheus::PrometheusHandle;
use secrecy::SecretString;
use serde::Serialize;

/// Shared state served by the worker probe router.
#[derive(Clone)]
pub(crate) struct WorkerProbeState {
    pub ready: Arc<AtomicBool>,
    pub readiness: Arc<dyn ReadinessProbe>,
    pub metrics_handle: PrometheusHandle,
    pub metrics_bearer_token: Option<SecretString>,
}

#[derive(Serialize)]
struct HealthBody {
    status: &'static str,
    service: &'static str,
}

#[derive(Serialize)]
struct ReadyBody {
    status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<&'static str>,
}

/// Builds the Axum router serving `/healthz`, `/readyz`, and `/metrics` for `refund-worker`.
pub(crate) fn build_worker_probe_router(state: WorkerProbeState) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/metrics", get(metrics))
        .with_state(state)
}

async fn healthz() -> Json<HealthBody> {
    Json(HealthBody {
        status: "ok",
        service: "refund-worker",
    })
}

async fn readyz(State(state): State<WorkerProbeState>) -> Response {
    if !state.ready.load(Ordering::Acquire) {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(ReadyBody {
                status: "not_ready",
                reason: Some("worker not polling"),
            }),
        )
            .into_response();
    }

    if let Err(err) = state.readiness.check().await {
        tracing::error!(error = %err, "worker readiness probe dependency check failed");
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(ReadyBody {
                status: "not_ready",
                reason: Some("backing dependencies unavailable"),
            }),
        )
            .into_response();
    }

    (
        StatusCode::OK,
        Json(ReadyBody {
            status: "ready",
            reason: None,
        }),
    )
        .into_response()
}

async fn metrics(State(state): State<WorkerProbeState>, headers: HeaderMap) -> Response {
    if let Some(expected) = state.metrics_bearer_token.as_ref() {
        let auth_header = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok());
        if !verify_bearer_secret(auth_header, expected) {
            return (
                StatusCode::UNAUTHORIZED,
                [
                    (header::WWW_AUTHENTICATE, "Bearer"),
                    (header::CACHE_CONTROL, "no-store"),
                ],
                Json(serde_json::json!({ "error": "unauthorized" })),
            )
                .into_response();
        }
    }

    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, PROMETHEUS_CONTENT_TYPE),
            (header::CACHE_CONTROL, "no-store"),
        ],
        state.metrics_handle.render(),
    )
        .into_response()
}
