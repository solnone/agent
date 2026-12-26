//! Liveness, readiness, and Prometheus metrics endpoints.

use axum::{
    Json,
    extract::State,
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use infrastructure::verify_bearer_secret;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::{error::ApiError, middleware::TraceId, state::AppState};

/// Health check payload returned by `GET /healthz`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, ToSchema)]
pub struct HealthResponse {
    pub status: String,
    pub service: String,
}

/// Readiness check payload returned by `GET /readyz`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, ToSchema)]
pub struct ReadyResponse {
    pub status: String,
}

/// Liveness probe.
#[utoipa::path(
    get,
    path = "/healthz",
    responses((status = 200, description = "API process is alive", body = HealthResponse))
)]
pub async fn healthz() -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ok".to_owned(),
        service: "refund-api".to_owned(),
    })
}

/// Readiness probe checking backing store availability.
#[utoipa::path(
    get,
    path = "/readyz",
    responses(
        (status = 200, description = "Dependencies ready", body = ReadyResponse),
        (status = 503, description = "Backing dependencies unavailable")
    )
)]
pub async fn readyz(
    State(state): State<AppState>,
    TraceId(trace_id): TraceId,
) -> Result<Json<ReadyResponse>, ApiError> {
    let (db_res, wf_res) = tokio::join!(
        state.db_readiness.check(),
        state.workflow_dispatcher.check_health(),
    );

    if let Err(err) = db_res {
        tracing::error!(%trace_id, error = %err, "readiness probe database check failed");
        return Err(ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "SERVICE_UNAVAILABLE",
            "backing dependencies unavailable",
        )
        .with_trace_id(&trace_id));
    }

    if let Err(err) = wf_res {
        tracing::error!(%trace_id, error = %err, "readiness probe workflow engine check failed");
        return Err(ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "SERVICE_UNAVAILABLE",
            "workflow engine unavailable",
        )
        .with_trace_id(&trace_id));
    }

    Ok(Json(ReadyResponse {
        status: "ready".to_owned(),
    }))
}

/// `Prometheus` metrics scrape endpoint (optionally protected by `METRICS_BEARER_TOKEN`).
pub async fn metrics(
    State(state): State<AppState>,
    TraceId(trace_id): TraceId,
    headers: HeaderMap,
) -> Response {
    if let Some(expected) = state.metrics_bearer_token.as_ref() {
        let auth_header = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok());
        if !verify_bearer_secret(auth_header, expected) {
            return ApiError::unauthorized("invalid or missing metrics bearer token")
                .with_trace_id(&trace_id)
                .into_response();
        }
    }

    let body = state.metrics_handle.as_ref().map_or_else(
        String::new,
        metrics_exporter_prometheus::PrometheusHandle::render,
    );
    (
        StatusCode::OK,
        [
            (
                header::CONTENT_TYPE,
                infrastructure::PROMETHEUS_CONTENT_TYPE,
            ),
            (header::CACHE_CONTROL, "no-store"),
        ],
        body,
    )
        .into_response()
}
