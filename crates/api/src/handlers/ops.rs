//! Lightweight Operations & HITL Approval Dashboard served at `GET /ops` with strict CSP.
//!
//! Static HTML, CSS, and JavaScript live under `crates/api/assets/ops/` so `/ops` enforces
//! `script-src 'self'; style-src 'self'` without `'unsafe-inline'`.

use std::sync::OnceLock;

use axum::{
    extract::{Path, State},
    http::{HeaderValue, StatusCode, header},
    response::{Html, IntoResponse, Response},
};

use crate::state::AppState;

const OPS_HTML_TEMPLATE: &str = include_str!("../../assets/ops/index.html");
const OPS_CSS: &str = include_str!("../../assets/ops/ops.css");
const OPS_JS: &str = include_str!("../../assets/ops/ops.js");
const OPS_SIMULATOR_JS: &str = include_str!("../../assets/ops/simulator.js");
const OPS_MODULES: &[(&str, &str)] = &[
    (
        "state.js",
        include_str!("../../assets/ops/modules/state.js"),
    ),
    ("api.js", include_str!("../../assets/ops/modules/api.js")),
    (
        "dialog.js",
        include_str!("../../assets/ops/modules/dialog.js"),
    ),
    (
        "pagination.js",
        include_str!("../../assets/ops/modules/pagination.js"),
    ),
    (
        "notifications.js",
        include_str!("../../assets/ops/modules/notifications.js"),
    ),
    (
        "case_detail.js",
        include_str!("../../assets/ops/modules/case_detail.js"),
    ),
    (
        "approvals.js",
        include_str!("../../assets/ops/modules/approvals.js"),
    ),
    (
        "cases.js",
        include_str!("../../assets/ops/modules/cases.js"),
    ),
    (
        "orders.js",
        include_str!("../../assets/ops/modules/orders.js"),
    ),
    (
        "users.js",
        include_str!("../../assets/ops/modules/users.js"),
    ),
    ("mfa.js", include_str!("../../assets/ops/modules/mfa.js")),
];

const SIMULATOR_SCRIPT_TAG: &str =
    r#"<script type="module" src="/ops/assets/simulator.js"></script>"#;
const SIMULATOR_CARD_HTML: &str = r#"<div class="card">
      <h2>Local LINE Simulator (Development Mode)</h2>
      <div class="row mb-10">
        <input id="simUser" value="U-DEMO-CUSTOMER" placeholder="LINE User ID" />
        <input id="simText" class="flex-1" value="不好意思，這筆訂單 ORD-2026-001 還能退款嗎？" placeholder="顧客訊息" />
        <button id="sendSimBtn" type="button">模擬發送 LINE 訊息</button>
      </div>
      <div class="row">
        <input id="simImageFile" type="file" accept="image/jpeg,image/png,image/webp" />
        <button id="sendSimImageBtn" type="button">模擬上傳佐證圖片</button>
      </div>
    </div>"#;

const SWAGGER_LINK_HTML: &str =
    r#" · <a href="/swagger-ui" class="accent-link">OpenAPI / Swagger UI</a>"#;

fn render_ops_html(enable_simulator: bool, enable_swagger_ui: bool) -> String {
    let (sim_section, sim_script_tag, default_email, default_password) = if enable_simulator {
        (
            SIMULATOR_CARD_HTML,
            SIMULATOR_SCRIPT_TAG,
            "reviewer@example.com",
            "Reviewer123!",
        )
    } else {
        ("", "", "", "")
    };
    let swagger_link = if enable_swagger_ui {
        SWAGGER_LINK_HTML
    } else {
        ""
    };
    OPS_HTML_TEMPLATE
        .replace("__SWAGGER_LINK__", swagger_link)
        .replace("__SIMULATOR_SECTION__", sim_section)
        .replace("__SIMULATOR_SCRIPT_TAG__", sim_script_tag)
        .replace("__DEFAULT_EMAIL__", default_email)
        .replace("__DEFAULT_PASSWORD__", default_password)
}

fn static_asset_response(content_type: &'static str, body: &'static str) -> Response {
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, HeaderValue::from_static(content_type)),
            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
        ],
        body,
    )
        .into_response()
}

static OPS_HTML_CACHE: [OnceLock<String>; 4] = [
    OnceLock::new(),
    OnceLock::new(),
    OnceLock::new(),
    OnceLock::new(),
];

/// Serves the Operations & HITL Approval Dashboard HTML page.
pub async fn ops_dashboard(State(state): State<AppState>) -> Html<&'static str> {
    let sim = state.enable_line_simulator;
    let swagger = state.operational_endpoints.swagger_ui;
    let idx = (usize::from(sim) << 1) | usize::from(swagger);
    let html = OPS_HTML_CACHE[idx].get_or_init(|| render_ops_html(sim, swagger));
    Html(html.as_str())
}

/// Serves the external stylesheet for `/ops`.
pub async fn ops_css() -> Response {
    static_asset_response("text/css; charset=utf-8", OPS_CSS)
}

/// Serves the external JavaScript bundle for `/ops`.
pub async fn ops_js() -> Response {
    static_asset_response("application/javascript; charset=utf-8", OPS_JS)
}

/// Serves an allow-listed ES module script under `/ops/assets/modules/{file}`.
pub async fn ops_module_js(Path(file): Path<String>) -> Response {
    let Some((_, body)) = OPS_MODULES.iter().find(|(name, _)| *name == file.as_str()) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    static_asset_response("application/javascript; charset=utf-8", body)
}

/// Serves the development-only LINE simulator script for `/ops`.
pub async fn ops_simulator_js() -> Response {
    static_asset_response("application/javascript; charset=utf-8", OPS_SIMULATOR_JS)
}
