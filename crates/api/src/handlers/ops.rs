//! Lightweight self-contained Operations & HITL Approval Dashboard served at `GET /ops`.

use std::sync::OnceLock;

use axum::{extract::State, response::Html};

use crate::state::AppState;

const OPS_HTML_TEMPLATE: &str = r#"<!doctype html>
<html lang="zh-Hant">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Refund Agent Ops &amp; HITL Dashboard</title>
  <style>
    :root { --bg:#0f172a; --card:#1e293b; --text:#e2e8f0; --muted:#94a3b8; --accent:#38bdf8; --ok:#22c55e; --warn:#f59e0b; --danger:#ef4444; }
    body { font-family: system-ui, -apple-system, sans-serif; background:var(--bg); color:var(--text); margin:0; padding:24px; }
    .container { max-width:1040px; margin:0 auto; display:grid; gap:18px; }
    .card { background:var(--card); border-radius:10px; padding:18px; border:1px solid #334155; }
    h1, h2 { margin:0 0 12px 0; }
    .row { display:flex; gap:10px; flex-wrap:wrap; align-items:center; }
    input, button { padding:8px 12px; border-radius:6px; border:1px solid #475569; background:#0f172a; color:var(--text); }
    button { cursor:pointer; background:#0284c7; border-color:#0284c7; font-weight:600; }
    button.approve { background:var(--ok); border-color:var(--ok); color:#052e16; }
    button.reject { background:var(--danger); border-color:var(--danger); }
    button.info { background:var(--warn); border-color:var(--warn); color:#451a03; }
    table { width:100%; border-collapse:collapse; font-size:14px; }
    th, td { text-align:left; padding:10px; border-bottom:1px solid #334155; }
    .muted { color:var(--muted); font-size:13px; }
    pre { background:#020617; padding:12px; border-radius:6px; overflow:auto; font-size:12px; }
  </style>
</head>
<body>
  <div class="container">
    <div class="card">
      <h1>LINE AI Refund Agent — Ops &amp; HITL 審核控制台</h1>
      <p class="muted">Role 4 Human Reviewer &amp; Auditor Portal · <a href="/swagger-ui" style="color:var(--accent)">OpenAPI / Swagger UI</a></p>
      <div class="row">
        <input id="email" value="__DEFAULT_EMAIL__" placeholder="Email" />
        <input id="password" type="password" value="__DEFAULT_PASSWORD__" placeholder="Password" />
        <button onclick="login()">登入取得 JWT</button>
        <span id="authStatus" class="muted">尚未登入</span>
      </div>
    </div>

    <div class="card">
      <div class="row" style="justify-content:space-between;">
        <h2>待審核案件 (Pending Approvals)</h2>
        <div class="row">
          <button onclick="loadApprovals()">重新整理</button>
          <button onclick="verifyAudit()">驗證 Audit Hash-Chain</button>
        </div>
      </div>
      <table>
        <thead>
          <tr><th>Task ID</th><th>Case ID</th><th>Required Role</th><th>Status</th><th>SLA Due</th><th>決策操作</th></tr>
        </thead>
        <tbody id="approvalRows"><tr><td colspan="6" class="muted">請先登入後點擊重新整理</td></tr></tbody>
      </table>
    </div>

    __SIMULATOR_SECTION__

    <div class="card">
      <h2>執行結果 / Audit 回應</h2>
      <pre id="output">Ready.</pre>
    </div>
  </div>
  <script>
    let jwtToken = "";
    const escapeHtml = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&":"&amp;", "<":"&lt;", ">":"&gt;", '"':"&quot;", "'":"&#39;" }[c]));
    const out = (v) => { document.getElementById("output").textContent = typeof v === "string" ? v : JSON.stringify(v, null, 2); };

    async function login() {
      const email = document.getElementById("email").value;
      const password = document.getElementById("password").value;
      const res = await fetch("/api/v1/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email, password })
      });
      const data = await res.json();
      if (res.ok) {
        jwtToken = data.access_token;
        document.getElementById("authStatus").textContent = `已登入 (${data.role})`;
        await loadApprovals();
      }
      out(data);
    }

    async function loadApprovals() {
      const res = await fetch("/api/v1/approvals", { headers: { "Authorization": `Bearer ${jwtToken}` } });
      const data = await res.json();
      const tbody = document.getElementById("approvalRows");
      if (!res.ok) { out(data); return; }
      if (data.length === 0) {
        tbody.innerHTML = '<tr><td colspan="6" class="muted">目前無待審核任務</td></tr>';
        return;
      }
      tbody.innerHTML = data.map(t => {
        const id = escapeHtml(t.id);
        const statusColor = t.status === "ESCALATED" ? "var(--danger)" : "var(--accent)";
        return `
        <tr>
          <td><code>${id}</code></td>
          <td><code>${escapeHtml(t.case_id)}</code></td>
          <td>${escapeHtml(t.required_role)}</td>
          <td style="font-weight:700;color:${statusColor}">${escapeHtml(t.status)}</td>
          <td>${escapeHtml(t.sla_due_at)}</td>
          <td class="row">
            <button class="approve" onclick="decide('${id}','APPROVE')">核准</button>
            <button class="reject" onclick="decide('${id}','REJECT')">拒絕</button>
            <button class="info" onclick="decide('${id}','REQUEST_INFO')">要求補件</button>
          </td>
        </tr>`;
      }).join("");
    }

    async function decide(taskId, decision) {
      const note = prompt(`請輸入 ${decision} 決策備註（可留空）:`);
      if (note === null) return;
      const res = await fetch(`/api/v1/approvals/${taskId}/decision`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Authorization": `Bearer ${jwtToken}`,
          "Idempotency-Key": `ops-${taskId}-${decision}`
        },
        body: JSON.stringify({ decision, note: note || null })
      });
      out(await res.json());
      await loadApprovals();
    }

    async function verifyAudit() {
      const res = await fetch("/api/v1/audit-logs/verify", { headers: { "Authorization": `Bearer ${jwtToken}` } });
      out(await res.json());
    }

    async function sendSim() {
      const customer_line_id = document.getElementById("simUser").value;
      const text = document.getElementById("simText").value;
      const res = await fetch("/dev/line-simulator/send", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ customer_line_id, text })
      });
      out(await res.json());
    }
  </script>
</body>
</html>"#;

const SIMULATOR_CARD_HTML: &str = r#"<div class="card">
      <h2>Local LINE Simulator (Development Mode)</h2>
      <div class="row">
        <input id="simUser" value="U-DEMO-CUSTOMER" placeholder="LINE User ID" />
        <input id="simText" style="flex:1;" value="不好意思，這筆訂單 ORD-2026-001 還能退款嗎？" placeholder="顧客訊息" />
        <button onclick="sendSim()">模擬發送 LINE 訊息</button>
      </div>
    </div>"#;

static OPS_HTML_WITH_SIM: OnceLock<String> = OnceLock::new();
static OPS_HTML_NO_SIM: OnceLock<String> = OnceLock::new();

fn render_ops_html(enable_simulator: bool) -> String {
    let (sim_section, default_email, default_password) = if enable_simulator {
        (SIMULATOR_CARD_HTML, "reviewer@example.com", "Reviewer123!")
    } else {
        ("", "", "")
    };
    OPS_HTML_TEMPLATE
        .replace("__SIMULATOR_SECTION__", sim_section)
        .replace("__DEFAULT_EMAIL__", default_email)
        .replace("__DEFAULT_PASSWORD__", default_password)
}

/// Serves the self-contained HTML Operations & HITL Approval Dashboard.
pub async fn ops_dashboard(State(state): State<AppState>) -> Html<String> {
    let html = if state.enable_line_simulator {
        OPS_HTML_WITH_SIM.get_or_init(|| render_ops_html(true))
    } else {
        OPS_HTML_NO_SIM.get_or_init(|| render_ops_html(false))
    };
    Html(html.clone())
}
