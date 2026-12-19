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
    :root { --bg:#0f172a; --card:#1e293b; --text:#e2e8f0; --muted:#94a3b8; --accent:#38bdf8; --ok:#22c55e; --warn:#f59e0b; --danger:#ef4444; --border:#334155; }
    body { font-family: system-ui, -apple-system, sans-serif; background:var(--bg); color:var(--text); margin:0; padding:24px; }
    .container { max-width:1200px; margin:0 auto; display:grid; gap:18px; }
    .card { background:var(--card); border-radius:10px; padding:18px; border:1px solid var(--border); }
    h1, h2, h3 { margin:0 0 12px 0; }
    .row { display:flex; gap:10px; flex-wrap:wrap; align-items:center; }
    input, button { padding:8px 12px; border-radius:6px; border:1px solid #475569; background:#0f172a; color:var(--text); }
    button { cursor:pointer; background:#0284c7; border-color:#0284c7; font-weight:600; }
    button.secondary { background:#334155; border-color:#475569; }
    button.approve { background:var(--ok); border-color:var(--ok); color:#052e16; }
    button.reject { background:var(--danger); border-color:var(--danger); }
    button.info { background:var(--warn); border-color:var(--warn); color:#451a03; }
    table { width:100%; border-collapse:collapse; font-size:13px; }
    th, td { text-align:left; padding:10px 8px; border-bottom:1px solid var(--border); vertical-align:top; }
    .muted { color:var(--muted); font-size:12px; }
    .reason { max-width:220px; white-space:nowrap; overflow:hidden; text-overflow:ellipsis; }
    .badge { display:inline-block; padding:2px 7px; border-radius:999px; font-size:11px; font-weight:700; border:1px solid var(--border); background:#0f172a; }
    .badge.low { color:var(--ok); border-color:var(--ok); }
    .badge.medium { color:var(--warn); border-color:var(--warn); }
    .badge.high, .badge.critical { color:var(--danger); border-color:var(--danger); }
    .detail-grid { display:grid; grid-template-columns:repeat(auto-fit, minmax(220px, 1fr)); gap:10px; margin-bottom:14px; font-size:13px; }
    .detail-item { background:#0f172a; border:1px solid var(--border); border-radius:8px; padding:10px; }
    .evidence-grid { display:grid; grid-template-columns:repeat(auto-fill, minmax(220px, 1fr)); gap:12px; margin-top:10px; }
    .evidence-card { background:#0f172a; border:1px solid var(--border); border-radius:8px; padding:10px; display:grid; gap:6px; }
    .evidence-card img { width:100%; max-height:200px; object-fit:contain; border-radius:6px; background:#020617; }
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
          <tr>
            <th>案件編號 / 顧客</th>
            <th>申請金額 / 風險</th>
            <th>退款原因</th>
            <th>審核角色 / 狀態 / SLA</th>
            <th>佐證</th>
            <th>決策操作</th>
          </tr>
        </thead>
        <tbody id="approvalRows"><tr><td colspan="6" class="muted">請先登入後點擊重新整理</td></tr></tbody>
      </table>
    </div>

    <div class="card" id="caseDetailCard" style="display:none;">
      <div class="row" style="justify-content:space-between; margin-bottom:10px;">
        <h2>案件詳情與佐證圖片預覽</h2>
        <div class="row">
          <span id="detailQuickActions" class="row"></span>
          <button class="secondary" onclick="closeCaseDetail()">關閉</button>
        </div>
      </div>
      <div id="caseDetailMeta" class="detail-grid"></div>
      <h3>佐證附件 (Evidence Attachments)</h3>
      <div id="caseAttachments" class="evidence-grid"><span class="muted">載入中...</span></div>
    </div>

    __SIMULATOR_SECTION__

    <div class="card">
      <h2>執行結果 / Audit 回應</h2>
      <pre id="output">Ready.</pre>
    </div>
  </div>
  <script>
    let jwtToken = "";
    let activeObjectUrls = [];
    let activeInspectSeq = 0;
    let activeDetailTaskId = "";
    const escapeHtml = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&":"&amp;", "<":"&lt;", ">":"&gt;", '"':"&quot;", "'":"&#39;" }[c]));
    const out = (v) => { document.getElementById("output").textContent = typeof v === "string" ? v : JSON.stringify(v, null, 2); };

    function revokePreviewUrls() {
      for (const url of activeObjectUrls) {
        URL.revokeObjectURL(url);
      }
      activeObjectUrls = [];
    }

    function formatMoney(minor, currency) {
      if (minor === null || minor === undefined || !currency) return "—";
      const cur = String(currency).toUpperCase();
      if (cur === "USD") return `USD ${(Number(minor) / 100).toLocaleString("en-US", { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;
      return `${cur} ${Number(minor).toLocaleString("en-US")}`;
    }

    function formatBytes(bytes) {
      const n = Number(bytes ?? 0);
      if (n < 1024) return `${n} B`;
      if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
      return `${(n / (1024 * 1024)).toFixed(2)} MB`;
    }

    function riskBadge(risk) {
      const label = String(risk ?? "UNKNOWN").toUpperCase();
      const cls = label.toLowerCase();
      return `<span class="badge ${escapeHtml(cls)}">${escapeHtml(label)}</span>`;
    }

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
        const taskId = escapeHtml(t.id);
        const caseId = escapeHtml(t.case_id);
        const caseNo = escapeHtml(t.case_no || t.case_id.slice(0, 8));
        const customer = escapeHtml(t.customer_line_id || "—");
        const reason = escapeHtml(t.reason || "—");
        const statusColor = t.status === "ESCALATED" ? "var(--danger)" : "var(--accent)";
        const attCount = Number(t.attachment_count ?? 0);
        return `
        <tr>
          <td>
            <div><strong>${caseNo}</strong></div>
            <div class="muted">${customer} · <code>${caseId.slice(0, 8)}</code></div>
          </td>
          <td>
            <div>${escapeHtml(formatMoney(t.requested_minor, t.currency))}</div>
            <div style="margin-top:4px;">${riskBadge(t.risk_level)}</div>
          </td>
          <td><div class="reason" title="${reason}">${reason}</div></td>
          <td>
            <div>${escapeHtml(t.required_role)} · <span style="font-weight:700;color:${statusColor}">${escapeHtml(t.status)}</span></div>
            <div class="muted">${escapeHtml(t.sla_due_at)}</div>
          </td>
          <td>
            <div><span class="badge">${attCount} 張</span></div>
            <div style="margin-top:4px;"><button class="secondary" onclick="inspectCase('${caseId}','${taskId}')">檢視詳情</button></div>
          </td>
          <td class="row">
            <button class="approve" onclick="decide('${taskId}','APPROVE')">核准</button>
            <button class="reject" onclick="decide('${taskId}','REJECT')">拒絕</button>
            <button class="info" onclick="decide('${taskId}','REQUEST_INFO')">要求補件</button>
          </td>
        </tr>`;
      }).join("");
    }

    function closeCaseDetail() {
      activeInspectSeq += 1;
      activeDetailTaskId = "";
      revokePreviewUrls();
      document.getElementById("caseDetailCard").style.display = "none";
    }

    async function inspectCase(caseId, taskId) {
      const seq = ++activeInspectSeq;
      activeDetailTaskId = taskId;
      revokePreviewUrls();
      const card = document.getElementById("caseDetailCard");
      const metaEl = document.getElementById("caseDetailMeta");
      const attEl = document.getElementById("caseAttachments");
      const quickEl = document.getElementById("detailQuickActions");
      card.style.display = "block";
      metaEl.innerHTML = '<span class="muted">載入案件中...</span>';
      attEl.innerHTML = '<span class="muted">載入附件中...</span>';
      const safeTask = escapeHtml(taskId);
      quickEl.innerHTML = `
        <button class="approve" onclick="decide('${safeTask}','APPROVE')">核准</button>
        <button class="reject" onclick="decide('${safeTask}','REJECT')">拒絕</button>
        <button class="info" onclick="decide('${safeTask}','REQUEST_INFO')">要求補件</button>`;

      const authHeaders = { "Authorization": `Bearer ${jwtToken}` };
      const [caseRes, attRes] = await Promise.all([
        fetch(`/api/v1/cases/${encodeURIComponent(caseId)}`, { headers: authHeaders }),
        fetch(`/api/v1/cases/${encodeURIComponent(caseId)}/attachments`, { headers: authHeaders })
      ]);
      if (seq !== activeInspectSeq) return;
      const caseData = await caseRes.json();
      if (seq !== activeInspectSeq) return;
      if (!caseRes.ok) { out(caseData); metaEl.innerHTML = '<span class="muted">讀取案件失敗</span>'; return; }

      metaEl.innerHTML = `
        <div class="detail-item"><div class="muted">案件編號</div><div><strong>${escapeHtml(caseData.case_no)}</strong></div></div>
        <div class="detail-item"><div class="muted">顧客 LINE ID</div><div>${escapeHtml(caseData.customer_line_id)}</div></div>
        <div class="detail-item"><div class="muted">申請金額</div><div>${escapeHtml(formatMoney(caseData.requested_minor, caseData.currency))}</div></div>
        <div class="detail-item"><div class="muted">狀態 / 風險</div><div>${escapeHtml(caseData.status)} · ${riskBadge(caseData.risk_level)}</div></div>
        <div class="detail-item" style="grid-column:span 2;"><div class="muted">退款原因</div><div>${escapeHtml(caseData.reason || "—")}</div></div>
        <div class="detail-item" style="grid-column:span 2;"><div class="muted">Workflow ID</div><div><code>${escapeHtml(caseData.workflow_id)}</code> · <span class="muted">${escapeHtml(caseData.updated_at)}</span></div></div>`;

      const attachments = await attRes.json();
      if (seq !== activeInspectSeq) return;
      if (!attRes.ok) { out(attachments); attEl.innerHTML = '<span class="muted">讀取附件失敗</span>'; return; }
      if (attachments.length === 0) {
        attEl.innerHTML = '<span class="muted">本案尚無上傳佐證圖片</span>';
        return;
      }

      attEl.innerHTML = "";
      for (const att of attachments) {
        const wrapper = document.createElement("div");
        wrapper.className = "evidence-card";
        const contentRes = await fetch(`/api/v1/attachments/${encodeURIComponent(att.id)}/content`, { headers: authHeaders });
        if (seq !== activeInspectSeq) return;
        if (contentRes.ok) {
          const blob = await contentRes.blob();
          if (seq !== activeInspectSeq) return;
          const objUrl = URL.createObjectURL(blob);
          activeObjectUrls.push(objUrl);
          wrapper.innerHTML = `
            <img src="${objUrl}" alt="Evidence ${escapeHtml(att.id)}" />
            <div class="muted">${escapeHtml(att.content_type)} · ${escapeHtml(formatBytes(att.size_bytes))}</div>
            <div class="muted">SHA-256: <code>${escapeHtml(String(att.sha256 || "").slice(0, 16))}…</code></div>
            <a href="${objUrl}" target="_blank" rel="noopener noreferrer" style="color:var(--accent);font-size:12px;">開新分頁檢視原圖</a>`;
        } else {
          wrapper.innerHTML = `<div class="muted">附件 ${escapeHtml(att.id)} 載入失敗 (${escapeHtml(contentRes.status)})</div>`;
        }
        attEl.appendChild(wrapper);
      }
    }

    async function decide(taskId, decision) {
      const note = prompt(`請輸入 ${decision} 決策備註（可留空）:`);
      if (note === null) return;
      const res = await fetch(`/api/v1/approvals/${encodeURIComponent(taskId)}/decision`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "Authorization": `Bearer ${jwtToken}`,
          "Idempotency-Key": `ops-${taskId}-${decision}`
        },
        body: JSON.stringify({ decision, note: note || null })
      });
      out(await res.json());
      if (res.ok && activeDetailTaskId === taskId) {
        closeCaseDetail();
      }
      await loadApprovals();
    }

    async function verifyAudit() {
      const res = await fetch("/api/v1/audit-logs/verify", { headers: { "Authorization": `Bearer ${jwtToken}` } });
      out(await res.json());
    }

    __SIMULATOR_SCRIPT__
  </script>
</body>
</html>"#;

const SIMULATOR_CARD_HTML: &str = r#"<div class="card">
      <h2>Local LINE Simulator (Development Mode)</h2>
      <div class="row" style="margin-bottom:10px;">
        <input id="simUser" value="U-DEMO-CUSTOMER" placeholder="LINE User ID" />
        <input id="simText" style="flex:1;" value="不好意思，這筆訂單 ORD-2026-001 還能退款嗎？" placeholder="顧客訊息" />
        <button onclick="sendSim()">模擬發送 LINE 訊息</button>
      </div>
      <div class="row">
        <input id="simImageFile" type="file" accept="image/jpeg,image/png,image/webp" />
        <button onclick="sendSimImage()">模擬上傳佐證圖片</button>
      </div>
    </div>"#;

const SIMULATOR_SCRIPT_JS: &str = r#"async function sendSim() {
      const customer_line_id = document.getElementById("simUser").value;
      const text = document.getElementById("simText").value;
      const res = await fetch("/dev/line-simulator/send", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ customer_line_id, text })
      });
      out(await res.json());
    }

    async function sendSimImage() {
      const fileInput = document.getElementById("simImageFile");
      const file = fileInput && fileInput.files ? fileInput.files[0] : null;
      if (!file) { out("請先選擇 JPEG / PNG / WebP 圖片檔案"); return; }
      const customer_line_id = document.getElementById("simUser").value;
      const dataUrl = await new Promise((resolve, reject) => {
        const reader = new FileReader();
        reader.onload = () => resolve(String(reader.result || ""));
        reader.onerror = () => reject(new Error("讀取圖片失敗"));
        reader.readAsDataURL(file);
      });
      const commaIdx = dataUrl.indexOf(",");
      const content_base64 = commaIdx >= 0 ? dataUrl.slice(commaIdx + 1) : dataUrl;
      const res = await fetch("/dev/line-simulator/send-image", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          customer_line_id,
          content_type: file.type || "image/png",
          content_base64
        })
      });
      out(await res.json());
    }"#;

static OPS_HTML_WITH_SIM: OnceLock<String> = OnceLock::new();
static OPS_HTML_NO_SIM: OnceLock<String> = OnceLock::new();

fn render_ops_html(enable_simulator: bool) -> String {
    let (sim_section, sim_script, default_email, default_password) = if enable_simulator {
        (
            SIMULATOR_CARD_HTML,
            SIMULATOR_SCRIPT_JS,
            "reviewer@example.com",
            "Reviewer123!",
        )
    } else {
        ("", "", "", "")
    };
    OPS_HTML_TEMPLATE
        .replace("__SIMULATOR_SECTION__", sim_section)
        .replace("__SIMULATOR_SCRIPT__", sim_script)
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
