(() => {
  "use strict";

  let jwtToken = "";
  let activeObjectUrls = [];
  let activeInspectSeq = 0;
  let activeDetailTaskId = "";

  const escapeHtml = (v) =>
    String(v ?? "").replace(/[&<>"']/g, (c) => ({
      "&": "&amp;",
      "<": "&lt;",
      ">": "&gt;",
      '"': "&quot;",
      "'": "&#39;",
    }[c]));

  const out = (v) => {
    const el = document.getElementById("output");
    if (el) {
      el.textContent = typeof v === "string" ? v : JSON.stringify(v, null, 2);
    }
  };

  window.__opsHelpers = { out };

  function revokePreviewUrls() {
    for (const url of activeObjectUrls) {
      URL.revokeObjectURL(url);
    }
    activeObjectUrls = [];
  }

  function formatMoney(minor, currency) {
    if (minor === null || minor === undefined || !currency) return "—";
    const cur = String(currency).toUpperCase();
    if (cur === "USD") {
      return `USD ${(Number(minor) / 100).toLocaleString("en-US", {
        minimumFractionDigits: 2,
        maximumFractionDigits: 2,
      })}`;
    }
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
    return `<span class="badge ${escapeHtml(label.toLowerCase())}">${escapeHtml(label)}</span>`;
  }

  function updateAuthUi(roleLabel) {
    const statusEl = document.getElementById("authStatus");
    const logoutBtn = document.getElementById("logoutBtn");
    if (roleLabel) {
      statusEl.textContent = `已登入 (${roleLabel})`;
      logoutBtn.classList.remove("hidden");
    } else {
      statusEl.textContent = "尚未登入";
      logoutBtn.classList.add("hidden");
    }
  }

  async function login() {
    const email = document.getElementById("email").value;
    const password = document.getElementById("password").value;
    const res = await fetch("/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email, password }),
    });
    const data = await res.json();
    if (res.ok) {
      jwtToken = data.access_token;
      updateAuthUi(data.role);
      await loadApprovals();
    }
    out(data);
  }

  async function logout() {
    if (!jwtToken) {
      updateAuthUi(null);
      return;
    }
    const res = await fetch("/api/v1/auth/logout", {
      method: "POST",
      headers: { Authorization: `Bearer ${jwtToken}` },
    });
    const data = await res.json().catch(() => ({ status: res.status }));
    jwtToken = "";
    closeCaseDetail();
    updateAuthUi(null);
    document.getElementById("approvalRows").innerHTML =
      '<tr><td colspan="6" class="muted">已登出，請重新登入</td></tr>';
    out(data);
  }

  async function loadApprovals() {
    const res = await fetch("/api/v1/approvals", {
      headers: { Authorization: `Bearer ${jwtToken}` },
    });
    const data = await res.json();
    const tbody = document.getElementById("approvalRows");
    if (!res.ok) {
      out(data);
      return;
    }
    if (data.length === 0) {
      tbody.innerHTML = '<tr><td colspan="6" class="muted">目前無待審核任務</td></tr>';
      return;
    }
    tbody.innerHTML = data
      .map((t) => {
        const taskId = escapeHtml(t.id);
        const caseId = escapeHtml(t.case_id);
        const caseNo = escapeHtml(t.case_no || t.case_id.slice(0, 8));
        const customer = escapeHtml(t.customer_line_id || "—");
        const reason = escapeHtml(t.reason || "—");
        const statusCls = t.status === "ESCALATED" ? "status-escalated" : "status-pending";
        const attCount = Number(t.attachment_count ?? 0);
        return `
        <tr>
          <td>
            <div><strong>${caseNo}</strong></div>
            <div class="muted">${customer} · <code>${caseId.slice(0, 8)}</code></div>
          </td>
          <td>
            <div>${escapeHtml(formatMoney(t.requested_minor, t.currency))}</div>
            <div class="mt-4">${riskBadge(t.risk_level)}</div>
          </td>
          <td><div class="reason" title="${reason}">${reason}</div></td>
          <td>
            <div>${escapeHtml(t.required_role)} · <span class="${statusCls}">${escapeHtml(t.status)}</span></div>
            <div class="muted">${escapeHtml(t.sla_due_at)}</div>
          </td>
          <td>
            <div><span class="badge">${attCount} 張</span></div>
            <div class="mt-4"><button type="button" class="secondary" data-action="inspect" data-case-id="${caseId}" data-task-id="${taskId}">檢視詳情</button></div>
          </td>
          <td class="row">
            <button type="button" class="approve" data-action="decide" data-task-id="${taskId}" data-decision="APPROVE">核准</button>
            <button type="button" class="reject" data-action="decide" data-task-id="${taskId}" data-decision="REJECT">拒絕</button>
            <button type="button" class="info" data-action="decide" data-task-id="${taskId}" data-decision="REQUEST_INFO">要求補件</button>
          </td>
        </tr>`;
      })
      .join("");
  }

  function closeCaseDetail() {
    activeInspectSeq += 1;
    activeDetailTaskId = "";
    revokePreviewUrls();
    document.getElementById("caseDetailCard").classList.add("hidden");
  }

  async function inspectCase(caseId, taskId) {
    const seq = ++activeInspectSeq;
    activeDetailTaskId = taskId;
    revokePreviewUrls();
    const card = document.getElementById("caseDetailCard");
    const metaEl = document.getElementById("caseDetailMeta");
    const attEl = document.getElementById("caseAttachments");
    const quickEl = document.getElementById("detailQuickActions");
    card.classList.remove("hidden");
    metaEl.innerHTML = '<span class="muted">載入案件中...</span>';
    attEl.innerHTML = '<span class="muted">載入附件中...</span>';
    const safeTask = escapeHtml(taskId);
    quickEl.innerHTML = `
      <button type="button" class="approve" data-action="decide" data-task-id="${safeTask}" data-decision="APPROVE">核准</button>
      <button type="button" class="reject" data-action="decide" data-task-id="${safeTask}" data-decision="REJECT">拒絕</button>
      <button type="button" class="info" data-action="decide" data-task-id="${safeTask}" data-decision="REQUEST_INFO">要求補件</button>`;

    const authHeaders = { Authorization: `Bearer ${jwtToken}` };
    const [caseRes, attRes] = await Promise.all([
      fetch(`/api/v1/cases/${encodeURIComponent(caseId)}`, { headers: authHeaders }),
      fetch(`/api/v1/cases/${encodeURIComponent(caseId)}/attachments`, { headers: authHeaders }),
    ]);
    if (seq !== activeInspectSeq) return;
    const caseData = await caseRes.json();
    if (seq !== activeInspectSeq) return;
    if (!caseRes.ok) {
      out(caseData);
      metaEl.innerHTML = '<span class="muted">讀取案件失敗</span>';
      return;
    }

    metaEl.innerHTML = `
      <div class="detail-item"><div class="muted">案件編號</div><div><strong>${escapeHtml(caseData.case_no)}</strong></div></div>
      <div class="detail-item"><div class="muted">顧客 LINE ID</div><div>${escapeHtml(caseData.customer_line_id)}</div></div>
      <div class="detail-item"><div class="muted">申請金額</div><div>${escapeHtml(formatMoney(caseData.requested_minor, caseData.currency))}</div></div>
      <div class="detail-item"><div class="muted">狀態 / 風險</div><div>${escapeHtml(caseData.status)} · ${riskBadge(caseData.risk_level)}</div></div>
      <div class="detail-item span-2"><div class="muted">退款原因</div><div>${escapeHtml(caseData.reason || "—")}</div></div>
      <div class="detail-item span-2"><div class="muted">Workflow ID</div><div><code>${escapeHtml(caseData.workflow_id)}</code> · <span class="muted">${escapeHtml(caseData.updated_at)}</span></div></div>`;

    const attachments = await attRes.json();
    if (seq !== activeInspectSeq) return;
    if (!attRes.ok) {
      out(attachments);
      attEl.innerHTML = '<span class="muted">讀取附件失敗</span>';
      return;
    }
    if (attachments.length === 0) {
      attEl.innerHTML = '<span class="muted">本案尚無上傳佐證圖片</span>';
      return;
    }

    attEl.innerHTML = "";
    for (const att of attachments) {
      const wrapper = document.createElement("div");
      wrapper.className = "evidence-card";
      const contentRes = await fetch(`/api/v1/attachments/${encodeURIComponent(att.id)}/content`, {
        headers: authHeaders,
      });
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
          <a href="${objUrl}" target="_blank" rel="noopener noreferrer" class="evidence-link">開新分頁檢視原圖</a>`;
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
        Authorization: `Bearer ${jwtToken}`,
        "Idempotency-Key": `ops-${taskId}-${decision}`,
      },
      body: JSON.stringify({ decision, note: note || null }),
    });
    out(await res.json());
    if (res.ok && activeDetailTaskId === taskId) {
      closeCaseDetail();
    }
    await loadApprovals();
  }

  async function verifyAudit() {
    const res = await fetch("/api/v1/audit-logs/verify", {
      headers: { Authorization: `Bearer ${jwtToken}` },
    });
    out(await res.json());
  }

  document.addEventListener("DOMContentLoaded", () => {
    document.getElementById("loginBtn")?.addEventListener("click", login);
    document.getElementById("logoutBtn")?.addEventListener("click", logout);
    document.getElementById("refreshBtn")?.addEventListener("click", loadApprovals);
    document.getElementById("verifyAuditBtn")?.addEventListener("click", verifyAudit);
    document.getElementById("closeDetailBtn")?.addEventListener("click", closeCaseDetail);

    document.addEventListener("click", (event) => {
      const target = event.target.closest("button[data-action]");
      if (!target) return;
      const action = target.dataset.action;
      if (action === "inspect" && target.dataset.caseId && target.dataset.taskId) {
        inspectCase(target.dataset.caseId, target.dataset.taskId);
      } else if (action === "decide" && target.dataset.taskId && target.dataset.decision) {
        decide(target.dataset.taskId, target.dataset.decision);
      }
    });
  });
})();
