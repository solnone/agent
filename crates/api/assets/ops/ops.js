(() => {
  "use strict";

  let jwtToken = "";
  let currentUserRole = "";
  let activeObjectUrls = [];
  let activeInspectSeq = 0;
  let activeOrderLoadSeq = 0;
  let activeDetailTaskId = "";

  const authHeaders = (extra = {}) => ({
    Authorization: `Bearer ${jwtToken}`,
    ...extra,
  });

  async function fetchJson(url, options = {}) {
    try {
      const res = await fetch(url, options);
      const rawText = await res.text();
      let data = null;
      if (rawText) {
        try {
          data = JSON.parse(rawText);
        } catch {
          data = { status: res.status, message: rawText };
        }
      }
      return { ok: res.ok, status: res.status, data };
    } catch (err) {
      return {
        ok: false,
        status: 0,
        data: { error: err instanceof Error ? err.message : String(err) },
      };
    }
  }

  const canCreateOrders = (role) => role === "ADMIN" || role === "SERVICE_ACCOUNT";
  const canManageUsers = (role) => role === "ADMIN";
  const canResolveManualCases = (role) => role === "FINANCE_APPROVER" || role === "ADMIN";
  const canRetryNotifications = (role) =>
    role === "REFUND_REVIEWER" || role === "FINANCE_APPROVER" || role === "ADMIN";
  const USER_ROLES = [
    "CUSTOMER_SUPPORT",
    "REFUND_REVIEWER",
    "FINANCE_APPROVER",
    "AUDITOR",
    "ADMIN",
    "SERVICE_ACCOUNT",
  ];
  const canReadAuditLogs = (role) =>
    role === "ADMIN" || role === "AUDITOR" || role === "FINANCE_APPROVER";
  const canReadApprovals = (role) =>
    role === "REFUND_REVIEWER" ||
    role === "FINANCE_APPROVER" ||
    role === "AUDITOR" ||
    role === "ADMIN";

  function generateOrderNo() {
    const suffix = String(Date.now()).slice(-6);
    const rand = Math.floor(Math.random() * 90 + 10);
    return `ORD-TEST-${suffix}${rand}`;
  }

  function toDatetimeLocalValue(date) {
    const pad = (n) => String(n).padStart(2, "0");
    return (
      `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}` +
      `T${pad(date.getHours())}:${pad(date.getMinutes())}`
    );
  }

  function resetRecentLineUsersSelect() {
    const select = document.getElementById("recentLineUsers");
    if (!select) return;
    select.innerHTML = "";
    const placeholder = document.createElement("option");
    placeholder.value = "";
    placeholder.textContent = "-- 選擇最近互動的 LINE 用戶 --";
    select.appendChild(placeholder);
  }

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
    currentUserRole = roleLabel || "";
    const statusEl = document.getElementById("authStatus");
    const logoutBtn = document.getElementById("logoutBtn");
    const createSection = document.getElementById("createOrderSection");
    const userOpsCard = document.getElementById("userOpsCard");
    const manualReviewCard = document.getElementById("manualReviewCard");
    const roleHint = document.getElementById("orderRoleHint");

    if (currentUserRole) {
      statusEl.textContent = `已登入 (${currentUserRole})`;
      logoutBtn.classList.remove("hidden");
      if (canManageUsers(currentUserRole)) {
        userOpsCard?.classList.remove("hidden");
      } else {
        userOpsCard?.classList.add("hidden");
      }
      if (canReadApprovals(currentUserRole)) {
        manualReviewCard?.classList.remove("hidden");
      } else {
        manualReviewCard?.classList.add("hidden");
      }
      if (canCreateOrders(currentUserRole)) {
        createSection?.classList.remove("hidden");
        if (roleHint) {
          roleHint.textContent = "目前具備建單權限；可自動帶入最近 LINE 用戶並建立測試訂單。";
        }
      } else {
        createSection?.classList.add("hidden");
        if (roleHint) {
          roleHint.textContent = canReadAuditLogs(currentUserRole)
            ? `目前角色 (${currentUserRole}) 可查詢訂單與載入最近 LINE 用戶；建立訂單需 ADMIN 角色。`
            : `目前角色 (${currentUserRole}) 可查詢訂單；自動帶入 LINE 用戶需 ADMIN/AUDITOR/FINANCE_APPROVER，建立訂單需 ADMIN 角色。`;
        }
      }
    } else {
      statusEl.textContent = "尚未登入";
      logoutBtn.classList.add("hidden");
      createSection?.classList.add("hidden");
      userOpsCard?.classList.add("hidden");
      manualReviewCard?.classList.add("hidden");
      if (roleHint) {
        roleHint.textContent = "請先登入；建立訂單與自動帶入最近 LINE 用戶需 ADMIN 角色";
      }
    }
  }

  async function login() {
    const email = document.getElementById("email").value;
    const password = document.getElementById("password").value;
    const { ok, data } = await fetchJson("/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email, password }),
    });
    out(data);
    if (!ok || !data) return;

    jwtToken = data.access_token;
    updateAuthUi(data.role);
    if (canCreateOrders(data.role)) {
      const orderNoEl = document.getElementById("orderNoInput");
      if (orderNoEl && !orderNoEl.value.trim()) {
        orderNoEl.value = generateOrderNo();
      }
    }
    const tasks = [];
    if (canReadApprovals(data.role)) {
      tasks.push(loadApprovals(), loadCases());
    }
    if (canReadAuditLogs(data.role)) {
      tasks.push(loadRecentLineCustomers());
    }
    if (canManageUsers(data.role)) {
      tasks.push(loadUsers());
    }
    await Promise.all(tasks);
  }

  async function logout() {
    if (!jwtToken) {
      updateAuthUi(null);
      return;
    }
    const { status, data } = await fetchJson("/api/v1/auth/logout", {
      method: "POST",
      headers: authHeaders(),
    });
    jwtToken = "";
    activeOrderLoadSeq += 1;
    closeCaseDetail();
    updateAuthUi(null);
    resetRecentLineUsersSelect();
    for (const id of ["orderCustomerLineId", "orderNoInput", "orderShippedAtInput"]) {
      const el = document.getElementById(id);
      if (el) el.value = "";
    }
    document.getElementById("approvalRows").innerHTML =
      '<tr><td colspan="6" class="muted">已登出，請重新登入</td></tr>';
    const orderRows = document.getElementById("customerOrderRows");
    if (orderRows) {
      orderRows.innerHTML =
        '<tr><td colspan="5" class="muted">請選擇或輸入顧客 LINE ID 後查詢</td></tr>';
    }
    const userRows = document.getElementById("userRows");
    if (userRows) {
      userRows.innerHTML =
        '<tr><td colspan="5" class="muted">請以 ADMIN 角色登入後載入</td></tr>';
    }
    const manualRows = document.getElementById("manualReviewRows");
    if (manualRows) {
      manualRows.innerHTML = '<tr><td colspan="5" class="muted">請先登入後查詢案件</td></tr>';
    }
    out(data ?? { status });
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

  function renderCaseTransactions(el, txResOk, txs) {
    if (!el) return;
    if (!txResOk || !Array.isArray(txs)) {
      el.innerHTML = '<span class="muted">讀取金流交易紀錄失敗</span>';
      return;
    }
    if (txs.length === 0) {
      el.innerHTML = '<span class="muted">本案尚無金流交易紀錄</span>';
      return;
    }
    const rows = txs
      .map(
        (tx) => `
        <tr>
          <td><code>${escapeHtml(tx.provider_idempotency_key)}</code></td>
          <td>${escapeHtml(tx.status)}</td>
          <td>${escapeHtml(formatMoney(tx.amount_minor, tx.currency))}</td>
          <td><code>${escapeHtml(tx.provider_tx_id || "—")}</code></td>
          <td>${escapeHtml(String(tx.attempt_count ?? 0))}</td>
          <td><span class="muted">${escapeHtml(tx.failure_reason || "—")}</span></td>
        </tr>`
      )
      .join("");
    el.innerHTML = `
      <table>
        <thead>
          <tr>
            <th>Idempotency Key</th>
            <th>狀態</th>
            <th>金額</th>
            <th>Provider TX</th>
            <th>嘗試次數</th>
            <th>失敗原因</th>
          </tr>
        </thead>
        <tbody>${rows}</tbody>
      </table>`;
  }

  function renderCaseNotifications(el, caseId, notifResOk, items) {
    if (!el) return;
    if (!notifResOk || !Array.isArray(items)) {
      el.innerHTML = '<span class="muted">讀取顧客通知紀錄失敗</span>';
      return;
    }
    if (items.length === 0) {
      el.innerHTML = '<span class="muted">本案尚無持久化通知紀錄</span>';
      return;
    }
    const allowRetry = canRetryNotifications(currentUserRole);
    const rows = items
      .map((n) => {
        const retryable = allowRetry && (n.status === "PENDING" || n.status === "DEAD_LETTER");
        const retryBtn = retryable
          ? `<button type="button" class="secondary" data-action="retry-notification" data-notification-id="${escapeHtml(n.id)}" data-case-id="${escapeHtml(caseId)}">重送通知</button>`
          : "—";
        return `
        <tr>
          <td><code>${escapeHtml(n.event_kind)}</code></td>
          <td><strong>${escapeHtml(n.status)}</strong></td>
          <td>${escapeHtml(String(n.attempt_count ?? 0))} / ${escapeHtml(String(n.max_attempts ?? 0))}</td>
          <td><code>${escapeHtml(n.delivered_via || "—")}</code></td>
          <td><span class="muted">${escapeHtml(n.last_error || "—")}</span></td>
          <td>${retryBtn}</td>
        </tr>`;
      })
      .join("");
    el.innerHTML = `
      <table>
        <thead>
          <tr>
            <th>事件類型</th>
            <th>狀態</th>
            <th>嘗試次數</th>
            <th>送達方式</th>
            <th>最後錯誤</th>
            <th>操作</th>
          </tr>
        </thead>
        <tbody>${rows}</tbody>
      </table>`;
  }

  async function retryNotification(notificationId, caseId) {
    if (!jwtToken || !canRetryNotifications(currentUserRole)) {
      out("權限不足，無法手動重送通知");
      return;
    }
    const { ok, data } = await fetchJson(
      `/api/v1/notifications/${encodeURIComponent(notificationId)}/retry`,
      {
        method: "POST",
        headers: authHeaders(),
      }
    );
    out(data);
    if (ok && caseId) {
      await inspectCase(caseId, activeDetailTaskId);
    }
  }

  async function inspectCase(caseId, taskId = "") {
    const seq = ++activeInspectSeq;
    activeDetailTaskId = taskId || "";
    revokePreviewUrls();
    const card = document.getElementById("caseDetailCard");
    const metaEl = document.getElementById("caseDetailMeta");
    const attEl = document.getElementById("caseAttachments");
    const txEl = document.getElementById("caseTransactions");
    const notifEl = document.getElementById("caseNotifications");
    const quickEl = document.getElementById("detailQuickActions");
    card.classList.remove("hidden");
    metaEl.innerHTML = '<span class="muted">載入案件中...</span>';
    attEl.innerHTML = '<span class="muted">載入附件中...</span>';
    if (txEl) txEl.innerHTML = '<span class="muted">載入金流交易紀錄中...</span>';
    if (notifEl) notifEl.innerHTML = '<span class="muted">載入顧客通知紀錄中...</span>';
    if (activeDetailTaskId) {
      const safeTask = escapeHtml(activeDetailTaskId);
      quickEl.innerHTML = `
        <button type="button" class="approve" data-action="decide" data-task-id="${safeTask}" data-decision="APPROVE">核准</button>
        <button type="button" class="reject" data-action="decide" data-task-id="${safeTask}" data-decision="REJECT">拒絕</button>
        <button type="button" class="info" data-action="decide" data-task-id="${safeTask}" data-decision="REQUEST_INFO">要求補件</button>`;
    } else {
      quickEl.innerHTML = "";
    }

    const headers = authHeaders();
    const encodedId = encodeURIComponent(caseId);
    const [caseRes, attRes, txRes, notifRes] = await Promise.all([
      fetch(`/api/v1/cases/${encodedId}`, { headers }),
      fetch(`/api/v1/cases/${encodedId}/attachments`, { headers }),
      fetch(`/api/v1/cases/${encodedId}/transactions`, { headers }),
      fetch(`/api/v1/cases/${encodedId}/notifications`, { headers }),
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

    const txs = await txRes.json().catch(() => null);
    if (seq !== activeInspectSeq) return;
    renderCaseTransactions(txEl, txRes.ok, txs);

    const notifs = await notifRes.json().catch(() => null);
    if (seq !== activeInspectSeq) return;
    renderCaseNotifications(notifEl, caseId, notifRes.ok, notifs);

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
        headers,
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

  async function fetchRecentLineCustomerMap() {
    const discovered = new Map();
    let afterId = 0;
    let truncated = false;
    const pageLimit = 1000;
    const maxPages = 5;

    for (let page = 0; page < maxPages; page += 1) {
      const { ok, data } = await fetchJson(
        `/api/v1/audit-logs?after_id=${afterId}&limit=${pageLimit}`,
        { headers: authHeaders() }
      );
      if (!ok) {
        return { ok: false, discovered, truncated: false, errorData: data };
      }
      if (!Array.isArray(data) || data.length === 0) {
        break;
      }
      for (const entry of data) {
        if (entry.id > afterId) {
          afterId = entry.id;
        }
        const isLineEvent =
          entry.action === "LINE_MESSAGE_RECEIVED" || entry.action === "LINE_USER_FOLLOWED";
        const actorId = String(entry.actor_id || "").trim();
        if (!isLineEvent || !actorId) {
          continue;
        }
        const prev = discovered.get(actorId);
        if (!prev || String(entry.created_at) >= String(prev.created_at)) {
          discovered.set(actorId, {
            customer_line_id: actorId,
            action: entry.action,
            created_at: entry.created_at,
          });
        }
      }
      if (data.length < pageLimit) {
        break;
      }
      if (page === maxPages - 1) {
        truncated = true;
      }
    }

    return { ok: true, discovered, truncated, errorData: null };
  }

  function renderRecentLineUsersSelect(sortedUsers, discovered) {
    const select = document.getElementById("recentLineUsers");
    if (!select) return;
    resetRecentLineUsersSelect();

    for (const item of sortedUsers) {
      const opt = document.createElement("option");
      opt.value = item.customer_line_id;
      const tag = item.action === "LINE_USER_FOLLOWED" ? "加好友" : "傳訊";
      opt.textContent = `${item.customer_line_id} (${tag} · ${item.created_at})`;
      select.appendChild(opt);
    }

    const isDevMode = Boolean(document.getElementById("simUser"));
    if (isDevMode && !discovered.has("U-DEMO-CUSTOMER")) {
      const demoOpt = document.createElement("option");
      demoOpt.value = "U-DEMO-CUSTOMER";
      demoOpt.textContent = "U-DEMO-CUSTOMER (內建示範帳號)";
      select.appendChild(demoOpt);
    }

    const customerInput = document.getElementById("orderCustomerLineId");
    const currentId = customerInput ? customerInput.value.trim() : "";
    if (currentId && Array.from(select.options).some((opt) => opt.value === currentId)) {
      select.value = currentId;
    }
  }

  async function loadRecentLineCustomers() {
    if (!jwtToken) {
      out("請先登入後再載入最近 LINE 用戶");
      return;
    }
    if (!canReadAuditLogs(currentUserRole)) {
      out(`目前角色 (${currentUserRole}) 無權限讀取稽核紀錄，請改用 ADMIN / AUDITOR / FINANCE_APPROVER 登入，或手動輸入 customer_line_id。`);
      return;
    }

    const { ok, discovered, truncated, errorData } = await fetchRecentLineCustomerMap();
    if (!ok) {
      out(errorData);
      return;
    }

    const sortedUsers = Array.from(discovered.values()).sort((a, b) =>
      String(b.created_at).localeCompare(String(a.created_at))
    );
    renderRecentLineUsersSelect(sortedUsers, discovered);

    if (truncated) {
      out("已掃描前 5,000 筆稽核紀錄；若找不到較新的 LINE 用戶，請手動輸入 customer_line_id。");
    }

    const select = document.getElementById("recentLineUsers");
    const customerInput = document.getElementById("orderCustomerLineId");
    if (customerInput && !customerInput.value.trim() && sortedUsers.length > 0) {
      const latestId = sortedUsers[0].customer_line_id;
      if (select) select.value = latestId;
      customerInput.value = latestId;
      await loadCustomerOrders();
    }
  }

  async function loadCustomerOrders() {
    const tbody = document.getElementById("customerOrderRows");
    if (!tbody) return;
    if (!jwtToken) {
      out("請先登入後再查詢訂單");
      return;
    }
    const customerLineId = document.getElementById("orderCustomerLineId").value.trim();
    if (!customerLineId) {
      activeOrderLoadSeq += 1;
      tbody.innerHTML = '<tr><td colspan="5" class="muted">請先選擇或輸入顧客 LINE ID</td></tr>';
      return;
    }
    const seq = ++activeOrderLoadSeq;
    const { ok, data } = await fetchJson(
      `/api/v1/orders?customer_line_id=${encodeURIComponent(customerLineId)}`,
      { headers: authHeaders() }
    );
    if (seq !== activeOrderLoadSeq) return;
    if (!ok) {
      out(data);
      tbody.innerHTML = '<tr><td colspan="5" class="muted">查詢訂單失敗</td></tr>';
      return;
    }
    if (!Array.isArray(data) || data.length === 0) {
      tbody.innerHTML =
        '<tr><td colspan="5" class="muted">此顧客 LINE ID 目前無任何訂單</td></tr>';
      return;
    }
    tbody.innerHTML = data
      .map(
        (o) => `
        <tr>
          <td><strong>${escapeHtml(o.order_no)}</strong></td>
          <td>${escapeHtml(o.status)}</td>
          <td>${escapeHtml(formatMoney(o.amount_minor, o.currency))} / ${escapeHtml(formatMoney(o.refunded_minor, o.currency))} / <strong>${escapeHtml(formatMoney(o.remaining_refundable_minor, o.currency))}</strong></td>
          <td><span class="muted">${escapeHtml(o.shipped_at || "—")}</span></td>
          <td><span class="muted">${escapeHtml(o.created_at)}</span></td>
        </tr>`
      )
      .join("");
  }

  function applyOrderPreset(preset) {
    const orderNoEl = document.getElementById("orderNoInput");
    const amountEl = document.getElementById("orderAmountInput");
    const currencyEl = document.getElementById("orderCurrencySelect");
    const statusEl = document.getElementById("orderStatusSelect");
    const shippedAtEl = document.getElementById("orderShippedAtInput");
    if (!orderNoEl || !amountEl || !currencyEl || !statusEl || !shippedAtEl) return;

    orderNoEl.value = generateOrderNo();
    currencyEl.value = "TWD";

    if (preset === "auto") {
      amountEl.value = "1200";
      statusEl.value = "PAID";
      shippedAtEl.value = "";
    } else if (preset === "reviewer") {
      amountEl.value = "3500";
      statusEl.value = "SHIPPING";
      shippedAtEl.value = toDatetimeLocalValue(new Date());
    } else if (preset === "finance") {
      amountEl.value = "25000";
      statusEl.value = "DELIVERED";
      shippedAtEl.value = toDatetimeLocalValue(new Date(Date.now() - 2 * 24 * 60 * 60 * 1000));
    }
  }

  async function createOrder() {
    if (!jwtToken) {
      out("請先以 ADMIN 角色登入");
      return;
    }
    const customerLineId = document.getElementById("orderCustomerLineId").value.trim();
    const orderNoEl = document.getElementById("orderNoInput");
    const orderNo = orderNoEl.value.trim();
    const amountRaw = document.getElementById("orderAmountInput").value.trim();
    const amountMinor = Number(amountRaw);
    const currency = document.getElementById("orderCurrencySelect").value;
    const status = document.getElementById("orderStatusSelect").value;
    const shippedAtRaw = document.getElementById("orderShippedAtInput").value.trim();

    if (!customerLineId || !orderNo) {
      out("請填寫顧客 LINE ID 與訂單編號");
      return;
    }
    if (!/^\d+$/.test(amountRaw) || !Number.isSafeInteger(amountMinor) || amountMinor <= 0) {
      out("金額必須為正整數 (minor units)");
      return;
    }

    let shippedAt = null;
    if (shippedAtRaw) {
      const parsed = new Date(shippedAtRaw);
      if (Number.isNaN(parsed.getTime())) {
        out("出貨時間格式不正確");
        return;
      }
      shippedAt = parsed.toISOString();
    }

    const { ok, data } = await fetchJson("/api/v1/orders", {
      method: "POST",
      headers: authHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify({
        order_no: orderNo,
        customer_line_id: customerLineId,
        amount_minor: amountMinor,
        currency,
        status,
        shipped_at: shippedAt,
      }),
    });
    out(data);
    if (ok) {
      orderNoEl.value = generateOrderNo();
      await loadCustomerOrders();
    }
  }

  async function loadUsers() {
    const tbody = document.getElementById("userRows");
    if (!tbody || !jwtToken || !canManageUsers(currentUserRole)) return;
    const { ok, data } = await fetchJson("/api/v1/users", { headers: authHeaders() });
    if (!ok || !Array.isArray(data)) {
      out(data);
      tbody.innerHTML = '<tr><td colspan="5" class="muted">載入帳號失敗</td></tr>';
      return;
    }
    if (data.length === 0) {
      tbody.innerHTML = '<tr><td colspan="5" class="muted">目前無帳號</td></tr>';
      return;
    }
    tbody.innerHTML = data
      .map((u) => {
        const id = escapeHtml(u.id);
        const options = USER_ROLES.map(
          (role) =>
            `<option value="${role}"${u.role === role ? " selected" : ""}>${role}</option>`
        ).join("");
        const statusBadge = u.is_active
          ? '<span class="badge low">ACTIVE</span>'
          : '<span class="badge critical">DISABLED</span>';
        const toggleLabel = u.is_active ? "停用" : "啟用";
        const toggleCls = u.is_active ? "reject" : "approve";
        return `
        <tr>
          <td><strong>${escapeHtml(u.email)}</strong></td>
          <td class="row">
            <select data-user-role-select="${id}">${options}</select>
            <button type="button" class="secondary" data-action="update-user-role" data-user-id="${id}">儲存角色</button>
          </td>
          <td>${statusBadge}</td>
          <td>
            <div class="muted">${escapeHtml(u.created_at)}</div>
            <div class="muted">${escapeHtml(u.updated_at)}</div>
          </td>
          <td class="row">
            <button type="button" class="${toggleCls}" data-action="toggle-user-active" data-user-id="${id}" data-next-active="${u.is_active ? "false" : "true"}">${toggleLabel}</button>
            <button type="button" class="info" data-action="reset-user-password" data-user-id="${id}">重設密碼</button>
          </td>
        </tr>`;
      })
      .join("");
  }

  async function createUser() {
    if (!jwtToken || !canManageUsers(currentUserRole)) {
      out("請先以 ADMIN 角色登入");
      return;
    }
    const emailEl = document.getElementById("newUserEmail");
    const passwordEl = document.getElementById("newUserPassword");
    const roleEl = document.getElementById("newUserRole");
    const email = emailEl ? emailEl.value.trim() : "";
    const password = passwordEl ? passwordEl.value : "";
    const role = roleEl ? roleEl.value : "REFUND_REVIEWER";

    if (!email) {
      out("請填寫新帳號 Email");
      return;
    }
    if (password.length < 12) {
      out("密碼長度至少需 12 個字元");
      return;
    }

    const { ok, data } = await fetchJson("/api/v1/users", {
      method: "POST",
      headers: authHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify({ email, password, role }),
    });
    out(data);
    if (ok) {
      if (emailEl) emailEl.value = "";
      if (passwordEl) passwordEl.value = "";
      await loadUsers();
    }
  }

  async function patchUser(userId, payload) {
    const { ok, data } = await fetchJson(`/api/v1/users/${encodeURIComponent(userId)}`, {
      method: "PATCH",
      headers: authHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify(payload),
    });
    out(data);
    if (ok) {
      await loadUsers();
    }
  }

  async function loadCases() {
    const tbody = document.getElementById("manualReviewRows");
    if (!tbody || !jwtToken || !canReadApprovals(currentUserRole)) return;
    const filterVal = document.getElementById("caseStatusFilter")?.value || "FAILED_MANUAL_REVIEW";
    const qs =
      filterVal && filterVal !== "ALL"
        ? `?status=${encodeURIComponent(filterVal)}&limit=100`
        : "?limit=100";
    const { ok, data } = await fetchJson(`/api/v1/cases${qs}`, { headers: authHeaders() });
    if (!ok || !Array.isArray(data)) {
      out(data);
      tbody.innerHTML = '<tr><td colspan="5" class="muted">載入案件失敗</td></tr>';
      return;
    }
    if (data.length === 0) {
      tbody.innerHTML = '<tr><td colspan="5" class="muted">目前無符合條件的案件</td></tr>';
      return;
    }
    const showResolve = canResolveManualCases(currentUserRole);
    tbody.innerHTML = data
      .map((c) => {
        const caseId = escapeHtml(c.id);
        const canAct = showResolve && c.status === "FAILED_MANUAL_REVIEW";
        const resolveButtons = canAct
          ? `<button type="button" class="approve" data-action="manual-resolve" data-case-id="${caseId}" data-resolution="MARK_REFUNDED">人工標記已退</button>
             <button type="button" class="reject" data-action="manual-resolve" data-case-id="${caseId}" data-resolution="CLOSE_REJECTED">駁回結案</button>`
          : "";
        return `
        <tr>
          <td>
            <div><strong>${escapeHtml(c.case_no)}</strong></div>
            <div class="muted">${escapeHtml(c.customer_line_id)} · <code>${caseId.slice(0, 8)}</code></div>
          </td>
          <td>
            <div>${escapeHtml(formatMoney(c.requested_minor, c.currency))}</div>
            <div class="mt-4">${riskBadge(c.risk_level)}</div>
          </td>
          <td>
            <div><strong>${escapeHtml(c.status)}</strong></div>
            <div class="reason" title="${escapeHtml(c.reason || "—")}">${escapeHtml(c.reason || "—")}</div>
          </td>
          <td><span class="muted">${escapeHtml(c.updated_at)}</span></td>
          <td class="row">
            <button type="button" class="secondary" data-action="inspect-case" data-case-id="${caseId}">檢視詳情</button>
            ${resolveButtons}
          </td>
        </tr>`;
      })
      .join("");
  }

  async function manualResolveCase(caseId, resolution) {
    if (!jwtToken || !canResolveManualCases(currentUserRole)) {
      out("僅 FINANCE_APPROVER 或 ADMIN 可執行異常案件人工結案");
      return;
    }
    let manualReference = null;
    let note = null;
    if (resolution === "MARK_REFUNDED") {
      const refInput = prompt("請輸入線下退款／匯款憑證編號（必填）:");
      if (refInput === null) return;
      manualReference = refInput.trim();
      if (!manualReference) {
        out("MARK_REFUNDED 必須填寫 manual_reference 憑證編號");
        return;
      }
      const noteInput = prompt("請輸入結案備註（選填）:");
      if (noteInput === null) return;
      note = noteInput.trim() || null;
    } else {
      const noteInput = prompt("請輸入駁回結案原因（必填）:");
      if (noteInput === null) return;
      note = noteInput.trim();
      if (!note) {
        out("CLOSE_REJECTED 必須填寫 note 駁回原因");
        return;
      }
    }

    const { ok, data } = await fetchJson(
      `/api/v1/cases/${encodeURIComponent(caseId)}/manual-resolution`,
      {
        method: "POST",
        headers: authHeaders({
          "Content-Type": "application/json",
          "Idempotency-Key": `manual-${caseId}-${resolution}-${Date.now()}`,
        }),
        body: JSON.stringify({
          resolution,
          manual_reference: manualReference,
          note,
          notify_customer: true,
        }),
      }
    );
    out(data);
    if (ok) {
      closeCaseDetail();
      await loadCases();
    }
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
    document
      .getElementById("refreshLineUsersBtn")
      ?.addEventListener("click", loadRecentLineCustomers);
    document
      .getElementById("loadCustomerOrdersBtn")
      ?.addEventListener("click", loadCustomerOrders);
    document.getElementById("createOrderBtn")?.addEventListener("click", createOrder);
    document.getElementById("refreshUsersBtn")?.addEventListener("click", loadUsers);
    document.getElementById("createUserBtn")?.addEventListener("click", createUser);
    document.getElementById("refreshCasesBtn")?.addEventListener("click", loadCases);
    document.getElementById("caseStatusFilter")?.addEventListener("change", loadCases);
    document.getElementById("recentLineUsers")?.addEventListener("change", (event) => {
      const val = event.target.value;
      if (val) {
        const input = document.getElementById("orderCustomerLineId");
        if (input) {
          input.value = val;
        }
        loadCustomerOrders();
      }
    });

    document.addEventListener("click", (event) => {
      const presetBtn = event.target.closest("button[data-order-preset]");
      if (presetBtn && presetBtn.dataset.orderPreset) {
        applyOrderPreset(presetBtn.dataset.orderPreset);
        return;
      }
      const target = event.target.closest("button[data-action]");
      if (!target) return;
      const action = target.dataset.action;
      if (action === "inspect" && target.dataset.caseId && target.dataset.taskId) {
        inspectCase(target.dataset.caseId, target.dataset.taskId);
      } else if (action === "inspect-case" && target.dataset.caseId) {
        inspectCase(target.dataset.caseId, "");
      } else if (action === "retry-notification" && target.dataset.notificationId) {
        retryNotification(target.dataset.notificationId, target.dataset.caseId || "");
      } else if (
        action === "manual-resolve" &&
        target.dataset.caseId &&
        target.dataset.resolution
      ) {
        manualResolveCase(target.dataset.caseId, target.dataset.resolution);
      } else if (action === "decide" && target.dataset.taskId && target.dataset.decision) {
        decide(target.dataset.taskId, target.dataset.decision);
      } else if (action === "update-user-role" && target.dataset.userId) {
        const userId = target.dataset.userId;
        const select = Array.from(document.querySelectorAll("select[data-user-role-select]")).find(
          (el) => el.dataset.userRoleSelect === userId
        );
        if (select) {
          patchUser(userId, { role: select.value });
        }
      } else if (action === "toggle-user-active" && target.dataset.userId) {
        patchUser(target.dataset.userId, { is_active: target.dataset.nextActive === "true" });
      } else if (action === "reset-user-password" && target.dataset.userId) {
        const nextPassword = prompt("請輸入新密碼（至少 12 個字元）:");
        if (nextPassword === null) return;
        if (nextPassword.length < 12) {
          out("密碼長度至少需 12 個字元");
          return;
        }
        patchUser(target.dataset.userId, { password: nextPassword });
      }
    });
  });
})();
