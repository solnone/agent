import {
  authHeaders,
  escapeHtml,
  fetchJson,
  formatMoney,
  generateOrderNo,
  out,
  toDatetimeLocalValue,
} from "./api.js";
import {
  canReadAuditLogs,
  getCurrentUserRole,
  getJwtToken,
  isCurrentOrderLoadSeq,
  nextOrderLoadSeq,
} from "./state.js";

export function resetRecentLineUsersSelect() {
  const select = document.getElementById("recentLineUsers");
  if (!select) return;
  select.innerHTML = "";
  const placeholder = document.createElement("option");
  placeholder.value = "";
  placeholder.textContent = "-- 選擇最近互動的 LINE 用戶 --";
  select.appendChild(placeholder);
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

export async function loadRecentLineCustomers() {
  if (!getJwtToken()) {
    out("請先登入後再載入最近 LINE 用戶");
    return;
  }
  const currentUserRole = getCurrentUserRole();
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

export async function loadCustomerOrders() {
  const tbody = document.getElementById("customerOrderRows");
  if (!tbody) return;
  if (!getJwtToken()) {
    out("請先登入後再查詢訂單");
    return;
  }
  const customerLineId = document.getElementById("orderCustomerLineId").value.trim();
  if (!customerLineId) {
    nextOrderLoadSeq();
    tbody.innerHTML = '<tr><td colspan="5" class="muted">請先選擇或輸入顧客 LINE ID</td></tr>';
    return;
  }
  const seq = nextOrderLoadSeq();
  const { ok, data } = await fetchJson(
    `/api/v1/orders?customer_line_id=${encodeURIComponent(customerLineId)}`,
    { headers: authHeaders() }
  );
  if (!isCurrentOrderLoadSeq(seq)) return;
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

export function applyOrderPreset(preset) {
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

export async function createOrder() {
  if (!getJwtToken()) {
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
