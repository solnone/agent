import { authHeaders, escapeHtml, fetchJson, out } from "./api.js";
import {
  bindPagerControls,
  buildPageParams,
  createPagerState,
  resetPager,
  slicePageResult,
  updatePagerControls,
} from "./pagination.js";
import {
  canReadApprovals,
  canRetryNotifications,
  getCurrentUserRole,
  getJwtToken,
  isCurrentNotificationsSeq,
  nextNotificationsSeq,
} from "./state.js";

const notificationsPager = createPagerState();
let currentPageNotifications = [];
let batchRetrying = false;

function statusBadge(status) {
  const upper = String(status || "UNKNOWN").toUpperCase();
  let cls = "badge";
  if (upper === "DEAD_LETTER") {
    cls = "badge critical";
  } else if (upper === "PENDING" || upper === "PROCESSING") {
    cls = "badge medium";
  } else if (upper === "SENT") {
    cls = "badge low";
  }
  return `<span class="${cls}">${escapeHtml(upper)}</span>`;
}

function isRetryableStatus(status) {
  return status === "DEAD_LETTER" || status === "PENDING";
}

function updateBatchRetryButton() {
  const btn = document.getElementById("batchRetryNotificationsBtn");
  if (!btn) return;
  const allowRetry = canRetryNotifications(getCurrentUserRole());
  const retryableCount = currentPageNotifications.filter((n) => isRetryableStatus(n.status)).length;
  if (!allowRetry || retryableCount === 0) {
    btn.disabled = true;
    btn.textContent = "批次重送本頁異常通知";
    return;
  }
  btn.disabled = batchRetrying;
  btn.textContent = batchRetrying
    ? "批次重送中..."
    : `批次重送本頁異常通知 (${retryableCount})`;
}

export function initNotificationsPagination() {
  bindPagerControls("notifications", notificationsPager, loadNotifications);
}

export function onNotificationStatusFilterChange() {
  notificationsPager.page = 0;
  loadNotifications();
}

export function resetNotificationsView() {
  currentPageNotifications = [];
  batchRetrying = false;
  resetPager("notifications", notificationsPager);
  const tbody = document.getElementById("notificationRows");
  if (tbody) {
    tbody.innerHTML = '<tr><td colspan="6" class="muted">請先登入後查詢通知佇列</td></tr>';
  }
  updateBatchRetryButton();
}

export async function loadNotifications() {
  const tbody = document.getElementById("notificationRows");
  const currentUserRole = getCurrentUserRole();
  if (!tbody || !getJwtToken() || !canReadApprovals(currentUserRole)) return;

  const filterVal = document.getElementById("notificationStatusFilter")?.value || "DEAD_LETTER";
  const { fetchLimit, offset } = buildPageParams(notificationsPager);
  const params = new URLSearchParams();
  if (filterVal && filterVal !== "ALL") {
    params.set("status", filterVal);
  }
  params.set("limit", String(fetchLimit));
  params.set("offset", String(offset));

  const seq = nextNotificationsSeq();
  const { ok, data } = await fetchJson(`/api/v1/notifications?${params.toString()}`, {
    headers: authHeaders(),
  });
  if (!isCurrentNotificationsSeq(seq)) return;
  if (!ok || !Array.isArray(data)) {
    out(data);
    currentPageNotifications = [];
    tbody.innerHTML = '<tr><td colspan="6" class="muted">載入通知佇列失敗</td></tr>';
    updatePagerControls("notifications", notificationsPager, 0);
    updateBatchRetryButton();
    return;
  }

  const { rows } = slicePageResult(data, notificationsPager);
  if (rows.length === 0 && notificationsPager.page > 0) {
    notificationsPager.page -= 1;
    await loadNotifications();
    return;
  }

  currentPageNotifications = rows;
  updatePagerControls("notifications", notificationsPager, rows.length);
  updateBatchRetryButton();

  if (rows.length === 0) {
    tbody.innerHTML = '<tr><td colspan="6" class="muted">目前無符合條件的通知紀錄</td></tr>';
    return;
  }

  const allowRetry = canRetryNotifications(currentUserRole);
  tbody.innerHTML = rows
    .map((n) => {
      const id = escapeHtml(n.id);
      const caseId = n.case_id ? escapeHtml(n.case_id) : "";
      const caseBtn = caseId
        ? `<button type="button" class="secondary" data-action="inspect-case" data-case-id="${caseId}">檢視案件</button>`
        : "";
      const retryBtn =
        allowRetry && isRetryableStatus(n.status)
          ? `<button type="button" class="info" data-action="retry-queue-notification" data-notification-id="${id}" data-case-id="${caseId}">重送通知</button>`
          : "";
      const msgSnippet = String(n.message || "").slice(0, 60);
      const timeLabel = n.sent_at
        ? `送達：${escapeHtml(n.sent_at)}`
        : `下次重試：${escapeHtml(n.next_attempt_at)}`;
      return `
      <tr>
        <td>${statusBadge(n.status)}</td>
        <td><code>${escapeHtml(n.event_kind)}</code></td>
        <td>
          <div><code>${escapeHtml(n.recipient_id)}</code></div>
          <div class="muted">${caseId ? `案件 ${caseId.slice(0, 8)}` : "無關聯案件"}</div>
        </td>
        <td>
          <div>${escapeHtml(String(n.attempt_count ?? 0))} / ${escapeHtml(String(n.max_attempts ?? 0))}</div>
          <div class="muted">${timeLabel}</div>
        </td>
        <td>
          <div class="reason" title="${escapeHtml(n.last_error || "—")}">${escapeHtml(n.last_error || "—")}</div>
          <div class="muted reason" title="${escapeHtml(n.message || "")}">${escapeHtml(msgSnippet)}</div>
        </td>
        <td class="row">
          ${retryBtn}
          ${caseBtn}
        </td>
      </tr>`;
    })
    .join("");
}

export async function retrySingleNotification(notificationId) {
  if (!getJwtToken() || !canRetryNotifications(getCurrentUserRole())) {
    out("權限不足，無法手動重送通知");
    return;
  }
  const { data } = await fetchJson(
    `/api/v1/notifications/${encodeURIComponent(notificationId)}/retry`,
    {
      method: "POST",
      headers: authHeaders(),
    }
  );
  out(data);
  await loadNotifications();
}

export async function batchRetryVisibleNotifications() {
  if (!getJwtToken() || !canRetryNotifications(getCurrentUserRole())) {
    out("權限不足，無法批次重送通知");
    return;
  }
  if (batchRetrying) return;
  const targets = currentPageNotifications.filter((n) => isRetryableStatus(n.status));
  if (targets.length === 0) {
    out("目前頁面上沒有可重送的異常通知");
    return;
  }

  batchRetrying = true;
  updateBatchRetryButton();
  const results = [];
  let succeeded = 0;
  let failed = 0;

  try {
    for (const item of targets) {
      if (!getJwtToken()) break;
      const { ok, status, data } = await fetchJson(
        `/api/v1/notifications/${encodeURIComponent(item.id)}/retry`,
        {
          method: "POST",
          headers: authHeaders(),
        }
      );
      if (ok) {
        succeeded += 1;
      } else {
        failed += 1;
      }
      results.push({
        id: item.id,
        ok,
        status,
        result_status: data?.status ?? null,
      });
    }
  } finally {
    batchRetrying = false;
  }

  out({ attempted: targets.length, succeeded, failed, results });
  await loadNotifications();
}
