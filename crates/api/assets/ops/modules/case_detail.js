import { authHeaders, escapeHtml, fetchJson, formatBytes, formatMoney, out, riskBadge } from "./api.js";
import { loadNotifications } from "./notifications.js";
import {
  canDecideTask,
  canReconcileTransactions,
  canRetryNotifications,
  getActiveDetailTaskId,
  getCurrentUserRole,
  getJwtToken,
  isCurrentInspectSeq,
  nextInspectSeq,
  revokePreviewUrls,
  setActiveDetailTaskId,
  trackObjectUrl,
} from "./state.js";

const ALLOWED_IMAGE_MIME_TYPES = new Set([
  "image/jpeg",
  "image/png",
  "image/webp",
  "image/gif",
]);

export function closeCaseDetail() {
  nextInspectSeq();
  setActiveDetailTaskId("");
  revokePreviewUrls();
  document.getElementById("caseDetailCard").classList.add("hidden");
}

function renderCaseTransactions(el, caseId, txResOk, txs) {
  if (!el) return;
  if (!txResOk || !Array.isArray(txs)) {
    el.innerHTML = '<span class="muted">讀取金流交易紀錄失敗</span>';
    return;
  }
  if (txs.length === 0) {
    el.innerHTML = '<span class="muted">本案尚無金流交易紀錄</span>';
    return;
  }
  const allowReconcile = canReconcileTransactions(getCurrentUserRole());
  const rows = txs
    .map((tx) => {
      const reconcilable =
        allowReconcile && (tx.status === "PENDING" || tx.status === "UNKNOWN_TIMEOUT");
      const actionCell = reconcilable
        ? `<button type="button" class="info" data-action="reconcile-tx" data-tx-id="${escapeHtml(tx.id)}" data-case-id="${escapeHtml(caseId)}">重新對帳</button>`
        : "—";
      return `
      <tr>
        <td><code>${escapeHtml(tx.provider_idempotency_key)}</code></td>
        <td>${escapeHtml(tx.status)}</td>
        <td>${escapeHtml(formatMoney(tx.amount_minor, tx.currency))}</td>
        <td><code>${escapeHtml(tx.provider_tx_id || "—")}</code></td>
        <td>${escapeHtml(String(tx.attempt_count ?? 0))}</td>
        <td><span class="muted">${escapeHtml(tx.failure_reason || "—")}</span></td>
        <td>${actionCell}</td>
      </tr>`;
    })
    .join("");
  el.innerHTML = `
    <div class="table-wrapper"><table>
      <thead>
        <tr>
          <th scope="col">Idempotency Key</th>
          <th scope="col">狀態</th>
          <th scope="col">金額</th>
          <th scope="col">Provider TX</th>
          <th scope="col">嘗試次數</th>
          <th scope="col">失敗原因</th>
          <th scope="col">操作</th>
        </tr>
      </thead>
      <tbody>${rows}</tbody>
    </table></div>`;
}

export async function reconcileTransaction(txId, caseId) {
  if (!getJwtToken() || !canReconcileTransactions(getCurrentUserRole())) {
    out("僅 FINANCE_APPROVER 或 ADMIN 可執行金流對帳");
    return false;
  }
  const { ok, data } = await fetchJson(
    `/api/v1/internal/refunds/${encodeURIComponent(txId)}/reconcile`,
    {
      method: "POST",
      headers: authHeaders(),
    }
  );
  out(data);
  if (ok) {
    if (caseId) {
      await inspectCase(caseId, getActiveDetailTaskId());
    }
    return true;
  }
  return false;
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
  const allowRetry = canRetryNotifications(getCurrentUserRole());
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
    <div class="table-wrapper"><table>
      <thead>
        <tr>
          <th scope="col">事件類型</th>
          <th scope="col">狀態</th>
          <th scope="col">嘗試次數</th>
          <th scope="col">送達方式</th>
          <th scope="col">最後錯誤</th>
          <th scope="col">操作</th>
        </tr>
      </thead>
      <tbody>${rows}</tbody>
    </table></div>`;
}

export async function retryNotification(notificationId, caseId) {
  if (!getJwtToken() || !canRetryNotifications(getCurrentUserRole())) {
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
  if (ok) {
    await loadNotifications();
    if (caseId) {
      await inspectCase(caseId, getActiveDetailTaskId());
    }
  }
}

export async function inspectCase(caseId, taskId = "", requiredRole = "") {
  const seq = nextInspectSeq();
  setActiveDetailTaskId(taskId);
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
  const activeTaskId = getActiveDetailTaskId();
  if (activeTaskId && canDecideTask(getCurrentUserRole(), requiredRole || "ADMIN")) {
    const safeTask = escapeHtml(activeTaskId);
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
    fetchJson(`/api/v1/cases/${encodedId}`, { headers }),
    fetchJson(`/api/v1/cases/${encodedId}/attachments`, { headers }),
    fetchJson(`/api/v1/cases/${encodedId}/transactions`, { headers }),
    fetchJson(`/api/v1/cases/${encodedId}/notifications`, { headers }),
  ]);
  if (!isCurrentInspectSeq(seq)) return;
  if (!caseRes.ok || !caseRes.data) {
    out(caseRes.data);
    metaEl.innerHTML = '<span class="muted">讀取案件失敗</span>';
    return;
  }
  const caseData = caseRes.data;

  metaEl.innerHTML = `
    <div class="detail-item"><div class="muted">案件編號</div><div><strong>${escapeHtml(caseData.case_no)}</strong></div></div>
    <div class="detail-item"><div class="muted">顧客 LINE ID</div><div>${escapeHtml(caseData.customer_line_id)}</div></div>
    <div class="detail-item"><div class="muted">申請金額</div><div>${escapeHtml(formatMoney(caseData.requested_minor, caseData.currency))}</div></div>
    <div class="detail-item"><div class="muted">狀態 / 風險</div><div>${escapeHtml(caseData.status)} · ${riskBadge(caseData.risk_level)}</div></div>
    <div class="detail-item span-2"><div class="muted">退款原因</div><div>${escapeHtml(caseData.reason || "—")}</div></div>
    <div class="detail-item span-2"><div class="muted">Workflow ID</div><div><code>${escapeHtml(caseData.workflow_id)}</code> · <span class="muted">${escapeHtml(caseData.updated_at)}</span></div></div>`;

  renderCaseTransactions(txEl, caseId, txRes.ok, txRes.data);
  renderCaseNotifications(notifEl, caseId, notifRes.ok, notifRes.data);

  if (!attRes.ok || !Array.isArray(attRes.data)) {
    out(attRes.data);
    attEl.innerHTML = '<span class="muted">讀取附件失敗</span>';
    return;
  }
  const attachments = attRes.data;
  if (attachments.length === 0) {
    attEl.innerHTML = '<span class="muted">本案尚無上傳佐證圖片</span>';
    return;
  }

  attEl.innerHTML = "";
  const results = await Promise.allSettled(
    attachments.map(async (att) => {
      const contentRes = await fetch(`/api/v1/attachments/${encodeURIComponent(att.id)}/content`, {
        headers,
      });
      if (!contentRes.ok) {
        return { att, ok: false, status: contentRes.status };
      }
      const blob = await contentRes.blob();
      const mime = String(blob.type || "").split(";")[0].trim().toLowerCase();
      if (!ALLOWED_IMAGE_MIME_TYPES.has(mime)) {
        return { att, ok: false, status: `unsupported mime: ${mime || "unknown"}` };
      }
      return { att, ok: true, blob };
    })
  );
  if (!isCurrentInspectSeq(seq)) return;

  for (const settled of results) {
    const wrapper = document.createElement("div");
    wrapper.className = "evidence-card";
    if (settled.status === "fulfilled") {
      const { att, ok, blob, status } = settled.value;
      if (ok && blob) {
        const objUrl = URL.createObjectURL(blob);
        trackObjectUrl(objUrl);
        wrapper.innerHTML = `
          <img src="${objUrl}" alt="Evidence ${escapeHtml(att.id)}" />
          <div class="muted">${escapeHtml(att.content_type)} · ${escapeHtml(formatBytes(att.size_bytes))}</div>
          <div class="muted">SHA-256: <code>${escapeHtml(String(att.sha256 || "").slice(0, 16))}…</code></div>
          <a href="${objUrl}" target="_blank" rel="noopener noreferrer" class="evidence-link">開新分頁檢視原圖</a>`;
      } else {
        wrapper.innerHTML = `<div class="muted">附件 ${escapeHtml(att.id)} 載入失敗 (${escapeHtml(status)})</div>`;
      }
    } else {
      const msg = settled.reason instanceof Error ? settled.reason.message : String(settled.reason);
      wrapper.innerHTML = `<div class="muted">附件載入失敗 (${escapeHtml(msg)})</div>`;
    }
    attEl.appendChild(wrapper);
  }
}
