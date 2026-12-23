import { authHeaders, escapeHtml, fetchJson, formatMoney, out, riskBadge } from "./api.js";
import { closeCaseDetail } from "./case_detail.js";
import {
  canReadApprovals,
  canResolveManualCases,
  getCurrentUserRole,
  getJwtToken,
} from "./state.js";

export async function loadCases() {
  const tbody = document.getElementById("manualReviewRows");
  const currentUserRole = getCurrentUserRole();
  if (!tbody || !getJwtToken() || !canReadApprovals(currentUserRole)) return;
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

export async function manualResolveCase(caseId, resolution) {
  if (!getJwtToken() || !canResolveManualCases(getCurrentUserRole())) {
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
