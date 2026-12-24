import { authHeaders, escapeHtml, fetchJson, formatMoney, out, riskBadge } from "./api.js";
import { closeCaseDetail } from "./case_detail.js";
import {
  bindPagerControls,
  buildPageParams,
  createPagerState,
  resetPager,
  slicePageResult,
  updatePagerControls,
} from "./pagination.js";
import { getActiveDetailTaskId } from "./state.js";

const approvalsPager = createPagerState();

export function initApprovalsPagination() {
  bindPagerControls("approvals", approvalsPager, loadApprovals);
}

export function resetApprovalsPager() {
  resetPager("approvals", approvalsPager);
}

export async function loadApprovals() {
  const { fetchLimit, offset } = buildPageParams(approvalsPager);
  const { ok, data } = await fetchJson(`/api/v1/approvals?limit=${fetchLimit}&offset=${offset}`, {
    headers: authHeaders(),
  });
  const tbody = document.getElementById("approvalRows");
  if (!ok || !Array.isArray(data)) {
    out(data);
    updatePagerControls("approvals", approvalsPager, 0);
    return;
  }
  const { rows } = slicePageResult(data, approvalsPager);
  if (rows.length === 0 && approvalsPager.page > 0) {
    approvalsPager.page -= 1;
    await loadApprovals();
    return;
  }
  updatePagerControls("approvals", approvalsPager, rows.length);
  if (rows.length === 0) {
    tbody.innerHTML = '<tr><td colspan="6" class="muted">目前無待審核任務</td></tr>';
    return;
  }
  tbody.innerHTML = rows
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

export async function decide(taskId, decision) {
  const note = prompt(`請輸入 ${decision} 決策備註（可留空）:`);
  if (note === null) return;
  const { ok, data } = await fetchJson(`/api/v1/approvals/${encodeURIComponent(taskId)}/decision`, {
    method: "POST",
    headers: authHeaders({
      "Content-Type": "application/json",
      "Idempotency-Key": `ops-${taskId}-${decision}`,
    }),
    body: JSON.stringify({ decision, note: note || null }),
  });
  out(data);
  if (ok && getActiveDetailTaskId() === taskId) {
    closeCaseDetail();
  }
  await loadApprovals();
}

export async function verifyAudit() {
  const { data } = await fetchJson("/api/v1/audit-logs/verify", {
    headers: authHeaders(),
  });
  out(data);
}
