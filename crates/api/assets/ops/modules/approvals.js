import {
  authHeaders,
  escapeHtml,
  fetchJson,
  formatMoney,
  generateIdempotencyKey,
  out,
  riskBadge,
  withButtonBusy,
} from "./api.js";
import { closeCaseDetail } from "./case_detail.js";
import {
  bindPagerControls,
  buildPageParams,
  createPagerState,
  resetPager,
  slicePageResult,
  updatePagerControls,
} from "./pagination.js";
import {
  canDecideTask,
  canReadApprovals,
  getActiveDetailTaskId,
  getCurrentUserRole,
  getJwtToken,
  isCurrentApprovalsSeq,
  nextApprovalsSeq,
} from "./state.js";

const approvalsPager = createPagerState();
let pendingDecision = null;
let decisionDialogInitialized = false;

export function initApprovalsPagination() {
  bindPagerControls("approvals", approvalsPager, loadApprovals);
}

export function resetApprovalsPager() {
  resetPager("approvals", approvalsPager);
}

export async function loadApprovals() {
  const role = getCurrentUserRole();
  if (!getJwtToken() || !canReadApprovals(role)) return;
  const seq = nextApprovalsSeq();
  const { fetchLimit, offset } = buildPageParams(approvalsPager);
  const { ok, data } = await fetchJson(`/api/v1/approvals?limit=${fetchLimit}&offset=${offset}`, {
    headers: authHeaders(),
  });
  if (!isCurrentApprovalsSeq(seq)) return;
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
      const reqRole = escapeHtml(t.required_role);
      const statusCls = t.status === "ESCALATED" ? "status-escalated" : "status-pending";
      const attCount = Number(t.attachment_count ?? 0);
      const allowAct = canDecideTask(role, t.required_role);
      const actionHtml = allowAct
        ? `<button type="button" class="approve" data-action="decide" data-task-id="${taskId}" data-decision="APPROVE">核准</button>
           <button type="button" class="reject" data-action="decide" data-task-id="${taskId}" data-decision="REJECT">拒絕</button>
           <button type="button" class="info" data-action="decide" data-task-id="${taskId}" data-decision="REQUEST_INFO">要求補件</button>`
        : `<span class="muted">唯讀 / 需 ${reqRole}</span>`;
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
          <div>${reqRole} · <span class="${statusCls}">${escapeHtml(t.status)}</span></div>
          <div class="muted">${escapeHtml(t.sla_due_at)}</div>
        </td>
        <td>
          <div><span class="badge">${attCount} 張</span></div>
          <div class="mt-4"><button type="button" class="secondary" data-action="inspect" data-case-id="${caseId}" data-task-id="${taskId}" data-required-role="${reqRole}">檢視詳情</button></div>
        </td>
        <td class="row">${actionHtml}</td>
      </tr>`;
    })
    .join("");
}

function getDecisionDialogEls() {
  return {
    dialog: document.getElementById("decisionDialog"),
    form: document.getElementById("decisionForm"),
    actionEl: document.getElementById("decisionDialogAction"),
    taskEl: document.getElementById("decisionDialogTaskId"),
    noteEl: document.getElementById("decisionNoteInput"),
    errorEl: document.getElementById("decisionDialogError"),
    cancelBtn: document.getElementById("cancelDecisionBtn"),
    submitBtn: document.getElementById("confirmDecisionBtn"),
  };
}

export function closeDecisionDialog() {
  pendingDecision = null;
  const { dialog, noteEl, errorEl } = getDecisionDialogEls();
  if (noteEl) noteEl.value = "";
  if (errorEl) errorEl.textContent = "";
  if (dialog && dialog.open) dialog.close("cancel");
}

export function initDecisionDialog() {
  if (decisionDialogInitialized) return;
  const { dialog, form, noteEl, errorEl, cancelBtn, submitBtn } = getDecisionDialogEls();
  if (!dialog || !form || !noteEl) return;
  decisionDialogInitialized = true;

  cancelBtn?.addEventListener("click", () => dialog.close("cancel"));
  dialog.addEventListener("close", () => {
    pendingDecision = null;
    noteEl.value = "";
    if (errorEl) errorEl.textContent = "";
  });

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (!pendingDecision) {
      dialog.close("cancel");
      return;
    }
    const { taskId, decision, idemKey } = pendingDecision;
    const note = noteEl.value.trim();
    if (note.length > 500) {
      if (errorEl) errorEl.textContent = "決策備註不可超過 500 字元";
      return;
    }
    await withButtonBusy(submitBtn, async () => {
      const { ok, data } = await fetchJson(
        `/api/v1/approvals/${encodeURIComponent(taskId)}/decision`,
        {
          method: "POST",
          headers: authHeaders({
            "Content-Type": "application/json",
            "Idempotency-Key": idemKey,
          }),
          body: JSON.stringify({ decision, note: note || null }),
        }
      );
      out(data);
      if (ok) {
        dialog.close("submitted");
        if (getActiveDetailTaskId() === taskId) {
          closeCaseDetail();
        }
        await loadApprovals();
      } else if (errorEl) {
        errorEl.textContent = "送出決策失敗，請查看下方執行結果";
      }
    });
  });
}

export function openDecisionDialog(taskId, decision) {
  initDecisionDialog();
  const { dialog, actionEl, taskEl, noteEl, errorEl } = getDecisionDialogEls();
  if (!dialog || !noteEl) return;
  pendingDecision = {
    taskId,
    decision,
    idemKey: generateIdempotencyKey(`decision-${decision}`),
  };
  if (actionEl) actionEl.textContent = decision;
  if (taskEl) taskEl.textContent = taskId;
  noteEl.value = "";
  if (errorEl) errorEl.textContent = "";
  dialog.showModal();
  noteEl.focus();
}

export async function verifyAudit() {
  const maxWindows = 20;
  let afterId = 0;
  let totalChecked = 0;
  let lastCheckedId = null;
  let hasMore = false;

  for (let i = 0; i < maxWindows; i += 1) {
    if (!getJwtToken()) return;
    const { ok, data } = await fetchJson(`/api/v1/audit-logs/verify?after_id=${afterId}`, {
      headers: authHeaders(),
    });
    if (!ok || !data) {
      out(data);
      return;
    }
    totalChecked += Number(data.checked_entries || 0);
    lastCheckedId = data.last_checked_id ?? lastCheckedId;
    hasMore = Boolean(data.has_more);
    if (!hasMore || !data.last_checked_id || data.last_checked_id <= afterId) {
      break;
    }
    afterId = data.last_checked_id;
  }

  out({
    valid: true,
    checked_entries: totalChecked,
    last_checked_id: lastCheckedId,
    has_more: hasMore,
    note: hasMore
      ? "已驗證前 20 個視窗；仍有較新紀錄未驗證，請續查。"
      : "已完成全鏈驗證。",
  });
}
