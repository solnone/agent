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
  canReadApprovals,
  canResolveManualCases,
  getCurrentUserRole,
  getJwtToken,
  isCurrentCasesSeq,
  nextCasesSeq,
} from "./state.js";

const casesPager = createPagerState();
let pendingManualResolve = null;
let manualDialogInitialized = false;

export function initCasesPagination() {
  bindPagerControls("cases", casesPager, loadCases);
}

export function onCaseStatusFilterChange() {
  casesPager.page = 0;
  loadCases();
}

export function resetCasesPager() {
  resetPager("cases", casesPager);
}

export async function loadCases() {
  const tbody = document.getElementById("manualReviewRows");
  const currentUserRole = getCurrentUserRole();
  if (!tbody || !getJwtToken() || !canReadApprovals(currentUserRole)) return;
  const seq = nextCasesSeq();
  const filterVal = document.getElementById("caseStatusFilter")?.value || "FAILED_MANUAL_REVIEW";
  const { fetchLimit, offset } = buildPageParams(casesPager);
  const params = new URLSearchParams();
  if (filterVal && filterVal !== "ALL") {
    params.set("status", filterVal);
  }
  params.set("limit", String(fetchLimit));
  params.set("offset", String(offset));

  const { ok, data } = await fetchJson(`/api/v1/cases?${params.toString()}`, {
    headers: authHeaders(),
  });
  if (!isCurrentCasesSeq(seq)) return;
  if (!ok || !Array.isArray(data)) {
    out(data);
    tbody.innerHTML = '<tr><td colspan="5" class="muted">載入案件失敗</td></tr>';
    updatePagerControls("cases", casesPager, 0);
    return;
  }
  const { rows } = slicePageResult(data, casesPager);
  if (rows.length === 0 && casesPager.page > 0) {
    casesPager.page -= 1;
    await loadCases();
    return;
  }
  updatePagerControls("cases", casesPager, rows.length);
  if (rows.length === 0) {
    tbody.innerHTML = '<tr><td colspan="5" class="muted">目前無符合條件的案件</td></tr>';
    return;
  }
  const showResolve = canResolveManualCases(currentUserRole);
  tbody.innerHTML = rows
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

function getManualDialogEls() {
  return {
    dialog: document.getElementById("manualResolveDialog"),
    form: document.getElementById("manualResolveForm"),
    actionEl: document.getElementById("manualResolveAction"),
    caseEl: document.getElementById("manualResolveCaseId"),
    refField: document.getElementById("manualReferenceField"),
    refInput: document.getElementById("manualReferenceInput"),
    noteInput: document.getElementById("manualNoteInput"),
    notifyCheckbox: document.getElementById("manualNotifyCheckbox"),
    errorEl: document.getElementById("manualResolveError"),
    cancelBtn: document.getElementById("cancelManualResolveBtn"),
    submitBtn: document.getElementById("confirmManualResolveBtn"),
  };
}

export function closeManualResolveDialog() {
  pendingManualResolve = null;
  const { dialog, refInput, noteInput, errorEl } = getManualDialogEls();
  if (refInput) refInput.value = "";
  if (noteInput) noteInput.value = "";
  if (errorEl) errorEl.textContent = "";
  if (dialog && dialog.open) dialog.close("cancel");
}

export function initManualResolveDialog() {
  if (manualDialogInitialized) return;
  const { dialog, form, refInput, noteInput, notifyCheckbox, errorEl, cancelBtn, submitBtn } =
    getManualDialogEls();
  if (!dialog || !form || !refInput || !noteInput) return;
  manualDialogInitialized = true;

  cancelBtn?.addEventListener("click", () => dialog.close("cancel"));
  dialog.addEventListener("close", () => {
    pendingManualResolve = null;
    refInput.value = "";
    noteInput.value = "";
    if (errorEl) errorEl.textContent = "";
  });

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (!pendingManualResolve) {
      dialog.close("cancel");
      return;
    }
    const { caseId, resolution, idemKey } = pendingManualResolve;
    const manualReference = resolution === "MARK_REFUNDED" ? refInput.value.trim() : null;
    const note = noteInput.value.trim() || null;

    if (resolution === "MARK_REFUNDED" && !manualReference) {
      if (errorEl) errorEl.textContent = "MARK_REFUNDED 必須填寫憑證編號";
      refInput.focus();
      return;
    }
    if (resolution === "CLOSE_REJECTED" && !note) {
      if (errorEl) errorEl.textContent = "CLOSE_REJECTED 必須填寫駁回原因";
      noteInput.focus();
      return;
    }
    if (errorEl) errorEl.textContent = "";

    await withButtonBusy(submitBtn, async () => {
      const { ok, data } = await fetchJson(
        `/api/v1/cases/${encodeURIComponent(caseId)}/manual-resolution`,
        {
          method: "POST",
          headers: authHeaders({
            "Content-Type": "application/json",
            "Idempotency-Key": idemKey,
          }),
          body: JSON.stringify({
            resolution,
            manual_reference: manualReference,
            note,
            notify_customer: notifyCheckbox ? notifyCheckbox.checked : true,
          }),
        }
      );
      out(data);
      if (ok) {
        dialog.close("submitted");
        closeCaseDetail();
        await loadCases();
      } else if (errorEl) {
        errorEl.textContent = "結案失敗，請查看下方執行結果";
      }
    });
  });
}

export function openManualResolveDialog(caseId, resolution) {
  if (!getJwtToken() || !canResolveManualCases(getCurrentUserRole())) {
    out("僅 FINANCE_APPROVER 或 ADMIN 可執行異常案件人工結案");
    return;
  }
  initManualResolveDialog();
  const { dialog, actionEl, caseEl, refField, refInput, noteInput, notifyCheckbox, errorEl } =
    getManualDialogEls();
  if (!dialog || !refInput || !noteInput) return;

  pendingManualResolve = {
    caseId,
    resolution,
    idemKey: generateIdempotencyKey(`manual-${resolution}`),
  };
  if (actionEl) actionEl.textContent = resolution;
  if (caseEl) caseEl.textContent = caseId;
  refField?.classList.toggle("hidden", resolution !== "MARK_REFUNDED");
  refInput.value = "";
  noteInput.value = "";
  if (notifyCheckbox) notifyCheckbox.checked = true;
  if (errorEl) errorEl.textContent = "";
  dialog.showModal();
  (resolution === "MARK_REFUNDED" ? refInput : noteInput).focus();
}
