import { authHeaders, fetchJson, out } from "./api.js";
import { getCurrentUserRole, getJwtToken, isCurrentSeq, nextSeq } from "./state.js";

export const DEFAULT_PAGE_SIZE = 20;

export function createPagerState(initialPageSize = DEFAULT_PAGE_SIZE) {
  return {
    page: 0,
    pageSize: initialPageSize,
    hasNext: false,
  };
}

/**
 * Computes `limit + 1` lookahead parameters so pagination works without changing
 * existing array-returning API endpoints.
 */
export function buildPageParams(pager) {
  return {
    fetchLimit: pager.pageSize + 1,
    offset: pager.page * pager.pageSize,
  };
}

export function slicePageResult(items, pager) {
  const list = Array.isArray(items) ? items : [];
  const hasNext = list.length > pager.pageSize;
  pager.hasNext = hasNext;
  return {
    rows: hasNext ? list.slice(0, pager.pageSize) : list,
    hasNext,
  };
}

export function updatePagerControls(prefix, pager, rowCount) {
  const prevBtn = document.getElementById(`${prefix}PrevBtn`);
  const nextBtn = document.getElementById(`${prefix}NextBtn`);
  const infoEl = document.getElementById(`${prefix}PageInfo`);
  if (prevBtn) prevBtn.disabled = pager.page <= 0;
  if (nextBtn) nextBtn.disabled = !pager.hasNext;
  if (infoEl) {
    if (rowCount === 0) {
      infoEl.textContent = `第 ${pager.page + 1} 頁 · 0 筆`;
    } else {
      const start = pager.page * pager.pageSize + 1;
      const end = start + rowCount - 1;
      infoEl.textContent = `第 ${pager.page + 1} 頁（第 ${start}–${end} 筆）`;
    }
  }
}

export function bindPagerControls(prefix, pager, loader) {
  const prevBtn = document.getElementById(`${prefix}PrevBtn`);
  const nextBtn = document.getElementById(`${prefix}NextBtn`);
  const sizeSelect = document.getElementById(`${prefix}PageSize`);

  prevBtn?.addEventListener("click", () => {
    if (pager.page <= 0) return;
    pager.page -= 1;
    loader();
  });

  nextBtn?.addEventListener("click", () => {
    if (!pager.hasNext) return;
    pager.page += 1;
    loader();
  });

  sizeSelect?.addEventListener("change", () => {
    const parsed = Number.parseInt(sizeSelect.value, 10);
    pager.pageSize = Number.isFinite(parsed) && parsed > 0 ? parsed : DEFAULT_PAGE_SIZE;
    pager.page = 0;
    loader();
  });
}

export function resetPager(prefix, pager) {
  pager.page = 0;
  pager.hasNext = false;
  updatePagerControls(prefix, pager, 0);
}

/**
 * Shared loader for lookahead-paginated Ops tables: checks auth/role, tracks request
 * sequence, fetches data, handles errors and empty-page backstep, and delegates rendering.
 */
export async function loadPaginatedTable({
  tbodyId,
  colspan,
  prefix,
  pager,
  seqChannel,
  canLoad,
  buildUrl,
  errorText,
  emptyText,
  onError,
  renderRows,
}) {
  const tbody = document.getElementById(tbodyId);
  const role = getCurrentUserRole();
  if (!tbody || !getJwtToken() || (typeof canLoad === "function" && !canLoad(role))) {
    return;
  }

  const seq = nextSeq(seqChannel);
  const pageParams = buildPageParams(pager);
  const { ok, data } = await fetchJson(buildUrl(pageParams), {
    headers: authHeaders(),
  });
  if (!isCurrentSeq(seqChannel, seq)) return;

  if (!ok || !Array.isArray(data)) {
    out(data);
    tbody.innerHTML = `<tr><td colspan="${colspan}" class="muted">${errorText}</td></tr>`;
    updatePagerControls(prefix, pager, 0);
    if (typeof onError === "function") onError();
    return;
  }

  const { rows } = slicePageResult(data, pager);
  if (rows.length === 0 && pager.page > 0) {
    pager.page -= 1;
    await loadPaginatedTable({
      tbodyId,
      colspan,
      prefix,
      pager,
      seqChannel,
      canLoad,
      buildUrl,
      errorText,
      emptyText,
      onError,
      renderRows,
    });
    return;
  }

  updatePagerControls(prefix, pager, rows.length);
  if (rows.length === 0) {
    tbody.innerHTML = `<tr><td colspan="${colspan}" class="muted">${emptyText}</td></tr>`;
  }
  renderRows({ tbody, rows, role });
}
