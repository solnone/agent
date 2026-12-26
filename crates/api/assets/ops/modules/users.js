import { authHeaders, escapeHtml, fetchJson, out, withButtonBusy } from "./api.js";
import { initModalDialog } from "./dialog.js";
import {
  bindPagerControls,
  createPagerState,
  loadPaginatedTable,
  resetPager,
} from "./pagination.js";
import {
  USER_ROLES,
  canManageUsers,
  getCurrentUserRole,
  getJwtToken,
} from "./state.js";

const usersPager = createPagerState();

export function initUsersPagination() {
  bindPagerControls("users", usersPager, loadUsers);
}

export function resetUsersView() {
  resetPager("users", usersPager);
  const tbody = document.getElementById("userRows");
  if (tbody) {
    tbody.innerHTML = '<tr><td colspan="6" class="muted">請以 ADMIN 角色登入後載入</td></tr>';
  }
}

export async function loadUsers() {
  await loadPaginatedTable({
    tbodyId: "userRows",
    colspan: 6,
    prefix: "users",
    pager: usersPager,
    seqChannel: "users",
    canLoad: canManageUsers,
    buildUrl: ({ fetchLimit, offset }) => `/api/v1/users?limit=${fetchLimit}&offset=${offset}`,
    errorText: "載入帳號失敗",
    emptyText: "目前無帳號",
    renderRows: ({ tbody, rows }) => {
      if (rows.length === 0) return;
      tbody.innerHTML = rows
        .map((u) => {
          const id = escapeHtml(u.id);
          const options = USER_ROLES.map(
            (role) =>
              `<option value="${role}"${u.role === role ? " selected" : ""}>${role}</option>`
          ).join("");
          const statusBadge = u.is_active
            ? '<span class="badge low">ACTIVE</span>'
            : '<span class="badge critical">DISABLED</span>';
          const mfaBadge = u.mfa_enabled
            ? '<span class="badge low">ON</span>'
            : '<span class="badge">OFF</span>';
          const resetMfaBtn = u.mfa_enabled
            ? `<button type="button" class="secondary" data-action="reset-user-mfa" data-user-id="${id}">重設 MFA</button>`
            : "";
          const toggleLabel = u.is_active ? "停用" : "啟用";
          const toggleCls = u.is_active ? "reject" : "approve";
          return `
      <tr>
        <td><strong>${escapeHtml(u.email)}</strong></td>
        <td class="row">
          <select data-user-role-select="${id}" aria-label="變更 ${escapeHtml(u.email)} 角色">${options}</select>
          <button type="button" class="secondary" data-action="update-user-role" data-user-id="${id}">儲存角色</button>
        </td>
        <td>${statusBadge}</td>
        <td>${mfaBadge}</td>
        <td>
          <div class="muted">${escapeHtml(u.created_at)}</div>
          <div class="muted">${escapeHtml(u.updated_at)}</div>
        </td>
        <td class="row">
          <button type="button" class="${toggleCls}" data-action="toggle-user-active" data-user-id="${id}" data-next-active="${u.is_active ? "false" : "true"}">${toggleLabel}</button>
          <button type="button" class="info" data-action="reset-user-password" data-user-id="${id}" data-user-email="${escapeHtml(u.email)}">重設密碼</button>
          ${resetMfaBtn}
        </td>
      </tr>`;
        })
        .join("");
    },
  });
}

export async function createUser() {
  if (!getJwtToken() || !canManageUsers(getCurrentUserRole())) {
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

export async function patchUser(userId, payload) {
  const { ok, data } = await fetchJson(`/api/v1/users/${encodeURIComponent(userId)}`, {
    method: "PATCH",
    headers: authHeaders({ "Content-Type": "application/json" }),
    body: JSON.stringify(payload),
  });
  out(data);
  if (ok) {
    await loadUsers();
  }
  return ok;
}

let pendingResetUserId = "";
let resetDialogInitialized = false;

function getResetPasswordElements() {
  return {
    dialog: document.getElementById("resetPasswordDialog"),
    form: document.getElementById("resetPasswordForm"),
    emailEl: document.getElementById("resetPasswordTargetEmail"),
    inputEl: document.getElementById("resetPasswordInput"),
    errorEl: document.getElementById("resetPasswordError"),
    cancelBtn: document.getElementById("cancelResetPasswordBtn"),
    submitBtn: document.getElementById("confirmResetPasswordBtn"),
  };
}

function clearResetPasswordDialogState() {
  const { dialog, inputEl, errorEl } = getResetPasswordElements();
  pendingResetUserId = "";
  if (inputEl) inputEl.value = "";
  if (errorEl) errorEl.textContent = "";
  if (dialog) dialog.returnValue = "";
}

export function initResetPasswordDialog() {
  if (resetDialogInitialized) return;
  const { dialog, form, inputEl, errorEl, cancelBtn, submitBtn } = getResetPasswordElements();
  if (!dialog || !form || !inputEl) return;
  resetDialogInitialized = true;

  initModalDialog(dialog, {
    cancelBtn,
    onClose: clearResetPasswordDialogState,
  });

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const userId = pendingResetUserId;
    const password = inputEl.value;
    if (!userId) {
      dialog.close("cancel");
      return;
    }
    if (password.trim().length === 0 || password.length < 12 || password.length > 128) {
      if (errorEl) {
        errorEl.textContent = "密碼須為 12–128 個非空白字元";
      }
      inputEl.focus();
      return;
    }
    if (errorEl) errorEl.textContent = "";
    await withButtonBusy(submitBtn, async () => {
      const ok = await patchUser(userId, { password });
      if (ok) {
        dialog.close("submitted");
      } else if (errorEl) {
        errorEl.textContent = "重設密碼失敗，請查看下方執行結果";
      }
    });
  });
}

export function closeResetPasswordDialog() {
  const { dialog } = getResetPasswordElements();
  clearResetPasswordDialogState();
  if (dialog && dialog.open) {
    dialog.close("cancel");
  }
}

export function openResetPasswordDialog(userId, email) {
  initResetPasswordDialog();
  const { dialog, emailEl, inputEl, errorEl } = getResetPasswordElements();
  if (!dialog || !inputEl) return;
  pendingResetUserId = userId;
  if (emailEl) emailEl.textContent = email || userId;
  inputEl.value = "";
  if (errorEl) errorEl.textContent = "";
  dialog.showModal();
  inputEl.focus();
}
