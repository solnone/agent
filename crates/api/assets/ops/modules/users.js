import { authHeaders, escapeHtml, fetchJson, out } from "./api.js";
import { USER_ROLES, canManageUsers, getCurrentUserRole, getJwtToken } from "./state.js";

export async function loadUsers() {
  const tbody = document.getElementById("userRows");
  if (!tbody || !getJwtToken() || !canManageUsers(getCurrentUserRole())) return;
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
}
