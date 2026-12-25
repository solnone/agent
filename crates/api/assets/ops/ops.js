import {
  authHeaders,
  fetchJson,
  generateOrderNo,
  out,
  setOnUnauthorized,
  withButtonBusy,
} from "./modules/api.js";
import {
  closeDecisionDialog,
  initApprovalsPagination,
  initDecisionDialog,
  loadApprovals,
  openDecisionDialog,
  resetApprovalsPager,
  verifyAudit,
} from "./modules/approvals.js";
import {
  closeCaseDetail,
  inspectCase,
  reconcileTransaction,
  retryNotification,
} from "./modules/case_detail.js";
import {
  closeManualResolveDialog,
  initCasesPagination,
  initManualResolveDialog,
  loadCases,
  onCaseStatusFilterChange,
  openManualResolveDialog,
  resetCasesPager,
} from "./modules/cases.js";
import {
  closeMfaDialog,
  initMfaDialog,
  openMfaDialog,
  setOnMfaSessionReset,
} from "./modules/mfa.js";
import {
  batchRetryVisibleNotifications,
  initNotificationsPagination,
  loadNotifications,
  onNotificationStatusFilterChange,
  resetNotificationsView,
  retrySingleNotification,
} from "./modules/notifications.js";
import {
  applyOrderPreset,
  createOrder,
  loadCustomerOrders,
  loadRecentLineCustomers,
  resetRecentLineUsersSelect,
} from "./modules/orders.js";
import {
  bumpAuthGeneration,
  canCreateOrders,
  canManageUsers,
  canReadApprovals,
  canReadAuditLogs,
  getJwtToken,
  setCurrentUserRole,
  setJwtToken,
} from "./modules/state.js";
import {
  closeResetPasswordDialog,
  createUser,
  initResetPasswordDialog,
  initUsersPagination,
  loadUsers,
  openResetPasswordDialog,
  patchUser,
  resetUsersPager,
} from "./modules/users.js";

window.__opsHelpers = { out, fetchJson };

function updateAuthUi(roleLabel) {
  const currentUserRole = roleLabel || "";
  setCurrentUserRole(currentUserRole);
  const statusEl = document.getElementById("authStatus");
  const logoutBtn = document.getElementById("logoutBtn");
  const mfaSettingsBtn = document.getElementById("mfaSettingsBtn");
  const createSection = document.getElementById("createOrderSection");
  const userOpsCard = document.getElementById("userOpsCard");
  const approvalsCard = document.getElementById("approvalsCard");
  const manualReviewCard = document.getElementById("manualReviewCard");
  const notificationsCard = document.getElementById("notificationsCard");
  const verifyAuditBtn = document.getElementById("verifyAuditBtn");
  const refreshLineUsersBtn = document.getElementById("refreshLineUsersBtn");
  const roleHint = document.getElementById("orderRoleHint");

  if (currentUserRole) {
    statusEl.textContent = `已登入 (${currentUserRole})`;
    logoutBtn.classList.remove("hidden");
    mfaSettingsBtn?.classList.remove("hidden");
    userOpsCard?.classList.toggle("hidden", !canManageUsers(currentUserRole));
    const showApprovals = canReadApprovals(currentUserRole);
    approvalsCard?.classList.toggle("hidden", !showApprovals);
    manualReviewCard?.classList.toggle("hidden", !showApprovals);
    notificationsCard?.classList.toggle("hidden", !showApprovals);
    const showAudit = canReadAuditLogs(currentUserRole);
    verifyAuditBtn?.classList.toggle("hidden", !showAudit);
    refreshLineUsersBtn?.classList.toggle("hidden", !showAudit);
    if (canCreateOrders(currentUserRole)) {
      createSection?.classList.remove("hidden");
      if (roleHint) {
        roleHint.textContent = "目前具備建單權限；可自動帶入最近 LINE 用戶並建立測試訂單。";
      }
    } else {
      createSection?.classList.add("hidden");
      if (roleHint) {
        roleHint.textContent = showAudit
          ? `目前角色 (${currentUserRole}) 可查詢訂單與載入最近 LINE 用戶；建立訂單需 ADMIN 角色。`
          : `目前角色 (${currentUserRole}) 可查詢訂單；自動帶入 LINE 用戶需 ADMIN/AUDITOR/FINANCE_APPROVER，建立訂單需 ADMIN 角色。`;
      }
    }
  } else {
    statusEl.textContent = "尚未登入";
    logoutBtn.classList.add("hidden");
    mfaSettingsBtn?.classList.add("hidden");
    createSection?.classList.add("hidden");
    userOpsCard?.classList.add("hidden");
    approvalsCard?.classList.remove("hidden");
    manualReviewCard?.classList.add("hidden");
    notificationsCard?.classList.add("hidden");
    verifyAuditBtn?.classList.add("hidden");
    refreshLineUsersBtn?.classList.add("hidden");
    if (roleHint) {
      roleHint.textContent = "請先登入；建立訂單與自動帶入最近 LINE 用戶需 ADMIN 角色";
    }
  }
}

function clearSessionUi(statusMessage = null) {
  setJwtToken("");
  bumpAuthGeneration();
  closeCaseDetail();
  closeResetPasswordDialog();
  closeDecisionDialog();
  closeManualResolveDialog();
  closeMfaDialog();
  updateAuthUi(null);
  if (statusMessage) {
    const statusEl = document.getElementById("authStatus");
    if (statusEl) statusEl.textContent = statusMessage;
  }
  resetRecentLineUsersSelect();
  resetApprovalsPager();
  resetNotificationsView();
  resetCasesPager();
  resetUsersPager();
  for (const id of ["password", "totpCode", "orderCustomerLineId", "orderNoInput", "orderShippedAtInput"]) {
    const el = document.getElementById(id);
    if (el) el.value = "";
  }
  document.getElementById("approvalRows").innerHTML =
    '<tr><td colspan="6" class="muted">已登出，請重新登入</td></tr>';
  const orderRows = document.getElementById("customerOrderRows");
  if (orderRows) {
    orderRows.innerHTML =
      '<tr><td colspan="5" class="muted">請選擇或輸入顧客 LINE ID 後查詢</td></tr>';
  }
  const userRows = document.getElementById("userRows");
  if (userRows) {
    userRows.innerHTML =
      '<tr><td colspan="6" class="muted">請以 ADMIN 角色登入後載入</td></tr>';
  }
  const manualRows = document.getElementById("manualReviewRows");
  if (manualRows) {
    manualRows.innerHTML = '<tr><td colspan="5" class="muted">請先登入後查詢案件</td></tr>';
  }
}

async function login() {
  const emailEl = document.getElementById("email");
  const passwordEl = document.getElementById("password");
  const totpEl = document.getElementById("totpCode");
  const email = emailEl.value;
  const password = passwordEl.value;
  const totpCode = totpEl ? totpEl.value.trim() : "";
  const loginPayload = totpCode ? { email, password, totp_code: totpCode } : { email, password };
  const { ok, data } = await fetchJson("/api/v1/auth/login", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(loginPayload),
  });
  if (data && typeof data === "object" && "access_token" in data) {
    const { access_token: _redacted, ...safe } = data;
    out(safe);
  } else {
    out(data);
  }
  if (!ok || !data) {
    if (data?.error?.code === "MFA_REQUIRED" && totpEl) {
      totpEl.focus();
    }
    return;
  }

  passwordEl.value = "";
  if (totpEl) totpEl.value = "";
  bumpAuthGeneration();
  setJwtToken(data.access_token);
  updateAuthUi(data.role);
  if (data.mfa_setup_required) {
    await openMfaDialog();
    return;
  }
  if (canCreateOrders(data.role)) {
    const orderNoEl = document.getElementById("orderNoInput");
    if (orderNoEl && !orderNoEl.value.trim()) {
      orderNoEl.value = generateOrderNo();
    }
  }
  const tasks = [];
  if (canReadApprovals(data.role)) {
    tasks.push(loadApprovals(), loadNotifications(), loadCases());
  }
  if (canReadAuditLogs(data.role)) {
    tasks.push(loadRecentLineCustomers());
  }
  if (canManageUsers(data.role)) {
    tasks.push(loadUsers());
  }
  await Promise.all(tasks);
}

async function logout() {
  if (!getJwtToken()) {
    clearSessionUi();
    return;
  }
  const { status, data } = await fetchJson("/api/v1/auth/logout", {
    method: "POST",
    headers: authHeaders(),
  });
  clearSessionUi();
  out(data ?? { status });
}

document.addEventListener("DOMContentLoaded", () => {
  setOnUnauthorized(() => {
    if (getJwtToken()) {
      clearSessionUi("連線已過期，請重新登入");
      out("JWT 已過期或失效，請重新登入");
    }
  });
  initResetPasswordDialog();
  initDecisionDialog();
  initManualResolveDialog();
  initMfaDialog();
  setOnMfaSessionReset((message) => {
    clearSessionUi(message);
  });
  initApprovalsPagination();
  initNotificationsPagination();
  initCasesPagination();
  initUsersPagination();
  updateAuthUi(null);
  document.getElementById("loginForm")?.addEventListener("submit", (event) => {
    event.preventDefault();
    withButtonBusy(document.getElementById("loginBtn"), login);
  });
  document.getElementById("mfaSettingsBtn")?.addEventListener("click", () => {
    openMfaDialog();
  });
  document.getElementById("logoutBtn")?.addEventListener("click", (event) => {
    withButtonBusy(event.currentTarget, logout);
  });
  document.getElementById("createOrderForm")?.addEventListener("submit", (event) => {
    event.preventDefault();
    withButtonBusy(document.getElementById("createOrderBtn"), createOrder);
  });
  document.getElementById("createUserForm")?.addEventListener("submit", (event) => {
    event.preventDefault();
    withButtonBusy(document.getElementById("createUserBtn"), createUser);
  });
  document.getElementById("refreshBtn")?.addEventListener("click", loadApprovals);
  document.getElementById("verifyAuditBtn")?.addEventListener("click", (event) => {
    withButtonBusy(event.currentTarget, verifyAudit);
  });
  document.getElementById("closeDetailBtn")?.addEventListener("click", closeCaseDetail);
  document
    .getElementById("refreshNotificationsBtn")
    ?.addEventListener("click", loadNotifications);
  document
    .getElementById("notificationStatusFilter")
    ?.addEventListener("change", onNotificationStatusFilterChange);
  document
    .getElementById("batchRetryNotificationsBtn")
    ?.addEventListener("click", batchRetryVisibleNotifications);
  document
    .getElementById("refreshLineUsersBtn")
    ?.addEventListener("click", loadRecentLineCustomers);
  document
    .getElementById("loadCustomerOrdersBtn")
    ?.addEventListener("click", loadCustomerOrders);
  document.getElementById("refreshUsersBtn")?.addEventListener("click", loadUsers);
  document.getElementById("refreshCasesBtn")?.addEventListener("click", loadCases);
  document.getElementById("caseStatusFilter")?.addEventListener("change", onCaseStatusFilterChange);
  document.getElementById("recentLineUsers")?.addEventListener("change", (event) => {
    const val = event.target.value;
    if (val) {
      const input = document.getElementById("orderCustomerLineId");
      if (input) {
        input.value = val;
      }
      loadCustomerOrders();
    }
  });

  document.addEventListener("click", (event) => {
    const presetBtn = event.target.closest("button[data-order-preset]");
    if (presetBtn && presetBtn.dataset.orderPreset) {
      applyOrderPreset(presetBtn.dataset.orderPreset);
      return;
    }
    const target = event.target.closest("button[data-action]");
    if (!target) return;
    const action = target.dataset.action;
    if (action === "inspect" && target.dataset.caseId && target.dataset.taskId) {
      inspectCase(target.dataset.caseId, target.dataset.taskId, target.dataset.requiredRole || "");
    } else if (action === "inspect-case" && target.dataset.caseId) {
      inspectCase(target.dataset.caseId, "", "");
    } else if (action === "retry-notification" && target.dataset.notificationId) {
      withButtonBusy(target, () =>
        retryNotification(target.dataset.notificationId, target.dataset.caseId || "")
      );
    } else if (action === "reconcile-tx" && target.dataset.txId) {
      withButtonBusy(target, async () => {
        const ok = await reconcileTransaction(target.dataset.txId, target.dataset.caseId || "");
        if (ok) {
          await loadCases();
        }
      });
    } else if (action === "retry-queue-notification" && target.dataset.notificationId) {
      withButtonBusy(target, () => retrySingleNotification(target.dataset.notificationId));
    } else if (
      action === "manual-resolve" &&
      target.dataset.caseId &&
      target.dataset.resolution
    ) {
      openManualResolveDialog(target.dataset.caseId, target.dataset.resolution);
    } else if (action === "decide" && target.dataset.taskId && target.dataset.decision) {
      openDecisionDialog(target.dataset.taskId, target.dataset.decision);
    } else if (action === "update-user-role" && target.dataset.userId) {
      const userId = target.dataset.userId;
      const select = Array.from(document.querySelectorAll("select[data-user-role-select]")).find(
        (el) => el.dataset.userRoleSelect === userId
      );
      if (select) {
        withButtonBusy(target, () => patchUser(userId, { role: select.value }));
      }
    } else if (action === "toggle-user-active" && target.dataset.userId) {
      withButtonBusy(target, () =>
        patchUser(target.dataset.userId, { is_active: target.dataset.nextActive === "true" })
      );
    } else if (action === "reset-user-password" && target.dataset.userId) {
      openResetPasswordDialog(target.dataset.userId, target.dataset.userEmail || "");
    } else if (action === "reset-user-mfa" && target.dataset.userId) {
      withButtonBusy(target, () => patchUser(target.dataset.userId, { reset_mfa: true }));
    }
  });
});
