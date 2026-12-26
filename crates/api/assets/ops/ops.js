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
  resetApprovalsView,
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
  resetCasesView,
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
  resetOrdersView,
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
  resetUsersView,
} from "./modules/users.js";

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
      roleHint.textContent =
        "請先登入；建立訂單需 ADMIN / SERVICE_ACCOUNT，載入最近 LINE 用戶需 ADMIN / AUDITOR / FINANCE_APPROVER";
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
  resetOrdersView();
  resetApprovalsView();
  resetNotificationsView();
  resetCasesView();
  resetUsersView();
  for (const id of [
    "password",
    "totpCode",
    "newUserEmail",
    "newUserPassword",
    "orderCustomerLineId",
    "orderNoInput",
    "orderShippedAtInput",
  ]) {
    const el = document.getElementById(id);
    if (el) el.value = "";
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
  const bindBusyClick = (id, fn) => {
    const el = document.getElementById(id);
    el?.addEventListener("click", () => withButtonBusy(el, fn));
  };
  bindBusyClick("refreshBtn", loadApprovals);
  document.getElementById("verifyAuditBtn")?.addEventListener("click", (event) => {
    withButtonBusy(event.currentTarget, verifyAudit);
  });
  document.getElementById("closeDetailBtn")?.addEventListener("click", closeCaseDetail);
  bindBusyClick("refreshNotificationsBtn", loadNotifications);
  document
    .getElementById("notificationStatusFilter")
    ?.addEventListener("change", onNotificationStatusFilterChange);
  document
    .getElementById("batchRetryNotificationsBtn")
    ?.addEventListener("click", batchRetryVisibleNotifications);
  bindBusyClick("refreshLineUsersBtn", loadRecentLineCustomers);
  bindBusyClick("loadCustomerOrdersBtn", loadCustomerOrders);
  bindBusyClick("refreshUsersBtn", loadUsers);
  bindBusyClick("refreshCasesBtn", loadCases);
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

  const ACTION_HANDLERS = {
    inspect: (target) => {
      if (target.dataset.caseId && target.dataset.taskId) {
        inspectCase(target.dataset.caseId, target.dataset.taskId, target.dataset.requiredRole || "");
      }
    },
    "inspect-case": (target) => {
      if (target.dataset.caseId) {
        inspectCase(target.dataset.caseId, "", "");
      }
    },
    "retry-notification": (target) => {
      if (target.dataset.notificationId) {
        withButtonBusy(target, () =>
          retryNotification(target.dataset.notificationId, target.dataset.caseId || "")
        );
      }
    },
    "reconcile-tx": (target) => {
      if (target.dataset.txId) {
        withButtonBusy(target, async () => {
          const ok = await reconcileTransaction(target.dataset.txId, target.dataset.caseId || "");
          if (ok) {
            await loadCases();
          }
        });
      }
    },
    "retry-queue-notification": (target) => {
      if (target.dataset.notificationId) {
        withButtonBusy(target, () => retrySingleNotification(target.dataset.notificationId));
      }
    },
    "manual-resolve": (target) => {
      if (target.dataset.caseId && target.dataset.resolution) {
        openManualResolveDialog(target.dataset.caseId, target.dataset.resolution);
      }
    },
    decide: (target) => {
      if (target.dataset.taskId && target.dataset.decision) {
        openDecisionDialog(target.dataset.taskId, target.dataset.decision);
      }
    },
    "update-user-role": (target) => {
      const userId = target.dataset.userId;
      const select = target.closest("tr")?.querySelector("select[data-user-role-select]");
      if (userId && select) {
        withButtonBusy(target, () => patchUser(userId, { role: select.value }));
      }
    },
    "toggle-user-active": (target) => {
      if (target.dataset.userId) {
        withButtonBusy(target, () =>
          patchUser(target.dataset.userId, { is_active: target.dataset.nextActive === "true" })
        );
      }
    },
    "reset-user-password": (target) => {
      if (target.dataset.userId) {
        openResetPasswordDialog(target.dataset.userId, target.dataset.userEmail || "");
      }
    },
    "reset-user-mfa": (target) => {
      if (target.dataset.userId) {
        withButtonBusy(target, () => patchUser(target.dataset.userId, { reset_mfa: true }));
      }
    },
  };

  document.addEventListener("click", (event) => {
    const presetBtn = event.target.closest("button[data-order-preset]");
    if (presetBtn && presetBtn.dataset.orderPreset) {
      applyOrderPreset(presetBtn.dataset.orderPreset);
      return;
    }
    const target = event.target.closest("button[data-action]");
    if (!target) return;
    const handler = ACTION_HANDLERS[target.dataset.action];
    if (handler) handler(target);
  });
});
