import { authHeaders, fetchJson, generateOrderNo, out } from "./modules/api.js";
import {
  decide,
  initApprovalsPagination,
  loadApprovals,
  resetApprovalsPager,
  verifyAudit,
} from "./modules/approvals.js";
import { closeCaseDetail, inspectCase, retryNotification } from "./modules/case_detail.js";
import {
  initCasesPagination,
  loadCases,
  manualResolveCase,
  onCaseStatusFilterChange,
  resetCasesPager,
} from "./modules/cases.js";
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
  canCreateOrders,
  canManageUsers,
  canReadApprovals,
  canReadAuditLogs,
  getJwtToken,
  nextOrderLoadSeq,
  setCurrentUserRole,
  setJwtToken,
} from "./modules/state.js";
import {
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
  const createSection = document.getElementById("createOrderSection");
  const userOpsCard = document.getElementById("userOpsCard");
  const manualReviewCard = document.getElementById("manualReviewCard");
  const notificationsCard = document.getElementById("notificationsCard");
  const roleHint = document.getElementById("orderRoleHint");

  if (currentUserRole) {
    statusEl.textContent = `已登入 (${currentUserRole})`;
    logoutBtn.classList.remove("hidden");
    if (canManageUsers(currentUserRole)) {
      userOpsCard?.classList.remove("hidden");
    } else {
      userOpsCard?.classList.add("hidden");
    }
    if (canReadApprovals(currentUserRole)) {
      manualReviewCard?.classList.remove("hidden");
      notificationsCard?.classList.remove("hidden");
    } else {
      manualReviewCard?.classList.add("hidden");
      notificationsCard?.classList.add("hidden");
    }
    if (canCreateOrders(currentUserRole)) {
      createSection?.classList.remove("hidden");
      if (roleHint) {
        roleHint.textContent = "目前具備建單權限；可自動帶入最近 LINE 用戶並建立測試訂單。";
      }
    } else {
      createSection?.classList.add("hidden");
      if (roleHint) {
        roleHint.textContent = canReadAuditLogs(currentUserRole)
          ? `目前角色 (${currentUserRole}) 可查詢訂單與載入最近 LINE 用戶；建立訂單需 ADMIN 角色。`
          : `目前角色 (${currentUserRole}) 可查詢訂單；自動帶入 LINE 用戶需 ADMIN/AUDITOR/FINANCE_APPROVER，建立訂單需 ADMIN 角色。`;
      }
    }
  } else {
    statusEl.textContent = "尚未登入";
    logoutBtn.classList.add("hidden");
    createSection?.classList.add("hidden");
    userOpsCard?.classList.add("hidden");
    manualReviewCard?.classList.add("hidden");
    notificationsCard?.classList.add("hidden");
    if (roleHint) {
      roleHint.textContent = "請先登入；建立訂單與自動帶入最近 LINE 用戶需 ADMIN 角色";
    }
  }
}

async function login() {
  const email = document.getElementById("email").value;
  const password = document.getElementById("password").value;
  const { ok, data } = await fetchJson("/api/v1/auth/login", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ email, password }),
  });
  out(data);
  if (!ok || !data) return;

  setJwtToken(data.access_token);
  updateAuthUi(data.role);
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
    updateAuthUi(null);
    return;
  }
  const { status, data } = await fetchJson("/api/v1/auth/logout", {
    method: "POST",
    headers: authHeaders(),
  });
  setJwtToken("");
  nextOrderLoadSeq();
  closeCaseDetail();
  updateAuthUi(null);
  resetRecentLineUsersSelect();
  resetApprovalsPager();
  resetNotificationsView();
  resetCasesPager();
  resetUsersPager();
  for (const id of ["orderCustomerLineId", "orderNoInput", "orderShippedAtInput"]) {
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
      '<tr><td colspan="5" class="muted">請以 ADMIN 角色登入後載入</td></tr>';
  }
  const manualRows = document.getElementById("manualReviewRows");
  if (manualRows) {
    manualRows.innerHTML = '<tr><td colspan="5" class="muted">請先登入後查詢案件</td></tr>';
  }
  out(data ?? { status });
}

document.addEventListener("DOMContentLoaded", () => {
  initResetPasswordDialog();
  initApprovalsPagination();
  initNotificationsPagination();
  initCasesPagination();
  initUsersPagination();
  document.getElementById("loginBtn")?.addEventListener("click", login);
  document.getElementById("logoutBtn")?.addEventListener("click", logout);
  document.getElementById("refreshBtn")?.addEventListener("click", loadApprovals);
  document.getElementById("verifyAuditBtn")?.addEventListener("click", verifyAudit);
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
  document.getElementById("createOrderBtn")?.addEventListener("click", createOrder);
  document.getElementById("refreshUsersBtn")?.addEventListener("click", loadUsers);
  document.getElementById("createUserBtn")?.addEventListener("click", createUser);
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
      inspectCase(target.dataset.caseId, target.dataset.taskId);
    } else if (action === "inspect-case" && target.dataset.caseId) {
      inspectCase(target.dataset.caseId, "");
    } else if (action === "retry-notification" && target.dataset.notificationId) {
      retryNotification(target.dataset.notificationId, target.dataset.caseId || "");
    } else if (action === "retry-queue-notification" && target.dataset.notificationId) {
      retrySingleNotification(target.dataset.notificationId);
    } else if (
      action === "manual-resolve" &&
      target.dataset.caseId &&
      target.dataset.resolution
    ) {
      manualResolveCase(target.dataset.caseId, target.dataset.resolution);
    } else if (action === "decide" && target.dataset.taskId && target.dataset.decision) {
      decide(target.dataset.taskId, target.dataset.decision);
    } else if (action === "update-user-role" && target.dataset.userId) {
      const userId = target.dataset.userId;
      const select = Array.from(document.querySelectorAll("select[data-user-role-select]")).find(
        (el) => el.dataset.userRoleSelect === userId
      );
      if (select) {
        patchUser(userId, { role: select.value });
      }
    } else if (action === "toggle-user-active" && target.dataset.userId) {
      patchUser(target.dataset.userId, { is_active: target.dataset.nextActive === "true" });
    } else if (action === "reset-user-password" && target.dataset.userId) {
      openResetPasswordDialog(target.dataset.userId, target.dataset.userEmail || "");
    }
  });
});
