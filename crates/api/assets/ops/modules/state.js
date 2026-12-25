let jwtToken = "";
let currentUserRole = "";
let activeObjectUrls = [];
let activeInspectSeq = 0;
let activeOrderLoadSeq = 0;
let activeApprovalsSeq = 0;
let activeCasesSeq = 0;
let activeNotificationsSeq = 0;
let activeUsersSeq = 0;
let authGeneration = 0;
let activeDetailTaskId = "";

export const getJwtToken = () => jwtToken;
export const setJwtToken = (token) => {
  jwtToken = token || "";
};

export const getCurrentUserRole = () => currentUserRole;
export const setCurrentUserRole = (role) => {
  currentUserRole = role || "";
};

export const getAuthGeneration = () => authGeneration;
export const bumpAuthGeneration = () => {
  authGeneration += 1;
  activeInspectSeq += 1;
  activeOrderLoadSeq += 1;
  activeApprovalsSeq += 1;
  activeCasesSeq += 1;
  activeNotificationsSeq += 1;
  activeUsersSeq += 1;
  return authGeneration;
};

export const nextInspectSeq = () => {
  activeInspectSeq += 1;
  return activeInspectSeq;
};
export const isCurrentInspectSeq = (seq) => seq === activeInspectSeq;

export const nextOrderLoadSeq = () => {
  activeOrderLoadSeq += 1;
  return activeOrderLoadSeq;
};
export const isCurrentOrderLoadSeq = (seq) => seq === activeOrderLoadSeq;

export const nextApprovalsSeq = () => {
  activeApprovalsSeq += 1;
  return activeApprovalsSeq;
};
export const isCurrentApprovalsSeq = (seq) => seq === activeApprovalsSeq;

export const nextCasesSeq = () => {
  activeCasesSeq += 1;
  return activeCasesSeq;
};
export const isCurrentCasesSeq = (seq) => seq === activeCasesSeq;

export const nextNotificationsSeq = () => {
  activeNotificationsSeq += 1;
  return activeNotificationsSeq;
};
export const isCurrentNotificationsSeq = (seq) => seq === activeNotificationsSeq;

export const nextUsersSeq = () => {
  activeUsersSeq += 1;
  return activeUsersSeq;
};
export const isCurrentUsersSeq = (seq) => seq === activeUsersSeq;

export const getActiveDetailTaskId = () => activeDetailTaskId;
export const setActiveDetailTaskId = (taskId) => {
  activeDetailTaskId = taskId || "";
};

export function trackObjectUrl(url) {
  activeObjectUrls.push(url);
}

export function revokePreviewUrls() {
  for (const url of activeObjectUrls) {
    URL.revokeObjectURL(url);
  }
  activeObjectUrls = [];
}

export const USER_ROLES = [
  "CUSTOMER_SUPPORT",
  "REFUND_REVIEWER",
  "FINANCE_APPROVER",
  "AUDITOR",
  "ADMIN",
  "SERVICE_ACCOUNT",
];

export const canCreateOrders = (role) => role === "ADMIN" || role === "SERVICE_ACCOUNT";
export const canManageUsers = (role) => role === "ADMIN";
export const canResolveManualCases = (role) => role === "FINANCE_APPROVER" || role === "ADMIN";
export const canReconcileTransactions = (role) => role === "FINANCE_APPROVER" || role === "ADMIN";
export const canRetryNotifications = (role) =>
  role === "REFUND_REVIEWER" || role === "FINANCE_APPROVER" || role === "ADMIN";
export const canReadAuditLogs = (role) =>
  role === "ADMIN" || role === "AUDITOR" || role === "FINANCE_APPROVER";
export const canReadApprovals = (role) =>
  role === "REFUND_REVIEWER" ||
  role === "FINANCE_APPROVER" ||
  role === "AUDITOR" ||
  role === "ADMIN";

export function canDecideTask(userRole, requiredRole) {
  if (userRole === "ADMIN") return true;
  if (userRole === "FINANCE_APPROVER") {
    return requiredRole === "FINANCE_APPROVER" || requiredRole === "REFUND_REVIEWER";
  }
  if (userRole === "REFUND_REVIEWER") {
    return requiredRole === "REFUND_REVIEWER";
  }
  return false;
}
