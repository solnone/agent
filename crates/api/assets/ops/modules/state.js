let jwtToken = "";
let currentUserRole = "";
let activeObjectUrls = [];
let activeInspectSeq = 0;
let activeOrderLoadSeq = 0;
let activeDetailTaskId = "";

export const getJwtToken = () => jwtToken;
export const setJwtToken = (token) => {
  jwtToken = token || "";
};

export const getCurrentUserRole = () => currentUserRole;
export const setCurrentUserRole = (role) => {
  currentUserRole = role || "";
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
export const canRetryNotifications = (role) =>
  role === "REFUND_REVIEWER" || role === "FINANCE_APPROVER" || role === "ADMIN";
export const canReadAuditLogs = (role) =>
  role === "ADMIN" || role === "AUDITOR" || role === "FINANCE_APPROVER";
export const canReadApprovals = (role) =>
  role === "REFUND_REVIEWER" ||
  role === "FINANCE_APPROVER" ||
  role === "AUDITOR" ||
  role === "ADMIN";
