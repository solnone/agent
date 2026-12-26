let jwtToken = "";
let currentUserRole = "";
let activeObjectUrls = [];
let activeDetailTaskId = "";
let activeDetailRequiredRole = "";

const SEQ_CHANNELS = [
  "inspect",
  "orders",
  "approvals",
  "cases",
  "notifications",
  "users",
];

const seqByChannel = Object.fromEntries(SEQ_CHANNELS.map((name) => [name, 0]));

export const getJwtToken = () => jwtToken;
export const setJwtToken = (token) => {
  jwtToken = token || "";
};

export const getCurrentUserRole = () => currentUserRole;
export const setCurrentUserRole = (role) => {
  currentUserRole = role || "";
};

export const bumpAuthGeneration = () => {
  for (const name of SEQ_CHANNELS) {
    seqByChannel[name] += 1;
  }
};

export const nextSeq = (channel) => {
  seqByChannel[channel] = (seqByChannel[channel] || 0) + 1;
  return seqByChannel[channel];
};
export const isCurrentSeq = (channel, seq) => seq === seqByChannel[channel];

export const nextInspectSeq = () => nextSeq("inspect");
export const isCurrentInspectSeq = (seq) => isCurrentSeq("inspect", seq);

export const nextOrderLoadSeq = () => nextSeq("orders");
export const isCurrentOrderLoadSeq = (seq) => isCurrentSeq("orders", seq);

export const nextApprovalsSeq = () => nextSeq("approvals");
export const isCurrentApprovalsSeq = (seq) => isCurrentSeq("approvals", seq);

export const nextCasesSeq = () => nextSeq("cases");
export const isCurrentCasesSeq = (seq) => isCurrentSeq("cases", seq);

export const nextNotificationsSeq = () => nextSeq("notifications");
export const isCurrentNotificationsSeq = (seq) => isCurrentSeq("notifications", seq);

export const nextUsersSeq = () => nextSeq("users");
export const isCurrentUsersSeq = (seq) => isCurrentSeq("users", seq);

export const getActiveDetailTaskId = () => activeDetailTaskId;
export const setActiveDetailTaskId = (taskId) => {
  activeDetailTaskId = taskId || "";
};

export const getActiveDetailRequiredRole = () => activeDetailRequiredRole;
export const setActiveDetailRequiredRole = (role) => {
  activeDetailRequiredRole = role || "";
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
