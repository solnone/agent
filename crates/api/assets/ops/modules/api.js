import { getJwtToken } from "./state.js";

let unauthorizedHandler = null;

export const setOnUnauthorized = (handler) => {
  unauthorizedHandler = typeof handler === "function" ? handler : null;
};

export const authHeaders = (extra = {}) => ({
  Authorization: `Bearer ${getJwtToken()}`,
  ...extra,
});

export async function withButtonBusy(button, fn) {
  if (button && button.disabled) return;
  if (button) button.disabled = true;
  try {
    return await fn();
  } finally {
    if (button) button.disabled = false;
  }
}

export function generateIdempotencyKey(prefix = "ops") {
  if (typeof crypto !== "undefined" && typeof crypto.randomUUID === "function") {
    return `${prefix}-${crypto.randomUUID()}`;
  }
  return `${prefix}-${Date.now()}-${Math.random().toString(16).slice(2)}`;
}

function hasAuthorizationHeader(options) {
  const hdrs = options?.headers;
  if (!hdrs) return false;
  if (typeof hdrs.get === "function") {
    return Boolean(hdrs.get("authorization"));
  }
  return Object.keys(hdrs).some((k) => k.toLowerCase() === "authorization");
}

const NON_SESSION_401_CODES = new Set([
  "INVALID_MFA_CODE",
  "INVALID_MFA_CREDENTIALS",
  "MFA_REQUIRED",
]);

function maybeHandleUnauthorized(res, fetchOptions, errCode = null) {
  if (
    res.status === 401 &&
    hasAuthorizationHeader(fetchOptions) &&
    !NON_SESSION_401_CODES.has(errCode) &&
    unauthorizedHandler
  ) {
    unauthorizedHandler();
  }
}

export async function fetchJson(url, options = {}) {
  try {
    const res = await fetch(url, options);
    const rawText = await res.text();
    let data = null;
    if (rawText) {
      try {
        data = JSON.parse(rawText);
      } catch {
        data = { status: res.status, message: rawText };
      }
    }
    maybeHandleUnauthorized(res, options, data?.error?.code);
    return { ok: res.ok, status: res.status, data };
  } catch (err) {
    return {
      ok: false,
      status: 0,
      data: { error: err instanceof Error ? err.message : String(err) },
    };
  }
}

export async function fetchBlob(url, options = {}) {
  try {
    const res = await fetch(url, options);
    maybeHandleUnauthorized(res, options);
    if (!res.ok) {
      return { ok: false, status: res.status, blob: null };
    }
    return { ok: true, status: res.status, blob: await res.blob() };
  } catch (err) {
    return {
      ok: false,
      status: 0,
      blob: null,
      error: err instanceof Error ? err.message : String(err),
    };
  }
}

export const escapeHtml = (v) =>
  String(v ?? "").replace(/[&<>"']/g, (c) => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;",
  }[c]));

export const out = (v) => {
  const el = document.getElementById("output");
  if (el) {
    el.textContent = typeof v === "string" ? v : JSON.stringify(v, null, 2);
  }
};

export function formatMoney(minor, currency) {
  if (minor === null || minor === undefined || !currency) return "—";
  const cur = String(currency).toUpperCase();
  if (cur === "USD") {
    return `USD ${(Number(minor) / 100).toLocaleString("en-US", {
      minimumFractionDigits: 2,
      maximumFractionDigits: 2,
    })}`;
  }
  return `${cur} ${Number(minor).toLocaleString("en-US")}`;
}

export function formatBytes(bytes) {
  const n = Number(bytes ?? 0);
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(2)} MB`;
}

export function riskBadge(risk) {
  const label = String(risk ?? "UNKNOWN").toUpperCase();
  return `<span class="badge ${escapeHtml(label.toLowerCase())}">${escapeHtml(label)}</span>`;
}

export function renderDecisionButtons(safeTaskId) {
  return `<button type="button" class="approve" data-action="decide" data-task-id="${safeTaskId}" data-decision="APPROVE">核准</button>
    <button type="button" class="reject" data-action="decide" data-task-id="${safeTaskId}" data-decision="REJECT">拒絕</button>
    <button type="button" class="info" data-action="decide" data-task-id="${safeTaskId}" data-decision="REQUEST_INFO">要求補件</button>`;
}

export function generateOrderNo() {
  const suffix = String(Date.now()).slice(-6);
  const rand = Math.floor(Math.random() * 90 + 10);
  return `ORD-TEST-${suffix}${rand}`;
}

export function toDatetimeLocalValue(date) {
  const pad = (n) => String(n).padStart(2, "0");
  return (
    `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}` +
    `T${pad(date.getHours())}:${pad(date.getMinutes())}`
  );
}
