import { authHeaders, fetchJson, out, withButtonBusy } from "./api.js";
import { initModalDialog } from "./dialog.js";
import { getJwtToken } from "./state.js";

let mfaDialogInitialized = false;
let onMfaSessionReset = null;

export function setOnMfaSessionReset(callback) {
  onMfaSessionReset = callback;
}

function getMfaElements() {
  return {
    dialog: document.getElementById("mfaDialog"),
    statusText: document.getElementById("mfaStatusText"),
    enrollSection: document.getElementById("mfaEnrollSection"),
    startEnrollBtn: document.getElementById("mfaStartEnrollBtn"),
    secretBox: document.getElementById("mfaSecretBox"),
    secretValue: document.getElementById("mfaSecretValue"),
    uriValue: document.getElementById("mfaUriValue"),
    copySecretBtn: document.getElementById("mfaCopySecretBtn"),
    verifyForm: document.getElementById("mfaVerifyForm"),
    verifyCodeInput: document.getElementById("mfaVerifyCodeInput"),
    verifyBtn: document.getElementById("mfaVerifyBtn"),
    disableSection: document.getElementById("mfaDisableSection"),
    disableForm: document.getElementById("mfaDisableForm"),
    disablePasswordInput: document.getElementById("mfaDisablePasswordInput"),
    disableCodeInput: document.getElementById("mfaDisableCodeInput"),
    disableBtn: document.getElementById("mfaDisableBtn"),
    errorEl: document.getElementById("mfaDialogError"),
    closeBtn: document.getElementById("closeMfaDialogBtn"),
  };
}

function setError(message) {
  const { errorEl } = getMfaElements();
  if (errorEl) errorEl.textContent = message || "";
}

function resetMfaForms() {
  const { secretBox, secretValue, uriValue, verifyCodeInput, disablePasswordInput, disableCodeInput } =
    getMfaElements();
  if (secretBox) secretBox.classList.add("hidden");
  if (secretValue) secretValue.textContent = "";
  if (uriValue) uriValue.textContent = "";
  if (verifyCodeInput) verifyCodeInput.value = "";
  if (disablePasswordInput) disablePasswordInput.value = "";
  if (disableCodeInput) disableCodeInput.value = "";
  setError("");
}

function applyMfaStatusView(status) {
  const { statusText, enrollSection, disableSection } = getMfaElements();
  if (status.mfa_enabled) {
    if (statusText) statusText.textContent = "MFA 已啟用（登入需輸入 6 位數驗證碼）";
    enrollSection?.classList.add("hidden");
    disableSection?.classList.remove("hidden");
  } else {
    const hint = status.mfa_setup_required
      ? "MFA 尚未啟用（此角色依系統政策必須先完成綁定）"
      : status.has_pending_enrollment
        ? "MFA 尚未啟用（已產生金鑰，請輸入驗證碼完成啟用）"
        : "MFA 尚未啟用";
    if (statusText) statusText.textContent = hint;
    enrollSection?.classList.remove("hidden");
    disableSection?.classList.add("hidden");
  }
}

async function refreshMfaStatus() {
  if (!getJwtToken()) return null;
  const { ok, data } = await fetchJson("/api/v1/auth/mfa/status", {
    headers: authHeaders(),
  });
  if (!ok || !data) {
    setError("無法取得 MFA 狀態");
    return null;
  }
  applyMfaStatusView(data);
  return data;
}

async function startEnroll() {
  setError("");
  const { ok, data } = await fetchJson("/api/v1/auth/mfa/enroll", {
    method: "POST",
    headers: authHeaders(),
  });
  if (!ok || !data) {
    setError("產生 TOTP 金鑰失敗");
    out(data);
    return;
  }
  const { secretBox, secretValue, uriValue, verifyCodeInput } = getMfaElements();
  if (secretValue) secretValue.textContent = data.secret_base32;
  if (uriValue) uriValue.textContent = data.otpauth_uri;
  secretBox?.classList.remove("hidden");
  verifyCodeInput?.focus();
}

async function verifyEnrollment() {
  setError("");
  const { verifyCodeInput, dialog } = getMfaElements();
  const code = verifyCodeInput ? verifyCodeInput.value.trim() : "";
  if (!/^\d{6}$/.test(code)) {
    setError("請輸入 6 位數驗證碼");
    verifyCodeInput?.focus();
    return;
  }
  const { ok, status, data } = await fetchJson("/api/v1/auth/mfa/verify", {
    method: "POST",
    headers: authHeaders({ "Content-Type": "application/json" }),
    body: JSON.stringify({ totp_code: code }),
  });
  out(data);
  if (!ok) {
    setError(
      status === 429
        ? "嘗試次數過多，請稍後再試"
        : "驗證碼錯誤，請確認驗證器時間後再試",
    );
    return;
  }
  resetMfaForms();
  if (dialog?.open) dialog.close("enabled");
  if (typeof onMfaSessionReset === "function") {
    onMfaSessionReset("MFA 已啟用，請使用密碼與 6 位數驗證碼重新登入");
  }
}

async function disableMfa() {
  setError("");
  const { disablePasswordInput, disableCodeInput, dialog } = getMfaElements();
  const password = disablePasswordInput ? disablePasswordInput.value : "";
  const code = disableCodeInput ? disableCodeInput.value.trim() : "";
  if (!password || !/^\d{6}$/.test(code)) {
    setError("請輸入目前密碼與 6 位數驗證碼");
    return;
  }
  const { ok, status, data } = await fetchJson("/api/v1/auth/mfa/disable", {
    method: "POST",
    headers: authHeaders({ "Content-Type": "application/json" }),
    body: JSON.stringify({ password, totp_code: code }),
  });
  out(data);
  if (!ok) {
    setError(
      status === 429 ? "嘗試次數過多，請稍後再試" : "密碼或驗證碼錯誤，停用失敗",
    );
    return;
  }
  resetMfaForms();
  if (dialog?.open) dialog.close("disabled");
  if (typeof onMfaSessionReset === "function") {
    onMfaSessionReset("MFA 已停用，請重新登入");
  }
}

export function initMfaDialog() {
  if (mfaDialogInitialized) return;
  const {
    dialog,
    startEnrollBtn,
    copySecretBtn,
    secretValue,
    verifyForm,
    verifyBtn,
    disableForm,
    disableBtn,
    closeBtn,
  } = getMfaElements();
  if (!dialog) return;
  mfaDialogInitialized = true;

  initModalDialog(dialog, { cancelBtn: closeBtn, onClose: resetMfaForms });
  startEnrollBtn?.addEventListener("click", () => withButtonBusy(startEnrollBtn, startEnroll));
  copySecretBtn?.addEventListener("click", async () => {
    const val = secretValue ? secretValue.textContent.trim() : "";
    if (!val || !navigator.clipboard) return;
    try {
      await navigator.clipboard.writeText(val);
      out("已複製 TOTP Secret");
    } catch {
      setError("無法自動複製，請手動選取金鑰");
    }
  });
  verifyForm?.addEventListener("submit", (event) => {
    event.preventDefault();
    withButtonBusy(verifyBtn, verifyEnrollment);
  });
  disableForm?.addEventListener("submit", (event) => {
    event.preventDefault();
    withButtonBusy(disableBtn, disableMfa);
  });
}

export async function openMfaDialog() {
  initMfaDialog();
  const { dialog } = getMfaElements();
  if (!dialog || !getJwtToken()) return;
  resetMfaForms();
  dialog.showModal();
  await refreshMfaStatus();
}

export function closeMfaDialog() {
  const { dialog } = getMfaElements();
  if (dialog?.open) {
    dialog.close("cancel");
  } else {
    resetMfaForms();
  }
}
