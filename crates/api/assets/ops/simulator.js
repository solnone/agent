(() => {
  "use strict";

  const writeOut = (v) => {
    if (window.__opsHelpers && typeof window.__opsHelpers.out === "function") {
      window.__opsHelpers.out(v);
      return;
    }
    const el = document.getElementById("output");
    if (el) {
      el.textContent = typeof v === "string" ? v : JSON.stringify(v, null, 2);
    }
  };

  async function safeFetchJson(url, options = {}) {
    if (window.__opsHelpers && typeof window.__opsHelpers.fetchJson === "function") {
      return window.__opsHelpers.fetchJson(url, options);
    }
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
      return { ok: res.ok, status: res.status, data };
    } catch (err) {
      return {
        ok: false,
        status: 0,
        data: { error: err instanceof Error ? err.message : String(err) },
      };
    }
  }

  async function withBusy(btn, fn) {
    if (window.__opsHelpers && typeof window.__opsHelpers.withButtonBusy === "function") {
      return window.__opsHelpers.withButtonBusy(btn, fn);
    }
    if (btn && btn.disabled) return;
    if (btn) btn.disabled = true;
    try {
      return await fn();
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  async function sendSim() {
    const btn = document.getElementById("sendSimBtn");
    await withBusy(btn, async () => {
      const customer_line_id = document.getElementById("simUser").value;
      const text = document.getElementById("simText").value;
      const { data } = await safeFetchJson("/dev/line-simulator/send", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ customer_line_id, text }),
      });
      writeOut(data);
    });
  }

  async function sendSimImage() {
    const MAX_IMAGE_BYTES = 5 * 1024 * 1024;
    const fileInput = document.getElementById("simImageFile");
    const file = fileInput && fileInput.files ? fileInput.files[0] : null;
    if (!file) {
      writeOut("請先選擇 JPEG / PNG / WebP 圖片檔案");
      return;
    }
    if (file.size > MAX_IMAGE_BYTES) {
      writeOut("圖片大小超過 5 MiB 上限");
      return;
    }
    const btn = document.getElementById("sendSimImageBtn");
    await withBusy(btn, async () => {
      try {
        const customer_line_id = document.getElementById("simUser").value;
        const dataUrl = await new Promise((resolve, reject) => {
          const reader = new FileReader();
          reader.onload = () => resolve(String(reader.result || ""));
          reader.onerror = () => reject(new Error("讀取圖片失敗"));
          reader.readAsDataURL(file);
        });
        const commaIdx = dataUrl.indexOf(",");
        const content_base64 = commaIdx >= 0 ? dataUrl.slice(commaIdx + 1) : dataUrl;
        const { data } = await safeFetchJson("/dev/line-simulator/send-image", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            customer_line_id,
            content_type: file.type || "image/png",
            content_base64,
          }),
        });
        writeOut(data);
      } catch (err) {
        writeOut({ error: err instanceof Error ? err.message : String(err) });
      }
    });
  }

  document.addEventListener("DOMContentLoaded", () => {
    document.getElementById("sendSimBtn")?.addEventListener("click", sendSim);
    document.getElementById("sendSimImageBtn")?.addEventListener("click", sendSimImage);
  });
})();
