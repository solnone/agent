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

  async function sendSim() {
    const customer_line_id = document.getElementById("simUser").value;
    const text = document.getElementById("simText").value;
    const res = await fetch("/dev/line-simulator/send", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ customer_line_id, text }),
    });
    writeOut(await res.json());
  }

  async function sendSimImage() {
    const fileInput = document.getElementById("simImageFile");
    const file = fileInput && fileInput.files ? fileInput.files[0] : null;
    if (!file) {
      writeOut("請先選擇 JPEG / PNG / WebP 圖片檔案");
      return;
    }
    const customer_line_id = document.getElementById("simUser").value;
    const dataUrl = await new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => resolve(String(reader.result || ""));
      reader.onerror = () => reject(new Error("讀取圖片失敗"));
      reader.readAsDataURL(file);
    });
    const commaIdx = dataUrl.indexOf(",");
    const content_base64 = commaIdx >= 0 ? dataUrl.slice(commaIdx + 1) : dataUrl;
    const res = await fetch("/dev/line-simulator/send-image", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        customer_line_id,
        content_type: file.type || "image/png",
        content_base64,
      }),
    });
    writeOut(await res.json());
  }

  document.addEventListener("DOMContentLoaded", () => {
    document.getElementById("sendSimBtn")?.addEventListener("click", sendSim);
    document.getElementById("sendSimImageBtn")?.addEventListener("click", sendSimImage);
  });
})();
