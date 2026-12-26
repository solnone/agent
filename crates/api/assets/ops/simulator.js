import { fetchJson, out, withButtonBusy } from "./modules/api.js";

async function sendSim() {
  const btn = document.getElementById("sendSimBtn");
  await withButtonBusy(btn, async () => {
    const customer_line_id = document.getElementById("simUser").value;
    const text = document.getElementById("simText").value;
    const { data } = await fetchJson("/dev/line-simulator/send", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ customer_line_id, text }),
    });
    out(data);
  });
}

async function sendSimImage() {
  const MAX_IMAGE_BYTES = 5 * 1024 * 1024;
  const fileInput = document.getElementById("simImageFile");
  const file = fileInput && fileInput.files ? fileInput.files[0] : null;
  if (!file) {
    out("請先選擇 JPEG / PNG / WebP 圖片檔案");
    return;
  }
  if (file.size > MAX_IMAGE_BYTES) {
    out("圖片大小超過 5 MiB 上限");
    return;
  }
  const btn = document.getElementById("sendSimImageBtn");
  await withButtonBusy(btn, async () => {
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
      const { data } = await fetchJson("/dev/line-simulator/send-image", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          customer_line_id,
          content_type: file.type || "image/png",
          content_base64,
        }),
      });
      out(data);
    } catch (err) {
      out({ error: err instanceof Error ? err.message : String(err) });
    }
  });
}

document.getElementById("sendSimBtn")?.addEventListener("click", sendSim);
document.getElementById("sendSimImageBtn")?.addEventListener("click", sendSimImage);
