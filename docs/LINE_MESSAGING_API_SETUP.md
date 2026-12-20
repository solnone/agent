# LINE Messaging API 設定指南

本文件說明如何在 [LINE Developers Console](https://developers.line.biz/console/) 建立 Messaging API Channel，並將憑證與 Webhook 串接至本系統。

---

## 1. 建立 Messaging API Channel

1. 登入 [LINE Developers Console](https://developers.line.biz/console/)。
2. 建立或選擇一個 **Provider**。
3. 點擊 **Create a new channel**，選擇 **Messaging API**。
4. 填寫 Channel 名稱、說明、分類與聯絡信箱後完成建立。

---

## 2. 取得 Channel Secret 與 Channel Access Token

1. **Channel Secret**：
   - 進入剛建立的 Channel，在 **Basic settings** 分頁下方找到 `Channel secret` 並複製。
2. **Channel Access Token**：
   - 切換至 **Messaging API** 分頁，捲動至最下方 **Channel access token (long-lived)**。
   - 點擊 **Issue** 產生 Token 並複製保存。

---

## 3. 設定專案環境變數（`.env`）

參考 [`.env.example`](../.env.example) 與 [`crates/infrastructure/src/config.rs`](../crates/infrastructure/src/config.rs)，在專案根目錄的 `.env` 填入以下變數：

```env
# LINE Messaging API 憑證
LINE_CHANNEL_SECRET=你的_Channel_Secret
LINE_CHANNEL_ACCESS_TOKEN=你的_Channel_Access_Token

# 正式環境請關閉本地模擬器（開發測試可維持 true）
ENABLE_LINE_SIMULATOR=false
```

### 安全與啟動檢查注意事項
- **正式環境強制檢查**：當 `APP_ENV=production` 時，系統會拒絕使用預設值 `dev-line-channel-secret`，必須設定真實的 `LINE_CHANNEL_SECRET` 才能啟動。
- **Access Token 為空時的行為**：若 `LINE_CHANNEL_ACCESS_TOKEN` 未設定，Webhook 仍可接收並處理訊息，但透過 LINE Reply/Push API 回覆使用者訊息時會回報錯誤（`LINE_CHANNEL_ACCESS_TOKEN is empty`）。

---

## 4. 設定 Webhook URL

本專案的 LINE Webhook 接收端點定義於 [`crates/api/src/lib.rs`](../crates/api/src/lib.rs)（處理邏輯位於 [`crates/api/src/handlers/webhooks.rs`](../crates/api/src/handlers/webhooks.rs)）：

- **路徑**：`POST /webhooks/line`
- **安全驗證**：驗算 HTTP Header `X-Line-Signature`（以 `LINE_CHANNEL_SECRET` 對原始 Request Body 計算 HMAC-SHA256）。
- **冪等去重**：依 `webhookEventId` 寫入 PostgreSQL `idempotency_keys`，避免 LINE 平台重送造成重複觸發退款流程。

### 設定步驟
1. **準備公開的 HTTPS 網址**：
   - LINE 平台要求 Webhook URL 必須為公開可存取的 **HTTPS** 端點。
   - 若在本地開發（預設監聽 `0.0.0.0:3000`），可使用 `ngrok` 或 Cloudflare Tunnel 將 `http://localhost:3000` 對外轉發為 HTTPS。
2. **綁定並驗證 Webhook**：
   - 確認本專案 API 服務已啟動並載入正確的 `.env`。
   - 在 LINE Developers Console 的 **Messaging API** 分頁找到 **Webhook settings**，填入：
     ```text
     https://<你的公開網域>/webhooks/line
     ```
   - 點擊 **Verify** 測試連線（LINE 會送出驗證請求，後端驗證簽章通過後回傳 `200 OK`）。
   - 開啟 **Use webhook** 開關。

### 使用 Cloudflare Tunnel 對外轉發為 HTTPS

若要在本地開發環境取得公開 HTTPS 網址，可使用 Cloudflare 的 `cloudflared`：

1. **安裝 `cloudflared`**：
   - Windows（PowerShell）：
     ```powershell
     winget install --id Cloudflare.cloudflared
     ```
   - macOS：
     ```bash
     brew install cloudflared
     ```

2. **方式 A：Quick Tunnel（免帳號、快速測試）**
   確認本機 API 服務已啟動（預設監聽 `3000` port）後執行：
   ```powershell
   cloudflared tunnel --url http://localhost:3000
   ```
   終端機會輸出臨時 HTTPS 網址（例如 `https://random-words-here.trycloudflare.com`），將其加上 `/webhooks/line` 填入 LINE Developers Console 的 **Webhook URL**（注意：關閉或重啟後網址會變更）。

3. **方式 B：Named Tunnel（固定自訂網域，需 Cloudflare 帳號與網域）**
   ```powershell
   # 1. 登入 Cloudflare 授權
   cloudflared tunnel login

   # 2. 建立 Tunnel
   cloudflared tunnel create line-webhook

   # 3. 綁定自訂子網域（範例：line-dev.example.com）
   cloudflared tunnel route dns line-webhook line-dev.example.com

   # 4. 啟動轉發
   cloudflared tunnel run --url http://localhost:3000 line-webhook
   ```
   接著於 LINE Developers Console 的 **Webhook URL** 填入 `https://line-dev.example.com/webhooks/line` 並點擊 **Verify** 驗證即可。

---

## 5. 關閉 LINE 內建自動回覆（建議）

1. 在 **Messaging API** 分頁找到 **LINE Official Account features** 區塊。
2. 點擊 **Auto-reply messages** 旁的 **Edit**，前往 LINE Official Account Manager。
3. 將「**自動回應訊息**」設為停用，並確認「**Webhook**」為啟用狀態，避免使用者傳送訊息時同時觸發 LINE 預設罐頭回覆。

---

## 6. 本地開發模擬器（無須對外網址）

在尚未串接真實 LINE 官方帳號前，可將 `.env` 設為：

```env
ENABLE_LINE_SIMULATOR=true
```

啟用後，系統會開放 `POST /dev/line-simulator/send` 端點，可直接於本地模擬發送 LINE 文字訊息並觸發完整退款審核流程（詳見 [課程導覽文件](./COURSE_WALKTHROUGH.md)）。
