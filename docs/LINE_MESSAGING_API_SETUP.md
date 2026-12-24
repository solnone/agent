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
1. **Channel Access Token**：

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
1. **綁定並驗證 Webhook**：

   - 確認本專案 API 服務已啟動並載入正確的 `.env`。
   - 在 LINE Developers Console 的 **Messaging API** 分頁找到 **Webhook settings**，填入：

     ```text
     https://<你的公開網域>/webhooks/line
     ```
   - 點擊 **Verify** 測試連線（LINE 會送出驗證請求，後端驗證簽章通過後回傳 `200 OK`）。
   - 開啟 **Use webhook** 開關。

### 使用 ngrok 對外轉發為 HTTPS

若要在本地開發環境取得公開 HTTPS 網址，可使用 `ngrok`：

1. **安裝 `ngrok`**：

   - Windows（PowerShell）：

     ```powershell
     winget install --id Ngrok.Ngrok -e
     ```
   - macOS：

     ```bash
     brew install ngrok/ngrok/ngrok
     ```
   - 其他平台或手動下載：見 [ngrok 官方下載頁](https://ngrok.com/download)。
1. **設定 Authtoken（每個開發者本機只需設定一次）**：
   在 [ngrok Dashboard](https://dashboard.ngrok.com/get-started/your-authtoken) 複製自己的 Authtoken 後執行：

   ```powershell
   ngrok config add-authtoken <你的_Authtoken>
   ```

   Authtoken 只會寫入本機使用者設定檔（Windows：`%LOCALAPPDATA%\ngrok\ngrok.yml`；macOS：`~/Library/Application Support/ngrok/ngrok.yml`；Linux：`~/.config/ngrok/ngrok.yml`），**請勿**寫入專案 `.env` 或提交至 Git。
1. **啟動本機 API 服務**：
   確認 PostgreSQL 已啟動（`docker compose up -d --wait`），並以 `.env` 的 `LINE_CHANNEL_SECRET` / `LINE_CHANNEL_ACCESS_TOKEN` 啟動 API（預設監聽 `0.0.0.0:3000`）：

   ```bash
   cargo run -p api
   ```

   可先在本機確認服務正常：

   ```powershell
   Invoke-WebRequest -UseBasicParsing http://localhost:3000/healthz
   ```
1. **啟動 ngrok Tunnel**：

   - **方式 A：Quick Tunnel（免費、免固定網域，重啟後網址會變更）**

     ```bash
     ngrok http 3000
     ```

     終端機會在 `Forwarding` 列輸出臨時 HTTPS 網址（例如 `https://random-words-here.ngrok-free.app`），將其加上 `/webhooks/line` 填入 LINE Developers Console 的 **Webhook URL**。
   - **方式 B：Static Domain（固定網址，免費方案可於 Dashboard 領取一個網域）**
     先在 ngrok Dashboard 的 **Domains**（Cloud Edge）建立或複製你的靜態網域，再執行：

     ```bash
     ngrok http 3000 --url https://<你的靜態網域>.ngrok-free.app
     ```

     （舊版 ngrok 使用 `--domain`，語意相同。）固定網址可避免每次重啟 Tunnel 都要回 LINE Console 修改 Webhook URL。
1. **於 LINE Developers Console 驗證**：

   - 在 **Messaging API** 分頁的 **Webhook settings** 填入 `https://<你的 ngrok 網址>/webhooks/line`（例如 `https://random-words-here.ngrok-free.app/webhooks/line`），點擊 **Verify**。
   - Verify 會送出帶有 `X-Line-Signature` 的空事件請求，後端驗簽通過後回傳 `200 OK`（回應內容為 `processed: 0`、`deduplicated: 0` 屬正常）。
   - 啟用 **Webhook redelivery**。若事件仍在處理，或系統無法記錄已完成，Webhook 會回 `503` 讓 LINE 重送；已完成的事件會依 `webhookEventId` 去重。
   - 確認 **Use webhook** 開關已開啟。
   - 可用 ngrok 內建 Inspector（<http://127.0.0.1:4040>）檢視 LINE 送來的請求與回應狀態；`http://127.0.0.1:4040/api/tunnels` 亦可取得目前的公開網址（供腳本查詢）。
1. **反向代理與用戶端 IP（`TRUSTED_PROXY_CIDRS`）**：

   - 本機直接執行 API（`cargo run -p api`）時，ngrok agent 會從 loopback 連入，且會帶上 `X-Forwarded-For`。若要在登入限流等邏輯取得真實用戶端 IP（而非全部視為 `127.0.0.1`），可在 `.env` 設定：

     ```env
     TRUSTED_PROXY_CIDRS=127.0.0.1
     ```
   - 若 API 改以 Docker 容器執行，連線來源會是 Docker 網路閘道 IP（而非 loopback），需改填對應網段（例如 `172.16.0.0/12`）；僅在確認該來源為自己的代理／Tunnel 時才設定，切勿在正式環境填入過寬的網段。
   - 此設定不影響 LINE Webhook 的 HMAC 驗簽；未設定時 Webhook 仍可正常運作。
1. **注意事項與常見問題**：

   - **安全提醒**：ngrok 會將本機 `:3000` 的整個開發 API 對外公開（包含開發環境預設開啟的 `/swagger-ui`、`/ops`、`/metrics` 等端點）。僅在開發測試期間開啟，測試完成後即關閉 Tunnel，避免在共用或不受信任的網路環境長時間開放。
   - **`401 invalid X-Line-Signature`**：確認 `.env` 的 `LINE_CHANNEL_SECRET` 與 LINE Console 的 Channel Secret 一致、API 已重新啟動載入新 `.env`，且請求未經其他工具改寫 Body。
   - **`404 Not Found`**：確認 Webhook URL 路徑為 `/webhooks/line`（勿多加結尾斜線或漏掉前綴）。
   - **Verify 成功但實際傳訊沒反應**：確認已開啟 **Use webhook**，且 `LINE_CHANNEL_ACCESS_TOKEN` 已填入有效 Token（否則回覆訊息時會回報 `LINE_CHANNEL_ACCESS_TOKEN is empty`）；Quick Tunnel 重啟後網址變更，需同步更新 Webhook URL。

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
1. **方式 A：Quick Tunnel（免帳號、快速測試）**
   確認本機 API 服務已啟動（預設監聽 `3000` port）後執行：

   ```bash
   cloudflared tunnel --url http://localhost:3000
   ```

   終端機會輸出臨時 HTTPS 網址（例如 `https://random-words-here.trycloudflare.com`），將其加上 `/webhooks/line` 填入 LINE Developers Console 的 **Webhook URL**（注意：關閉或重啟後網址會變更）。
1. **方式 B：Named Tunnel（固定自訂網域，需 Cloudflare 帳號與網域）**

   ```bash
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

## 6. 真實 LINE 測試流程：建立訂單與查詢現有訂單

### 為何預設示範訂單在真實 LINE 查不到？

開發環境啟動時（`APP_ENV=development`），[`crates/infrastructure/src/seed.rs`](../crates/infrastructure/src/seed.rs) 建立的示範訂單（`ORD-2026-001`～`003`）均綁定於 `U-DEMO-CUSTOMER`。由於 Role 1 的唯讀工具 `lookup_order`（[`crates/agent/src/tools.rs`](../crates/agent/src/tools.rs)）嚴格以當前傳訊者的 `customer_line_id` 進行隔離查詢（防 IDOR），因此真實 LINE 帳號必須先建立歸屬自己 `userId` 的測試訂單。

### 步驟 1：取得並自動收錄真實 LINE `userId`

- 將你的 LINE 官方帳號加入好友（Webhook 收到 `follow` 事件後會冪等寫入 `LINE_USER_FOLLOWED` 至 `audit_logs`，**不啟動**退款 Workflow），或直接傳送任意文字訊息（寫入 `LINE_MESSAGE_RECEIVED`）。

### 步驟 2：透過 `/ops` 後台建立測試訂單

1. 開啟 `http://localhost:3000/ops` 並以 `ADMIN` 帳號登入（開發環境預設：`admin@example.com` / `Admin123!`）。
2. 在「**訂單查詢與建立 (Orders Management)**」卡片中，從「最近互動的 LINE 用戶」下拉選單點選剛收錄的 LINE `userId`（亦可手動輸入，或點擊「載入最近 LINE 用戶」重新整理）。
3. 點選內建測試情境範本或自訂欄位後點擊「**建立訂單**」（底層呼叫受 RBAC 保護的 `POST /api/v1/orders`，建立成功後會自動更新該顧客訂單列表）：

   | 測試情境範本 | 狀態        | 金額（minor units） | 出貨時間 |
   | :----------- | :---------- | :------------------ | :------- |
   | 低額自動退   | `PAID`      | `TWD 1,200`         | 空白     |
   | 專員審核     | `SHIPPING`  | `TWD 3,500`         | 當前時間 |
   | 財務核准     | `DELIVERED` | `TWD 25,000`        | 2 天前   |

### 步驟 3：於 LINE 查詢現有訂單並觸發退款流程

1. 回到 LINE 傳送「**查詢現有訂單**」（或直接詢問退款但未提供單號），Role 1 會透過唯讀 `lookup_order(order_no: null)` 列出該帳號名下的訂單編號、金額（含幣別小數格式，如 `USD 12.50` / `TWD 1200`）與狀態。
2. 接著回覆目標訂單編號與退款原因（例如：`訂單編號 ORD-TEST-...，已經出貨但想取消退款`），即可進入自動退款或 `/ops` 人工審核流程（`reviewer@example.com` / `finance@example.com`）。

---

## 7. 本地開發模擬器（無須對外網址）

在尚未串接真實 LINE 官方帳號前，可將 `.env` 設為：

```env
ENABLE_LINE_SIMULATOR=true
```

啟用後，系統會開放 `POST /dev/line-simulator/send` 端點，可直接於本地模擬發送 LINE 文字訊息並觸發完整退款審核流程（詳見 [課程導覽文件](./COURSE_WALKTHROUGH.md)）。
