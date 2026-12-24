# Payment Gateway（金流閘道）架構與整合指南

本文件說明本專案 `PAYMENT_GATEWAY` 的設定方式、領域介面（`PaymentGateway` Port）、內建實作（`mock` / `http`），以及切換至 `http` 模式時外部金流服務所需實作的 API 契約。

---

## 1. 環境變數與設定驗證

參考 [`.env.example`](../.env.example) 與 [`crates/infrastructure/src/config.rs`](../crates/infrastructure/src/config.rs)，在 `.env` 中設定以下參數：

| 環境變數 | 說明 | 預設值 / 驗證規則 |
| :--- | :--- | :--- |
| `PAYMENT_GATEWAY_PROVIDER` | 指定金流實作類型：`mock` 或 `http`（不分大小寫） | 預設 `mock`；其餘值會回傳 `ConfigError::InvalidValue` |
| `PAYMENT_GATEWAY_BASE_URL` | HTTP 金流服務的 Base URL | 僅 `http` 模式必填，必須以 `http://` 或 `https://` 開頭 |
| `PAYMENT_GATEWAY_API_KEY` | HTTP 金流服務的 Bearer API Key（以 `SecretString` 保存） | 僅 `http` 模式必填，不可為空 |

> [!NOTE]
> - API（[`crates/api/src/main.rs`](../crates/api/src/main.rs)）與 Worker（[`crates/worker/src/main.rs`](../crates/worker/src/main.rs)）啟動時皆會呼叫 `build_payment_gateway(&config)` 建立 `Arc<dyn PaymentGateway>`。
> - 若在 `APP_ENV=production` 環境下仍使用 `mock`，Worker 啟動時會輸出警告日誌提醒不會有真實 PSP 撥款。

---

## 2. 領域介面（`PaymentGateway` Port）

定義於 [`crates/domain/src/ports.rs`](../crates/domain/src/ports.rs)，核心包含兩個非同步方法：

- `execute_refund(&self, req: GatewayRefundRequest) -> Result<GatewayRefundResponse, GatewayError>`
  - 傳入 `provider_idempotency_key`、`order_no`、`amount`（`Money`）與 `reason`。
  - 成功回傳 `provider_tx_id` 與 `settled_at`（`DateTime<Utc>`）。
- `query_refund_by_idempotency_key(&self, provider_idempotency_key: &str) -> Result<GatewayQueryResult, GatewayError>`
  - 依冪等鍵查詢金流端實際狀態，回傳 `FoundSucceeded { provider_tx_id, amount_minor }`、`FoundFailed { reason }` 或 `NotFound`。

### 錯誤分類（`GatewayError`）

- `TimeoutUnknownOutcome(String)`：網路逾時或回應無法解析，金流端狀態未知，**必須進行對帳（Reconciliation）**。
- `TransientUnavailable(String)`：暫時性錯誤（例如 HTTP `503` 或 `429`），可安全重試。
- `PermanentDecline(String)`：永久性拒絕（業務規則或銀行端拒絕）。

---

## 3. 內建實作（Adapters）

### A. `MockPaymentGateway`（開發與測試模擬器）

實作於 [`crates/infrastructure/src/payment_gateway.rs`](../crates/infrastructure/src/payment_gateway.rs)：

- 以記憶體 `HashMap` 依 `provider_idempotency_key` 記錄已入帳（`committed`）與已拒絕（`declined`）的退款，確保冪等重播與查詢行為一致。
- 支援透過 `enqueue_fault(FaultMode)` 注入故障情境以測試對帳邏輯：
  - `Normal`：正常立即成功
  - `TimeoutAfterCommit`：金流端已入帳，但模擬回應逾時
  - `TimeoutBeforeCommit`：請求到達金流端前即發生網路逾時
  - `Transient503`：模擬暫時性 HTTP 503
  - `HardDecline(String)`：模擬永久性拒絕

### B. `HttpPaymentGateway`（正式環境 HTTP 介面）

實作於 [`crates/infrastructure/src/payment_gateway.rs`](../crates/infrastructure/src/payment_gateway.rs)，使用 `reqwest::Client`（請求逾時 **10 秒**）與 `Bearer` Token 驗證。

---

## 4. 設定 `PAYMENT_GATEWAY_PROVIDER=http` 時的外部 API 契約

本專案 Client 端的 HTTP 呼叫與對帳邏輯已由 `HttpPaymentGateway` 實作完成。當切換為 `http` 時，`PAYMENT_GATEWAY_BASE_URL` 所指向的外部金流服務（或金流轉接 Proxy）必須實作以下兩支端點與驗證規則：

### 共通驗證
- 所有請求皆會帶入 Header：`Authorization: Bearer <PAYMENT_GATEWAY_API_KEY>`
- Client 端逾時為 **10 秒**；連線失敗、逾時或無法解析 JSON 時會觸發 `TimeoutUnknownOutcome`。

### 端點 1：執行退款 `POST {base_url}/v1/refunds`
- **Request Header**：
  - `Idempotency-Key: <provider_idempotency_key>`（本專案預設為 `refund-case-{case_id}`）
  - **冪等要求**：相同 `Idempotency-Key` 重複請求時，不可重複退款，應回傳先前結果。
- **Request Body（JSON）**：
  ```json
  {
    "order_no": "ORD-2026-001",
    "amount_minor": 1000,
    "currency": "TWD",
    "reason": "顧客申請退款"
  }
  ```
- **Response**：
  - **2xx（成功）**：回傳 JSON（`settled_at` 須為 ISO-8601 UTC 時間）
    ```json
    {
      "provider_tx_id": "psp_tx_001",
      "settled_at": "2026-12-19T10:00:00Z"
    }
    ```
  - **429**：Client 視為 `TransientUnavailable`，沿用同一冪等鍵重試。Adapter 僅可在確認沒有受理請求時回傳 429。
  - **408 / 409 / 5xx**：結果未確認，視為 `TimeoutUnknownOutcome`，先查詢退款結果。
  - **其他 4xx**：Client 視為 `PermanentDecline`（永久性拒絕）。

### 端點 2：依冪等鍵查詢（對帳用）`GET {base_url}/v1/refunds/by-idempotency-key/{provider_idempotency_key}`
當 `POST /v1/refunds` 發生 `TimeoutUnknownOutcome` 時，[`RefundExecutionService::reconcile_refund`](../crates/infrastructure/src/refund_execution.rs) 會呼叫此端點確認金流端真實狀態：
- **Response**：
  - **404 Not Found**：結果仍未確認。可能是查詢尚未同步或路徑設定錯誤，系統保留額度並重試對帳。
  - **2xx（JSON）**：依 `status` 欄位（不分大小寫）回傳對應結構：
    - 已成功：`{ "status": "SUCCEEDED", "provider_tx_id": "psp_tx_001", "amount_minor": 1000 }`
    - 已失敗：`{ "status": "FAILED", "reason": "餘額不足或銀行拒絕" }`
    - 尚在處理或查詢資料未同步：`{ "status": "PENDING" }`，保留額度並重試對帳。
    - 已確定未受理：`{ "status": "NOT_FOUND" }`。只有在確認原請求未受理、也不會稍後執行時才能回傳；系統可能沿用原鍵重試，或據此解除人工結案限制。若 PSP 只能回傳未確認的 404，Adapter 必須保留不確定性。
  - **429 / 5xx**：視為 `TransientUnavailable`。
  - **其他非 2xx / 404 狀態**：視為 `PermanentDecline`。

---

## 5. 對接真實第三方金流（PSP）的方式

由於各家第三方 PSP（如 Stripe、綠界、藍新、LINE Pay 等）的路徑、簽章與欄位格式不同，實務上有兩種做法：

1. **外部實作 Proxy / Adapter 服務（不需修改本專案程式碼）**：
   架設輕量中介服務實作上述 `/v1/refunds` 與 `/v1/refunds/by-idempotency-key/{provider_idempotency_key}` 契約，內部再轉呼叫目標 PSP API，並將 `PAYMENT_GATEWAY_BASE_URL` 指向該中介服務。
2. **在本專案內新增專屬實作**：
   在 `crates/infrastructure/src/` 新增實作 `PaymentGateway` trait 的 struct，並擴充 [`PaymentGatewayKind`](../crates/infrastructure/src/config/types.rs) 與 [`build_payment_gateway`](../crates/infrastructure/src/payment_gateway.rs)。

### Sandbox 上線驗收

- **受理後掉回應**：模擬 PSP 已受理，但 POST 逾時或回 5xx。對帳先回 `PENDING` 或 HTTP 404，再回成功。期間需保留原金額且不得重送 POST；最終只記帳、退款各一次。
- **確定未受理**：對帳回明確 `NOT_FOUND` 後，使用同一冪等鍵重試，確認最後只退款一次。
- **冪等鍵保存期**：以實際 PSP 確認保存期涵蓋自動重試、人工對帳及還原後的處理窗口。鍵過期或狀態不可查時，由財務比對 PSP 記錄後處理。
