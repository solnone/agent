# 待審核案件與退款流程測試文件

本文件說明如何在本地端完整測試 AI Agent 退款系統的端對端流程，涵蓋：環境啟動、觸發人工審核（HITL）條件、三種審核決策分支（`APPROVE` / `REJECT` / `REQUEST_INFO`）、自動化腳本驗證、結果檢查（訂單／稽核鏈／Temporal），以及常見問題排查。

---

## 1. 前置條件與服務啟動

完整走完「待審核案件」流程**必須開啟 Temporal** 並同時啟動 `api` 與 `worker`；若 `TEMPORAL_ENABLED=false`，API 只會記錄訊息，不會建立案件或待審核任務。

### 1.1 準備 `.env` 與啟動基礎設施

**macOS / Linux (`bash` / `zsh`)**
```bash
cp .env.example .env
docker compose up -d --wait
```

**Windows PowerShell**
```powershell
Copy-Item .env.example .env
docker compose up -d --wait
```

> 啟動後可開啟 Temporal Web UI：`http://localhost:8080`。

確認 `.env` 中以下設定：

| 環境變數 | 建議測試值 | 說明 |
| :--- | :--- | :--- |
| `TEMPORAL_ENABLED` | `true` | 必開，否則不會啟動 `RefundWorkflow` |
| `ENABLE_OPS_DASHBOARD` | `true` | 啟用 `/ops` 審核控制台 |
| `ENABLE_LINE_SIMULATOR` | `true` | 啟用本地 LINE 模擬器（不需 ngrok / LINE OA） |
| `LLM_PROVIDER` | `mock`（最穩定） | 若使用 `sidrune` / `openai` / `gemini`，請先確認回應時間低於 20 秒（見第 7 節） |
| `PAYMENT_GATEWAY_PROVIDER` | `mock` | 開發測試用模擬金流 |

### 1.2 啟動 API 與 Worker（兩個終端，跨平台）

確認 `.env` 已設定 `TEMPORAL_ENABLED=true` 後（啟動時會自動透過 `dotenvy::dotenv()` 載入），兩個終端直接執行：

```bash
# 終端 1：啟動 Business API (http://localhost:3000)
cargo run -p api

# 終端 2：啟動 Temporal Worker
cargo run -p worker
```

> 若 `.env` 仍是預設的 `TEMPORAL_ENABLED=false` 且想臨時覆寫不改檔，終端 1 可改用：
> - macOS / Linux：`TEMPORAL_ENABLED=true cargo run -p api`
> - Windows PowerShell：`$env:TEMPORAL_ENABLED="true"; cargo run -p api`

### 1.3 健康檢查

```bash
# macOS / Linux (curl)
curl -sS http://localhost:3000/healthz
curl -sS http://localhost:3000/readyz
```

```powershell
# Windows PowerShell
Invoke-RestMethod http://localhost:3000/healthz
Invoke-RestMethod http://localhost:3000/readyz
```

---

## 2. 測試帳號與示範訂單

系統啟動時會由 [`crates/infrastructure/src/seed.rs`](../crates/infrastructure/src/seed.rs) 自動建立以下資料（冪等）：

### 2.1 內建測試帳號

| Email | 密碼 | 角色 (`role`) | 可執行操作 |
| :--- | :--- | :--- | :--- |
| `reviewer@example.com` | `Reviewer123!` | `REFUND_REVIEWER` | 查詢／審核專員層級待審核案件 |
| `finance@example.com` | `Finance123!` | `FINANCE_APPROVER` | 查詢／審核專員與財務層級案件、執行 `FAILED_MANUAL_REVIEW` 人工結案、檢視金流交易紀錄、讀取與驗證 Audit Log |
| `admin@example.com` | `Admin123!` | `ADMIN` | 全部權限（含建立測試訂單、`/api/v1/users` 帳號管理、審核任意案件、`FAILED_MANUAL_REVIEW` 人工結案、驗證 Audit Log） |
| `auditor@example.com` | `Auditor123!` | `AUDITOR` | 唯讀檢視待審核清單與驗證 Audit Log（**無法**送出決策） |

### 2.2 內建示範訂單（歸屬 `U-DEMO-CUSTOMER`）

依據 [`crates/domain/src/policy.rs`](../crates/domain/src/policy.rs) 的預設送審門檻：
- **退款期限**：建立後 `14` 天內。
- **專員審核 (`REFUND_REVIEWER`)**：金額 `≥ TWD 3,000`（或 `USD 100.00`）、訂單狀態為 `SHIPPING` / `SHIPPED`、或顧客近期退款達 `3` 次。
- **財務核准 (`FINANCE_APPROVER`)**：金額 `≥ TWD 20,000`（或 `USD 600.00`）。

| 訂單編號 | 狀態 | 金額 | 預期結果 |
| :--- | :--- | :--- | :--- |
| `ORD-2026-001` | `SHIPPING` | TWD 3,500 | 進入 **待審核**（`REFUND_REVIEWER`） |
| `ORD-2026-002` | `PAID` | TWD 1,200 | **低風險自動退款**（不會進待審核） |
| `ORD-2026-003` | `DELIVERED` | TWD 25,000 | 進入 **待審核**（`FINANCE_APPROVER`） |

> [!TIP]
> 若要使用**真實 LINE 帳號**測試（非 `U-DEMO-CUSTOMER`），由於 `lookup_order` 依 `customer_line_id` 隔離（防 IDOR），請先至 `/ops` 以 `ADMIN` 登入 → 在「訂單查詢與建立」選取你的 LINE `userId` → 使用 **專員審核** 或 **財務核准** 範本建立測試訂單。

---

## 3. 流程測試案例（透過 `/ops` 手動驗證）

開啟 `http://localhost:3000/ops`。

### 案例 A：專員審核 — 核准退款（`APPROVE`）

1. **發送退款訊息**：在 **Local LINE Simulator** 確認 `LINE User ID` 為 `U-DEMO-CUSTOMER`，輸入並送出：
   ```text
   訂單編號 ORD-2026-001，已經出貨但想取消退款
   ```
   > 若使用 `LLM_PROVIDER=mock`，訊息必須同時包含訂單編號（`ORD-...`）與原因關鍵字（如 `出貨`、`取消`、`瑕疵`、`損壞`、`買錯`、`重複`），否則會先停在 `WAITING_CUSTOMER_INFO` 補問原因。
2. **（選填）上傳佐證圖片**：選擇 JPEG / PNG / WebP（≤ 5 MB），點擊「模擬上傳佐證圖片」。
3. **登入審核**：使用 `reviewer@example.com` / `Reviewer123!` 登入取得 JWT。
4. **檢視待審核案件**：點擊「重新整理」，應看到 `ORD-2026-001`（`REFUND_REVIEWER` / `PENDING` / `HIGH`）。點擊「檢視詳情」確認案件資訊與佐證圖片可正常預覽。
5. **執行核准**：點擊「核准」，輸入備註（可留空）並送出。
6. **預期結果**：
   - API 回傳 `status: "APPROVED"`。
   - 重新整理後該任務自待審核清單移除。
   - Temporal Workflow 進入 `REFUND_EXECUTING` → 結案為 **`REFUNDED`**。
   - 在「訂單查詢與建立」查詢 `U-DEMO-CUSTOMER`，`ORD-2026-001` 狀態變為 `REFUNDED` 且可退餘額歸零。

### 案例 B：財務核准 — 權限攔截與拒絕（`REJECT`）

1. 在模擬器送出：
   ```text
   訂單編號 ORD-2026-003，收到商品有瑕疵要退款
   ```
2. **RBAC 驗證（選測）**：以 `reviewer@example.com` 登入並嘗試核准或拒絕 `ORD-2026-003`，應被後端回傳 **`403 Forbidden`**（該案需要 `FINANCE_APPROVER`）。
3. 改用 `finance@example.com` / `Finance123!` 登入，點擊「重新整理」。
4. 點擊「拒絕」，輸入備註例如 `超過退貨外觀完整標準`。
5. **預期結果**：
   - 任務狀態變為 `REJECTED`。
   - Workflow 結案為 **`HUMAN_REJECTED`**。
   - `ORD-2026-003` 狀態仍為 `DELIVERED`，可退餘額不變（`25,000`）。

### 案例 C：要求補件 → 顧客補件 → 二次審核（`REQUEST_INFO`）

1. 對任一 `PENDING` 待審核案件（例如先用 `ADMIN` 建立一筆新的 `SHIPPING` 訂單並送出退款申請），點擊「要求補件」，輸入備註例如 `請補充商品外包裝破損照片或說明`。
2. **預期中繼狀態**：
   - 舊審核任務標記為 `INFO_REQUESTED` 並從待審核清單移除。
   - Workflow 退回 **`WAITING_CUSTOMER_INFO`**（最多可退回 5 輪）。
3. **模擬顧客補件**：在模擬器送出補充說明（**不需重填訂單編號**，[`session_router.rs`](../crates/api/src/session_router.rs) 會自動路由回待補件案件）或上傳圖片。
4. 點擊「重新整理」，應出現一筆**新的 `PENDING` 審核任務**，再執行最終「核准」或「拒絕」。

### 案例 D：低風險自動退款（不進入待審核）

1. 在模擬器送出：
   ```text
   訂單編號 ORD-2026-002，買錯規格想取消退款
   ```
2. **預期結果**：
   - **不會**出現在「待審核案件」清單。
   - Workflow 直接由 `EVALUATING_ELIGIBILITY` → `REFUND_EXECUTING` → **`REFUNDED`**。
   - `ORD-2026-002` 狀態自動更新為 `REFUNDED`。

### 案例 E：異常案件檢視與財務人工結案（`FAILED_MANUAL_REVIEW`）

1. 以 `finance@example.com` / `Finance123!`（或 `admin@example.com` / `Admin123!`）登入 `/ops`。
2. 在「**案件查詢與異常人工處理**」區塊確認篩選器為 `FAILED_MANUAL_REVIEW`，點擊「**重新整理案件**」。
3. 點擊任一異常案件的「**檢視詳情**」，在案件詳情卡片下方的「**金流交易紀錄**」確認 `Idempotency Key`、狀態、嘗試次數與失敗原因。
4. 依實際線下處理結果執行人工結案（或呼叫 `POST /api/v1/cases/{case_id}/manual-resolution` 搭配 `Idempotency-Key`）：
   - **人工標記已退（`MARK_REFUNDED`）**：點擊「人工標記已退」並輸入必填的線下退款／匯款憑證編號（`manual_reference`）與選填備註 → 案件轉為 `REFUNDED`，訂單可退餘額原子扣減一次，並 best-effort 推播 LINE 通知顧客（若該案仍有 `PENDING`／`UNKNOWN_TIMEOUT` 交易或已有 `SUCCEEDED` 交易，需先呼叫 `POST /api/v1/internal/refunds/{tx_id}/reconcile` 完成對帳，否則回傳 `409 Conflict`；對帳確認成功會直接原子結算為 `REFUNDED`）。
   - **駁回結案（`CLOSE_REJECTED`）**：點擊「駁回結案」並輸入必填駁回原因（`note`）→ 案件轉為 `HUMAN_REJECTED`，訂單可退餘額維持不變（同樣要求案件內所有金流交易皆為 `FAILED`，未確認的交易須先對帳）。
5. 點擊「**驗證 Audit Hash-Chain**」，確認 `MANUAL_REVIEW_CASE_RESOLVED` 稽核紀錄已寫入且 `valid: true`。

### 案例 F：管理員帳號管理與 `bootstrap-admin` CLI

1. 以 `admin@example.com` / `Admin123!` 登入 `/ops`，在「**帳號管理 (User Management · ADMIN)**」區塊測試：
   - 新增一組 `REFUND_REVIEWER` 帳號（密碼至少 12 字元）。
   - 變更該帳號角色或點擊「停用」→ 既有 JWT 會立即失效（角色不符回 `401`、停用回 `403`）。
   - 嘗試停用或降級目前登入的 `ADMIN` 帳號 → 後端會回傳 `409 Conflict` 防止自鎖（Repository 層亦保護最後一位活躍 `ADMIN`）。
2. 本地檢視 CLI 參數說明：
   ```bash
   cargo run -p api -- bootstrap-admin --help
   ```
   （支援 `--email`、`--role`、`--password-stdin`、`--password-env <VAR>`、`--update-existing`；禁止使用明文 `--password` 參數。）

---

## 4. 自動化腳本測試

### 4.1 端對端演示腳本

在 `api` 與 `worker` 啟動後，可直接執行 [`scripts/demo_e2e.py`](../scripts/demo_e2e.py)（僅需 Python 3 標準函式庫，Windows 亦可用 `python` 或 `py`）驗證健康檢查、事件去重、資格評估、Workflow 狀態、人工核准與 Audit Hash-Chain：

```bash
# 僅檢查與建立待審核案件
python3 scripts/demo_e2e.py

# 同時自動核准第一筆待審核任務並驗證冪等重播
python3 scripts/demo_e2e.py --approve-pending-task
```

### 4.2 Cargo 測試套件（跨平台）

```bash
# 單元、合約與混沌壓測（不需外部容器）
cargo test --workspace

# Live LLM Provider 連線與 Tool Calling 煙霧測試
cargo test -p agent --test agent_tests live_llm_provider_connectivity_smoke_test -- --ignored --nocapture

# 即時 Docker 驗證（Temporal E2E 與 PostgreSQL 整合測試）
cargo test -p workflows -- --ignored --nocapture
cargo test -p infrastructure --test postgres_integration -- --ignored --nocapture
```

---

## 5. 流程完成後的驗證檢查

### 5.1 驗證 Audit Hash-Chain

在 `/ops` 以 `ADMIN`、`FINANCE_APPROVER` 或 `AUDITOR` 登入（`REFUND_REVIEWER` 呼叫會回傳 `403`），點擊「**驗證 Audit Hash-Chain**」，確認回應包含：

```json
{
  "valid": true
}
```

### 5.2 檢查 Temporal Workflow 狀態（跨平台）

- **Web UI**：開啟 `http://localhost:8080`，查看 `refund-U-DEMO-CUSTOMER-...` 的事件軌跡與最終狀態（`Completed`）。
- **CLI**：
  ```bash
  docker exec refund-temporal temporal workflow list
  docker exec refund-temporal temporal workflow describe -w refund-U-DEMO-CUSTOMER-ORD-2026-001
  ```

### 5.3 檢查 PostgreSQL 資料表（跨平台）

```bash
docker exec refund-postgres psql -U refund_agent -d refund_agent -c "SELECT order_no, status, amount_minor, refunded_minor FROM orders ORDER BY order_no;"
docker exec refund-postgres psql -U refund_agent -d refund_agent -c "SELECT case_no, workflow_id, status, risk_level FROM refund_cases ORDER BY created_at DESC LIMIT 10;"
docker exec refund-postgres psql -U refund_agent -d refund_agent -c "SELECT id, case_id, required_role, status, decision FROM approval_tasks ORDER BY created_at DESC LIMIT 10;"
```

---

## 6. 重新測試（重置示範資料，跨平台）

> [!WARNING]
> 若要清除所有測試案件並回到初始示範訂單，僅需在**開發環境**執行。

```bash
# 方案一：不刪 DB，直接用 /ops 以 ADMIN 建立新的測試訂單（推薦，保留 Audit Log 歷史）
# 點擊「專員審核」或「財務核准」範本後按「建立訂單」，即可測試新的一輪流程。

# 方案二：完全重建開發環境 PostgreSQL 資料
docker compose down -v
docker compose up -d --wait
# 重新啟動 api（啟動時會自動執行 migration 與 seed）與 worker
```

### 6.1 重置被整合測試汙染的 Audit Hash-Chain（`AUDIT_TAMPER_DETECTED`）

若曾在同一個本地開發資料庫執行過 `cargo test -p infrastructure --test postgres_integration -- --ignored`，整合測試會寫入使用測試用 HMAC 金鑰簽章的 `HMAC_AUDIT_TEST`（或分片測試 `SHARDED_AUDIT_TEST`）紀錄；當 `refund-api` 以 `.env` 中不同的 `AUDIT_HMAC_KEY`（預設為空，使用無金鑰 SHA-256）呼叫 `GET /api/v1/audit-logs/verify` 時，會回報 `HTTP 500` 與 `AUDIT_TAMPER_DETECTED`。

由於 `audit_logs` 為雜湊鏈（後續紀錄的 `prev_hash` 會依賴前筆 `entry_hash`），無法只刪除單筆紀錄，請於**開發環境**擇一重置：

- **方法 A：只清空 `audit_logs` 資料表（保留其他開發資料，最快）**
  ```bash
  docker exec refund-postgres psql -U refund_agent -d refund_agent -c "TRUNCATE TABLE audit_logs RESTART IDENTITY;"
  ```
  執行後即可直接重跑 `python3 scripts/demo_e2e.py --approve-pending-task`。

- **方法 B：完整重置本地開發資料庫與 Temporal（最乾淨）**
  ```bash
  docker compose down -v
  docker compose up -d --wait
  # 重新啟動 cargo run -p api（會自動執行 migration 與 seed）與 worker，再重跑：
  python3 scripts/demo_e2e.py --approve-pending-task
  ```

> [!TIP]
> **預防方式**：執行 `postgres_integration` 整合測試時，建議指向獨立的測試資料庫，避免測試紀錄混入開發資料庫的 Audit Hash-Chain。

---

## 7. 常見問題排查

| 現象 | 可能原因 | 解決方式 |
| :--- | :--- | :--- |
| 送出訊息後，待審核清單一直是空的 | `TEMPORAL_ENABLED=false` 或 `worker` 未啟動 | 確認 API 以 `TEMPORAL_ENABLED=true` 啟動，且終端 2 的 `worker` 正在執行 |
| Temporal Workflow 狀態為 `FAILED`，原因含 `timed out after 20s` | 外部 LLM（如 `sidrune`）單次呼叫超過 [`LLM_CALL_TIMEOUT_SECS = 20`](../crates/agent/src/service.rs) | 改 `.env` 的 `LLM_PROVIDER=mock` 或切換較快的模型（可用 `python3 scripts/list_llm_models.py` 查詢，Windows 亦可用 `python` / `py`），改完後重啟 `worker` |
| 送出訊息後 `refund_cases` 仍是空的（無錯誤） | 使用 `mock` LLM 但訊息缺少訂單編號或原因關鍵字，停在 `WAITING_CUSTOMER_INFO` | 再送一則含原因關鍵字（如 `瑕疵`、`取消`、`損壞`、`買錯`）的訊息，或用 Temporal CLI 查詢目前 phase |
| 點擊「核准／拒絕」回傳 `403 Forbidden` | 登入帳號角色不足（例如用 `REFUND_REVIEWER` 審 `FINANCE_APPROVER` 案件，或用 `AUDITOR`） | 改用對應角色帳號登入（如 `finance@example.com` 或 `admin@example.com`） |
| 點擊「驗證 Audit Hash-Chain」回傳 `403` | `REFUND_REVIEWER` 無權讀取稽核紀錄 | 改用 `auditor@example.com`、`finance@example.com` 或 `admin@example.com` |
| 呼叫 `GET /api/v1/audit-logs/verify` 回傳 `500`（`AUDIT_TAMPER_DETECTED`） | 整合測試（如 `HMAC_AUDIT_TEST`）曾寫入同一個開發資料庫，導致 `AUDIT_HMAC_KEY` 不一致 | 依 [6.1 節](#61-重置被整合測試汙染的-audit-hash-chainaudit_tamper_detected) 執行方法 A（清空 `audit_logs`）或方法 B（重置容器 volume） |
| 訂單已被核准成 `REFUNDED`，再送退款訊息無待審核 | 同一筆訂單可退餘額已為 0，會被資格規則自動拒絕（`AUTO_REJECTED`） | 用 `ADMIN` 在 `/ops` 建立新測試訂單後重測 |
