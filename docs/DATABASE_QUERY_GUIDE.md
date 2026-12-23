# 資料庫連線與查詢指南

本文件說明如何連線與查詢本專案在本地開發（[docker-compose.yml](../docker-compose.yml)）與生產環境（[docker-compose.prod.yml](../docker-compose.prod.yml)）中使用的資料庫。

---

## 1. 資料庫架構總覽

| 環境 | 服務名稱 | 資料庫引擎 | 用途 | 預設存取方式 |
| :--- | :--- | :--- | :--- | :--- |
| **本地開發** | `postgres`（`refund-postgres`） | PostgreSQL 19 (`postgres:19-alpine`) | 業務資料（訂單、退款案件、審核、金流、稽核鏈等） | `localhost:5432` 或 `docker exec` |
| **本地開發** | `temporal`（`refund-temporal`） | SQLite（`/home/temporal/temporal.db`） | Temporal dev server 本地狀態與 Visibility | `docker cp` 或掛載 `temporal_data` volume |
| **生產環境** | `postgres` | PostgreSQL 19 | 業務資料 | 僅限 `internal-net`，透過 `docker compose exec` |
| **生產環境** | `temporal-postgres` | PostgreSQL 19 | Temporal 持久化與 Visibility（`temporal` / `temporal_visibility`） | 僅限 `internal-net`，透過 `docker compose exec` |

---

## 2. PostgreSQL 業務資料庫（`postgres` 服務）

### 2.1 預設連線資訊（本地開發）

以下為 [docker-compose.yml](../docker-compose.yml) 的預設值；若 `.env` 有覆寫對應變數，請以 `.env` 為準：

| 參數 | 環境變數 | 預設值 |
| :--- | :--- | :--- |
| Host | — | `localhost` |
| Port | `POSTGRES_PORT` | `5432` |
| Database | `POSTGRES_DB` | `refund_agent` |
| User | `POSTGRES_USER` | `refund_agent` |
| Password | `POSTGRES_PASSWORD` | `refund_agent_dev` |

**連線字串（URI）：**

```text
postgresql://refund_agent:refund_agent_dev@localhost:5432/refund_agent
```

### 2.2 連線方式

#### 方式一：直接使用容器內建 `psql`（最快速、免安裝本機工具）

自動讀取容器內的環境變數，即使 `.env` 有自訂帳密也能直接連上：

```bash
docker exec -it refund-postgres sh -c 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB"'
```

#### 方式二：GUI 工具（日常開發與資料檢視最推薦）

推薦工具：
- **TablePlus**（macOS 原生、輕量快速）
- **DBeaver**（跨平台、免費開源）
- **DataGrip**（JetBrains 生態）
- **VS Code / IDE 擴充套件**（如 PostgreSQL / Database Client）

直接貼上上方 Connection URI 或依表格填入 Host / Port / Database / User / Password 即可連線。

#### 方式三：本機進階 CLI（`psql` / `pgcli`）

若本機已安裝 `psql` 或 `pgcli`（支援語法高亮與自動補全）：

```bash
psql "postgresql://refund_agent:refund_agent_dev@localhost:5432/refund_agent"

# 或使用 pgcli
pgcli "postgresql://refund_agent:refund_agent_dev@localhost:5432/refund_agent"
```

### 2.3 `psql` 常用操作指令

```sql
\dt                 -- 列出所有資料表
\dt+                -- 列出資料表與容量、備註說明
\d+ refund_cases    -- 查看欄位定義、索引、外鍵與欄位備註（COMMENT）
\x                  -- 切換展開顯示模式（欄位多時較易閱讀）
\q                  -- 離開 psql
```

> 本專案已在 Migration 中為核心資料表與欄位加上 PostgreSQL `COMMENT`，使用 `\dt+` 與 `\d+ <table_name>` 可直接檢視欄位用途。

### 2.4 核心資料表速查

| 資料表 | 說明 |
| :--- | :--- |
| `users` | 內部使用者帳號、角色（`ADMIN`、`FINANCE_APPROVER`、`REFUND_REVIEWER` 等）與啟用狀態 |
| `orders` | 顧客訂單、金額（`amount_minor`）、已退款累計金額（`refunded_minor`）與出貨時間 |
| `refund_cases` | 退款案件主表、狀態、風險等級、關聯 `workflow_id` 與樂觀鎖 `version` |
| `approval_tasks` | 人工審核任務、所需角色、審核決定、備註與 SLA 期限 |
| `refund_transactions` | 金流退款交易紀錄、冪等鍵（`provider_idempotency_key`）、重試次數與對帳時間 |
| `case_attachments` | 案件附件中繼資料與儲存位置 |
| `idempotency_keys` | HTTP / Webhook 冪等快取與過期時間 |
| `audit_logs` | 不可竄改的 Hash-Chained 稽核軌跡（`prev_hash` / `entry_hash`） |
| `revoked_tokens` | 已撤銷的 JWT Token 清單 |

### 2.5 常用除錯 SQL 範例

```sql
-- 1. 查詢最近 20 筆退款案件與對應訂單
SELECT
    c.case_no,
    o.order_no,
    c.customer_line_id,
    c.requested_minor,
    c.currency,
    c.risk_level,
    c.status,
    c.workflow_id,
    c.created_at
FROM refund_cases c
LEFT JOIN orders o ON o.id = c.order_id
ORDER BY c.created_at DESC
LIMIT 20;

-- 2. 查詢待處理的人工審核任務
SELECT
    t.id,
    c.case_no,
    t.required_role,
    t.status,
    t.sla_due_at,
    t.created_at
FROM approval_tasks t
JOIN refund_cases c ON c.id = t.case_id
WHERE t.status IN ('PENDING', 'ESCALATED', 'INFO_REQUESTED')
ORDER BY t.sla_due_at ASC;

-- 3. 查詢金流退款交易與異常案件
SELECT
    c.case_no,
    tx.provider_idempotency_key,
    tx.amount_minor,
    tx.status,
    tx.provider_tx_id,
    tx.attempt_count,
    tx.failure_reason,
    tx.last_reconciled_at
FROM refund_transactions tx
JOIN refund_cases c ON c.id = tx.case_id
ORDER BY tx.updated_at DESC
LIMIT 20;

-- 4. 查詢特定案件的稽核軌跡（依 id 遞增檢視事件順序）
SELECT
    id,
    actor_type,
    actor_id,
    action,
    left(entry_hash, 12) AS hash_prefix,
    created_at
FROM audit_logs
WHERE entity_id = '<填入 case_id>'
ORDER BY id ASC;
```

---

## 3. Temporal 本地 SQLite 資料庫（`temporal` 服務）

在本地開發環境中，[docker-compose.yml](../docker-compose.yml) 透過 `--db-filename /home/temporal/temporal.db` 將 Temporal dev server 的資料保存在 Docker named volume `temporal_data` 中。

由於 `temporalio/temporal` 是精簡映像檔（通常未內建 `sqlite3` CLI），建議透過以下兩種方式查詢：

### 3.1 方式一：複製到本機查詢（最安全，不影響運行中的容器）

macOS 與多數 Linux 發行版已內建 `sqlite3`，也可直接用 TablePlus / DBeaver / DataGrip 開啟複製出來的檔案：

```bash
# 複製主檔與 WAL 相關檔案（確保讀到最新尚未 checkpoint 的資料）
docker cp refund-temporal:/home/temporal/temporal.db /tmp/temporal.db
docker cp refund-temporal:/home/temporal/temporal.db-wal /tmp/temporal.db-wal 2>/dev/null || true
docker cp refund-temporal:/home/temporal/temporal.db-shm /tmp/temporal.db-shm 2>/dev/null || true

# 使用本機 sqlite3 開啟查詢
sqlite3 /tmp/temporal.db
```

### 3.2 方式二：掛載 `temporal_data` volume 用臨時容器查詢

先確認實際的 Docker volume 名稱（Compose 預設會加上專案目錄前綴，例如 `refund-agent_temporal_data`）：

```bash
docker volume ls | grep temporal_data
```

再使用臨時 SQLite 容器掛載查詢：

```bash
docker run --rm -it \
  -v refund-agent_temporal_data:/data \
  keinos/sqlite3 sqlite3 /data/temporal.db
```

### 3.3 `sqlite3` 常用查詢範例

```sql
.tables                          -- 列出所有資料表
.schema executions_visibility    -- 查看資料表結構
.headers on
.mode column

-- 查詢最近的 workflow 執行紀錄
SELECT workflow_id, workflow_type_name, status, start_time
FROM executions_visibility
LIMIT 20;
```

### 3.4 建議優先使用 Temporal 內建檢視工具

Temporal 在 SQLite 中多數核心欄位（如 Event History、Activity Payload）以 Protobuf binary 格式儲存，直接用 SQL 較難閱讀細節。若要檢視 workflow 狀態、輸入輸出或事件歷史，建議優先使用：

- **Temporal Web UI**：瀏覽器開啟 `http://localhost:8080`
- **Temporal CLI**：
  ```bash
  docker exec -it refund-temporal temporal workflow list
  docker exec -it refund-temporal temporal workflow show --workflow-id <WORKFLOW_ID>
  ```

---

## 4. 生產環境查詢注意事項（`docker-compose.prod.yml`）

生產環境的 `postgres` 與 `temporal-postgres` 僅掛載在內部網路 `internal-net`，**不會對外暴露 5432 埠號**。

1. **連線業務資料庫**：
   ```bash
   docker compose -f docker-compose.prod.yml --env-file .env.prod exec postgres \
     sh -c 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB"'
   ```
2. **連線 Temporal 資料庫**：
   ```bash
   docker compose -f docker-compose.prod.yml --env-file .env.prod exec temporal-postgres \
     sh -c 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB"'
   ```
3. **維運安全守則**：
   - 線上排查問題請以 **唯讀查詢（`SELECT`）** 為主，必要時可在 session 開頭執行 `SET default_transaction_read_only = on;`。
   - **切勿手動 `UPDATE` 或 `DELETE` `audit_logs`**，否則會破壞 Hash-Chain 完整性並導致稽核驗證失敗。
   - 異常案件結案請透過 `/ops` 或 `/api/v1/cases/{case_id}/manual-resolution` API 執行，以確保交易原子性、冪等鎖與稽核紀錄一致；若案件內仍有 `PENDING`、`UNKNOWN_TIMEOUT` 或 `SUCCEEDED` 交易，須先呼叫 `POST /api/v1/internal/refunds/{tx_id}/reconcile` 完成對帳，系統才會允許人工結案（未對帳時回傳 `409 Conflict`）。
