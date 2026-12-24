# Production 部署指南（Docker Compose）

本文件說明如何使用獨立的 [docker-compose.prod.yml](file:///d:/sol/zeamtechz/agent/docker-compose.prod.yml) 與 [.env.prod.example](file:///d:/sol/zeamtechz/agent/.env.prod.example) 部署硬化後的生產環境。

> [!IMPORTANT]
> 本棧完全獨立於本地開發用 `docker-compose.yml`；`APP_ENV=production` 會強制拒絕預設金鑰、`mock` LLM / 金流、開發用模擬器與缺失的 `LINE_CHANNEL_ACCESS_TOKEN` / `METRICS_BEARER_TOKEN`。

---

## 架構與網路隔離

```mermaid
flowchart LR
    Internet["LINE / 使用者 HTTPS"] --> Proxy["Nginx / TLS Reverse Proxy"]
    Proxy -->|"127.0.0.1:3000 (edge-net)"| API["api (refund-api)"]
    API -->|"internal-net (internal: true)"| PG["postgres (Business Ledger)"]
    API -->|"internal-net"| Temporal["temporal (auto-setup)"]
    Worker["worker (refund-worker)"] -->|"internal-net"| PG
    Worker -->|"internal-net"| Temporal
    Temporal -->|"internal-net"| TPG["temporal-postgres (Isolated DB)"]
    Admin["維運人員 (SSH Tunnel)"] -.->|"--profile ops, 127.0.0.1:8080"| TUI["temporal-ui"]
    TUI -.->|"internal-net"| Temporal
```

| 元件 | 網路 | 對外埠口 | 持久化 Volume / 掛載 | 硬化設計重點 |
| :--- | :--- | :--- | :--- | :--- |
| `postgres` | `internal-net` | 無 | `postgres_data:/var/lib/postgresql` | 業務帳本與稽核鏈獨立資料庫；`no-new-privileges` |
| `temporal-postgres` | `internal-net` | 無 | `temporal_postgres_data:/var/lib/postgresql` | 與業務資料庫實體隔離 |
| `temporal` | `internal-net` | 無 | `./deploy/temporal/dynamicconfig:ro` | `temporalio/auto-setup`，啟用 Workflow Update |
| `api` | `internal-net`, `edge-net` | `127.0.0.1:3000:3000` | `attachments_data:/var/lib/refund-agent/attachments` | `read_only: true`、`cap_drop: [ALL]`、`/readyz` 健康檢查 |
| `worker` | `internal-net`, `edge-net` | 無（內部 `9091`） | `attachments_data:/var/lib/refund-agent/attachments` | 無 `container_name` 可水平擴展；`/readyz` 健康檢查 |
| `temporal-ui` | `internal-net`, `edge-net` | `127.0.0.1:8080:8080` | 無 | `profiles: ["ops"]` 預設不啟動，需透過 SSH Tunnel 存取 |

---

## 快速部署步驟

### 1. 產生 `.env.prod` 與隨機金鑰

使用 [init_prod_env.py](file:///d:/sol/zeamtechz/agent/scripts/init_prod_env.py)（僅需 Python 3 標準函式庫）從 [.env.prod.example](file:///d:/sol/zeamtechz/agent/.env.prod.example) 自動生成高強度 URL-safe Hex 金鑰：

```bash
# 預設使用 S3 相容物件儲存（多主機 HA 推薦）
python3 scripts/init_prod_env.py

# 單機部署或已掛載共享 HA NAS/NFS 時，可一鍵切為 local volume 模式
python3 scripts/init_prod_env.py --storage local
```

腳本會自動填入 `POSTGRES_PASSWORD`、`TEMPORAL_POSTGRES_PASSWORD`、`JWT_SECRET`、`AUDIT_HMAC_KEY`、`METRICS_BEARER_TOKEN`，並在 POSIX 系統自動將檔案權限設為 `0600`。

### 2. 填寫外部服務憑證

編輯 `.env.prod`（此檔案已被 `.gitignore` 忽略，**嚴禁提交至 Git**），補齊以下欄位：

- **LINE Messaging API**：`LINE_CHANNEL_SECRET`、`LINE_CHANNEL_ACCESS_TOKEN`
- **LLM Provider**：設定 `LLM_PROVIDER`（`openai` / `gemini` / `sidrune`）與對應 `*_API_KEY`；可視流量與模型延遲調整選用的 `LLM_CALL_TIMEOUT_SECS`（預設 `45`）、`LLM_MAX_TOKENS`、`LLM_MAX_HISTORY_TURNS`、`LLM_MAX_TURN_CHARS`，以及備援 `LLM_FALLBACK_PROVIDER`（設定時須一併填入備援 API Key）
- **Payment Gateway**：`PAYMENT_GATEWAY_BASE_URL`（須為 `https://`）、`PAYMENT_GATEWAY_API_KEY`
- **附件儲存**：
  - 多主機高可用推薦預設的 `ATTACHMENT_STORAGE_PROVIDER=s3`，並填入 `ATTACHMENT_S3_ENDPOINT`、`ATTACHMENT_S3_BUCKET`、`ATTACHMENT_S3_ACCESS_KEY_ID`、`ATTACHMENT_S3_SECRET_ACCESS_KEY`
  - 單機部署或共享 HA NAS/NFS 可使用 `python3 scripts/init_prod_env.py --storage local`（或手動改為 `ATTACHMENT_STORAGE_PROVIDER=local`，沿用共享 `attachments_data` volume 並做好定期備份）
- **反向代理與跨域**：若部署於非本機 Nginx / LB 後方，調整 `TRUSTED_PROXY_CIDRS` 與 `CORS_ALLOWED_ORIGINS`

> [!TIP]
> 若使用外部託管資料庫（RDS / Cloud SQL），可取消註解並填入 `DATABASE_URL` 以覆寫 Compose 預設的 `postgres:5432` 連線字串。

### 3. 驗證 Compose 設定與 LLM 模型可用性

```bash
docker compose -f docker-compose.prod.yml --env-file .env.prod config

# 上線前檢查 .env.prod 設定的主／備援 LLM 模型是否仍在對應 provider 可用清單內
python3 scripts/list_llm_models.py --prod --check
```

若必填環境變數缺失，Compose 會立即报错中止，防止誤以範本啟動。

### 4. 建置映像並啟動服務

```bash
docker compose -f docker-compose.prod.yml --env-file .env.prod up -d --build --wait
```

確認服務狀態與健康檢查：

```bash
docker compose -f docker-compose.prod.yml --env-file .env.prod ps
curl -fsS http://127.0.0.1:3000/readyz
```

### 5. 設定 TLS 反向代理

參考 [refund-api.conf.example](file:///d:/sol/zeamtechz/agent/deploy/nginx/refund-api.conf.example) 設定 Nginx TLS 終端：

- 強制 HTTP → HTTPS 並啟用 HSTS。
- 設定 `proxy_read_timeout` / `proxy_send_timeout` 為 `35s`（略大於 `refund-api` 的 30s 逾時）。
- 阻斷外部存取 `/metrics`（或僅放行內網監控 CIDR），並建議將 `/ops` 限制於 VPN／管理員 CIDR。

---

## 維運與安全操作

### 安全開啟 Temporal Web UI

`temporal-ui` 預設不會啟動，僅綁定 `127.0.0.1:8080`：

```bash
docker compose -f docker-compose.prod.yml --env-file .env.prod --profile ops up -d temporal-ui
```

從本機透過 SSH Tunnel 安全檢視：

```bash
ssh -L 8080:127.0.0.1:8080 <user>@<prod-host>
```

### 水平擴展 Worker

`worker` 未固定 `container_name`，可直接擴展副本數：

```bash
docker compose -f docker-compose.prod.yml --env-file .env.prod up -d --scale worker=3
```

多主機部署時務必設定 `ATTACHMENT_STORAGE_PROVIDER=s3`，避免附件儲存在單機 volume 導致其他節點無法讀取。

### LLM 逾時監控與告警

`refund-worker` 於 `/metrics`（預設容器內 `0.0.0.0:9091`，須搭配 `METRICS_BEARER_TOKEN`）暴露 `llm_calls_total`、`llm_provider_calls_total`、`llm_call_duration_seconds`、`llm_slow_calls_total`、`llm_provider_failover_total`、`llm_provider_circuit_opened_total`、`llm_provider_circuit_bypass_total` 與 `llm_workflow_fallback_total`。

可直接匯入以下監控與儀表板資產：

- [llm-alerts.yml.example](../deploy/prometheus/llm-alerts.yml.example)：LLM 逾時、錯誤率、Token 消耗、Failover 與 Fallback 告警。
- [ops-alerts.yml.example](../deploy/prometheus/ops-alerts.yml.example)：金流逾時／錯誤率、Notification Outbox `DEAD_LETTER`、HTTP 5xx／延遲、HITL SLA 升級、`FAILED_MANUAL_REVIEW` 積壓、Webhook 濫用與定期稽核鏈巡檢告警。
- [llm-cost-rules.yml.example](../deploy/prometheus/llm-cost-rules.yml.example)：LLM Token 費用估算 Recording Rules 與異常花費告警（請依各 Provider 最新官方牌價更新單價）。
- [refund-agent-overview.json](../deploy/grafana/refund-agent-overview.json)：可直接匯入 Grafana 的整合維運與費用儀表板。

`refund-worker` 預設會啟用背景 `AuditChainMonitor`（可由 `AUDIT_MONITOR_ENABLED` / `AUDIT_MONITOR_INTERVAL_SECS` / `AUDIT_MONITOR_MAX_ENTRIES_PER_TICK` 調整），定期增量驗證稽核鏈並更新 `audit_chain_verify_status`、`audit_chain_last_verified_id` 與 `refund_cases_manual_review_backlog`。

如需跨服務分散式追蹤，可設定 `OTEL_EXPORTER_OTLP_ENDPOINT`（OTLP/HTTP，如 `http://otel-collector:4318/v1/traces`）、`OTEL_SERVICE_NAME` 與 `OTEL_TRACE_SAMPLE_RATIO` 啟用 OpenTelemetry 匯出；未設定時維持零額外開銷。逾時排查流程與環境變數詳見 [LLM_PROVIDER_TESTING.md](LLM_PROVIDER_TESTING.md)。

### 初始管理員 / 審核員帳號建立

`APP_ENV=production` 時**不會**執行 `seed_demo_data`，啟動後 `users` 資料表為空。請使用內建的 `refund-api bootstrap-admin` 子命令建立首位 `ADMIN`（支援冪等執行，且會自動套用環境設定中的 `AUDIT_CHAIN_SHARDS` 與 `AUDIT_HMAC_KEY` 寫入稽核鏈）：

```bash
# 透過 stdin 傳入密碼（避免密碼留在 shell 歷史或 process argv）
printf '%s\n' '<STRONG_PASSWORD_12_PLUS_CHARS>' | \
  docker compose -f docker-compose.prod.yml --env-file .env.prod exec -T api \
  /usr/local/bin/refund-api bootstrap-admin --email admin@your-domain.com --password-stdin

# 亦可使用 BOOTSTRAP_ADMIN_PASSWORD 環境變數，或加上 --update-existing 重設既有帳號密碼與角色
# docker compose -f docker-compose.prod.yml --env-file .env.prod exec -T \
#   -e BOOTSTRAP_ADMIN_PASSWORD='<STRONG_PASSWORD_12_PLUS_CHARS>' api \
#   /usr/local/bin/refund-api bootstrap-admin --email admin@your-domain.com --update-existing
```

首位 `ADMIN` 建立後，可直接登入 `/ops` 的「帳號管理」區塊，或呼叫 `POST /api/v1/users`、`PATCH /api/v1/users/{user_id}` 建立與管理 `REFUND_REVIEWER`、`FINANCE_APPROVER`、`AUDITOR`、`CUSTOMER_SUPPORT` 與 `SERVICE_ACCOUNT` 帳號（系統會強制阻擋停用或降級最後一位活躍 `ADMIN`）。

### 異常案件查詢與財務人工結案（`FAILED_MANUAL_REVIEW`）

當案件遭遇金流永久拒絕（`HardDeclined`）、逾時對帳次數耗盡，或升級人工審核（`EscalatedApproval`）逾時時，會進入終止狀態 `FAILED_MANUAL_REVIEW`。財務或管理員可透過 `/ops` 的「案件查詢與異常人工處理」面板（及案件詳情中的「金流交易紀錄」）或以下 API 完成閉環處置：

- `GET /api/v1/cases?status=FAILED_MANUAL_REVIEW`：篩選異常案件（支援 `customer_line_id`、`limit`、`offset`；需 `REFUND_REVIEWER` / `FINANCE_APPROVER` / `AUDITOR` / `ADMIN`）。
- `GET /api/v1/cases/{case_id}/transactions`：檢視該案件所有金流交易嘗試、冪等鍵、失敗原因與對帳時間。
- `POST /api/v1/cases/{case_id}/manual-resolution`（需 `FINANCE_APPROVER` / `ADMIN` 角色、Maker-Checker 檢核與 `Idempotency-Key` Header）：
  - `MARK_REFUNDED`：線下完成退款後結案，必填 `manual_reference`（匯款／憑證編號），於單一 DB 交易內原子扣減訂單可退餘額並寫入稽核鏈。
  - `CLOSE_REJECTED`：人工覆核後駁回結案，必填 `note`（駁回原因），不扣減訂單可退餘額。
  - 預設在結案交易內一併寫入通知 Outbox，再嘗試立即推播 LINE（可設 `notify_customer: false` 關閉）。結算成功與通知送達是不同狀態：`PENDING` 等候重送、`SENT` 已送出、`DEAD_LETTER` 需人工檢查。可查詢 `GET /api/v1/notifications?status=DEAD_LETTER`，修正原因後呼叫 `POST /api/v1/notifications/{notification_id}/retry`。

> [!NOTE]
> 人工結案前，案件內不得存在任何非 `FAILED` 金流交易（`PENDING`、`UNKNOWN_TIMEOUT`、`SUCCEEDED`），否則端點回傳 `409 Conflict`。可由 `SERVICE_ACCOUNT`／`ADMIN` 呼叫 `POST /api/v1/internal/refunds/{tx_id}/reconcile`：金流確認已成功時，系統原子結算為 `REFUNDED`；確認失敗或確定原請求未受理時，轉為 `FAILED`。若結果未明，系統繼續保留額度。`MARK_REFUNDED` 也會檢查同一訂單其他案件已保留的額度。

### 退款額度保留與金流契約升級

1. 暫停舊版 API、Worker 的退款執行，完成在途交易對帳，再套用 migration 並一起升級 API 與 Worker，避免舊版還能送出未保留額度的退款。
2. 現有 `PENDING`、`UNKNOWN_TIMEOUT` 交易直接以關聯訂單計入保留額度；部署前調查未綁定訂單或可能超額的在途交易，並與金流紀錄核對。
3. 若金流 Adapter 原本以 HTTP 404 表示確定未受理，升級為明確回傳 `200 {"status":"NOT_FOUND"}`，並完成[金流 Sandbox 驗收](PAYMENT_GATEWAY.md#sandbox-上線驗收)。

### 資料庫備份與還原

先在隔離的環境演練。記錄可接受的資料損失（RPO）與恢復時間（RTO）；保留業務 DB、Temporal DB（含 visibility DB）和附件儲存的備份時間與版本。分開執行 `pg_dump` 不會得到跨系統一致的快照。

```bash
# 備份業務帳本資料庫
docker compose -f docker-compose.prod.yml --env-file .env.prod exec -T postgres \
  sh -c 'pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Fc' > backup_refund_$(date +%F).dump

# 備份 Temporal 資料庫
docker compose -f docker-compose.prod.yml --env-file .env.prod exec -T temporal-postgres \
  sh -c 'pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Fc' > backup_temporal_$(date +%F).dump

# 還原業務帳本資料庫（請先停止 api / worker）
docker compose -f docker-compose.prod.yml --env-file .env.prod exec -T postgres \
  sh -c 'pg_restore -U "$POSTGRES_USER" -d "$POSTGRES_DB" --clean --if-exists' < backup_refund_YYYY-MM-DD.dump
```

正式還原時，先停止 API、Worker 與入站流量，再還原兩套 DB 和附件。重新啟動可執行退款的 Worker 前：

1. 比對備份時間點之後 PSP 已受理的退款，以及本地 `PENDING`／`UNKNOWN_TIMEOUT` 交易，處理任何 PSP 與帳本差異。
2. 驗證業務稽核鏈、等待審核或補件的 Temporal 案件，以及附件是否可讀。
3. 確認舊案件可在新版 Worker 繼續後，才恢復自動退款與 LINE 流量。CI 的 Temporal E2E 會 replay 實際測試伺服器產生的補件、待審核與金流對帳歷史；跨版本部署時也應保留上一版的測試歷史供重播。

### 零停機 JWT 金鑰輪替

1. 將舊金鑰移至 `JWT_PREVIOUS_SECRETS`（例如 `JWT_PREVIOUS_SECRETS=v1=<old-secret>`）。
2. 更新 `JWT_KEY_ID=v2` 並填入新的 `JWT_SECRET=<new-secret>`（至少 32 bytes）。
3. 重新部署 `api` 與 `worker`：
   ```bash
   docker compose -f docker-compose.prod.yml --env-file .env.prod up -d --no-deps api worker
   ```
4. 待所有舊 JWT 自然過期後，再自 `JWT_PREVIOUS_SECRETS` 移除 `v1`。

### 檢視結構化 JSON 日誌

```bash
docker compose -f docker-compose.prod.yml --env-file .env.prod logs -f --tail 100 api worker
```

### 最小權限資料庫遷移（選用）

若希望 `api` 與 `worker` 執行期僅使用 DML 權限（不含 DDL），可先以具備 DDL 權限的帳號執行一次性遷移，再將執行期環境變數設為 `RUN_MIGRATIONS_ON_STARTUP=false`：

```bash
# 以具備 DDL 權限的 DATABASE_URL 執行一次性 migration（內含 PostgreSQL advisory lock）
DATABASE_URL="postgres://migrator:<password>@postgres:5432/refund_agent" \
  docker compose -f docker-compose.prod.yml --env-file .env.prod run --rm --no-deps api /usr/local/bin/refund-api migrate
```

此外，生產環境 `NOTIFICATION_OUTBOX_API_RELAY_ENABLED` 預設為 `false`，由 `refund-worker` 專責輪詢 `notification_outbox` 與更新 `notification_outbox_queue_depth` 指標，避免多程序重複輪詢與指標重複加總。
