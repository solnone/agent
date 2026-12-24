# Production-Grade AI Agent Refund System (LINE 退款流程實戰)

以 **Rust** 實作「AI Agent 如何真正上線：從一則 LINE 退款訊息說起」的完整可上線系統，嚴格落實 **LLM、Workflow Engine、Business API、Human Reviewer** 四大角色權責分明，並內建認證授權（AuthN/AuthZ）、不可竄改稽核軌跡（Hash-Chained Audit Log）、多層冪等性防護（Idempotency）與逾時對帳機制（Reconcile-Before-Retry）。

- 完整課程對應文件：[docs/COURSE_WALKTHROUGH.md](docs/COURSE_WALKTHROUGH.md)
- LINE Messaging API 設定指南：[docs/LINE_MESSAGING_API_SETUP.md](docs/LINE_MESSAGING_API_SETUP.md)
- LLM Provider 連線測試指南：[docs/LLM_PROVIDER_TESTING.md](docs/LLM_PROVIDER_TESTING.md)
- OpenCode 連線 Sidrune AI 設定指南：[docs/OPENCODE_SIDRUNE_SETUP.md](docs/OPENCODE_SIDRUNE_SETUP.md)（設定範本：[docs/opencode.jsonc](docs/opencode.jsonc)）
- LLM Token 與費用記錄評估文件：[docs/LLM_TOKEN_COST_EVALUATION.md](docs/LLM_TOKEN_COST_EVALUATION.md)
- 待審核案件與退款流程測試文件：[docs/WORKFLOW_TESTING.md](docs/WORKFLOW_TESTING.md)
- Payment Gateway 架構與整合指南：[docs/PAYMENT_GATEWAY.md](docs/PAYMENT_GATEWAY.md)
- Production Docker Compose 部署指南：[docs/PRODUCTION_DEPLOYMENT.md](docs/PRODUCTION_DEPLOYMENT.md)
- 資料庫連線與查詢指南：[docs/DATABASE_QUERY_GUIDE.md](docs/DATABASE_QUERY_GUIDE.md)
- 端對端演示腳本（跨平台 Windows / macOS / Linux）：[scripts/demo_e2e.py](scripts/demo_e2e.py)
- LLM Provider 模型列表查詢腳本（跨平台 Windows / macOS / Linux）：[scripts/list_llm_models.py](scripts/list_llm_models.py)

## 四大角色與 Workspace 結構

| 角色 | Workspace Crate | 核心技術 | 職責邊界 |
| :--- | :--- | :--- | :--- |
| **1. LLM Agent** | `crates/agent` | `rig-core 0.47` | 意圖判讀、缺件補問、唯讀工具呼叫（嚴禁直接寫帳） |
| **2. Workflow Engine** | `crates/workflows`, `crates/worker` | `temporalio-sdk 1.4` | 持久化狀態機、Signal/Update 停等人工審核、Timer 升級、重試與對帳 |
| **3. Business API** | `crates/api`, `crates/domain`, `crates/infrastructure`, `crates/migration` | `axum 0.8`, `sea-orm 2.0`, PostgreSQL | LINE 驗簽、資格規則與送審門檻、JWT + RBAC、多層冪等鎖、Hash-Chain 稽核 |
| **4. Human Reviewer** | `crates/api` (`/api/v1/approvals`, `/api/v1/cases`, `/api/v1/users` & `/ops`) | Axum + JWT + RBAC | 高風險案件審核（Approve / Reject / Request Info）、`FAILED_MANUAL_REVIEW` 財務人工結案、`ADMIN` 帳號管理與 Maker-Checker 紀錄 |

## 系統環境需求

支援作業系統：**Linux**、**macOS**、**Windows 10/11**（建議搭配 WSL 2 執行 Docker）。

### 必備工具

| 工具 | 建議版本 | 用途 | 驗證指令 |
| :--- | :--- | :--- | :--- |
| **Git** | 最新穩定版 | 取得程式碼與版本控制 | `git --version` |
| **Rust Toolchain**（含 `rustup`、`cargo`） | **1.97+**（Edition 2024 / Resolver 3） | 建置與執行 API / Worker 與 Workspace 測試 | `rustc --version`、`cargo --version` |
| **Rust 開發元件** | `rustfmt`、`clippy` | 程式碼格式化與靜態檢查（CI 必驗） | `rustup component add rustfmt clippy` |
| **Docker**（含 BuildKit） | 最新穩定版 | 建置多階段容器映像（`docker/dockerfile:1`）與執行相依服務 | `docker --version` |
| **Docker Compose** | **v2+**（`docker compose`） | 啟動本地開發與生產環境堆疊 | `docker compose version` |
| **Python** | **3.9+**（僅需標準函式庫，免裝 `pip` 套件） | 執行跨平台輔助腳本（`demo_e2e.py`、`list_llm_models.py`、`init_prod_env.py`） | `python3 --version`（Windows 亦可用 `python` 或 `py`） |

### 原生編譯相依套件（本機直接執行 `cargo build` / `cargo test` 時）

- **Debian / Ubuntu**：`pkg-config`、`libssl-dev`（與 [Dockerfile](Dockerfile) 一致）
  ```bash
  sudo apt-get update && sudo apt-get install -y pkg-config libssl-dev
  ```
- **Windows**：Visual Studio Build Tools（勾選 **Desktop development with C++** / MSVC 工具鏈）
- **macOS**：Xcode Command Line Tools（`xcode-select --install`）與 `pkg-config` / OpenSSL

> 若僅透過 Docker 建置與部署，容器內已自動處理編譯相依套件與 `cargo-chef` 快取。

### 容器基礎服務（由 Docker Compose 自動拉取）

| 環境 | 服務映像 | 說明 |
| :--- | :--- | :--- |
| **本地開發**（`docker-compose.yml`） | `postgres:19-alpine` | 業務資料庫 |
| **本地開發**（`docker-compose.yml`） | `temporalio/temporal:1.11.0` | 本地 Temporal 開發伺服器（含內建 Web UI） |
| **生產環境**（`docker-compose.prod.yml`） | `postgres:19-alpine` | 業務資料庫與獨立的 `temporal-postgres` |
| **生產環境**（`docker-compose.prod.yml`） | `temporalio/auto-setup:1.29.7` | 持久化 Temporal Server |
| **生產環境**（選用 `--profile ops`） | `temporalio/ui:2.38.0` | Temporal Web UI（僅綁定 loopback，建議透過 SSH Tunnel 存取） |

### 選用工具與外部服務

- **本地 Webhook 轉發工具**（接收真實 LINE Messaging API Webhook 時）：`ngrok` 或 `cloudflared`（Cloudflare Tunnel）
- **安全與授權稽核工具**（對齊 CI）：`cargo-audit`、`cargo-deny`
- **健康檢查 / API 測試**：`curl`
- **生產環境反向代理**：Nginx（含 TLS 憑證，範例見 [deploy/nginx/refund-api.conf.example](deploy/nginx/refund-api.conf.example)）
- **外部服務憑證**（生產環境必填，開發環境可使用內建 `mock` 模式）：LINE Messaging API、LLM Provider（OpenAI / Gemini / Sidrune）、Payment Gateway（`https://`）、S3 相容物件儲存（多主機 HA 推薦；單機或共享 NAS 可改用 `local` volume 模式）

### 預設連接埠

| 埠號 | 服務 | 適用環境 |
| :--- | :--- | :--- |
| `3000` | Business API (`refund-api`) | 開發 / 生產（生產預設綁定 `127.0.0.1`） |
| `5432` | PostgreSQL | 開發（生產不對外暴露） |
| `7233` | Temporal gRPC Frontend | 開發（生產不對外暴露） |
| `8080` | Temporal Web UI | 開發 / 生產 `--profile ops`（綁定 `127.0.0.1`） |
| `9091` | Worker Metrics / Readiness (`refund-worker`) | 生產內部網路 |

### 硬體資源建議

- **本地開發**：建議 **4 Core CPU / 8 GB+ RAM / 15 GB+ 可用磁碟空間**（供 Rust 編譯、Cargo 快取與 Docker 容器使用）。
- **生產環境**（依 [docker-compose.prod.yml](docker-compose.prod.yml) 預設上限估算）：`postgres`（1 vCPU / 1 GB）、`temporal-postgres`（1 vCPU / 1 GB）、`temporal`（1 vCPU / 1 GB）、`api`（1 vCPU / 512 MB）、`worker`（1 vCPU / 512 MB），合計約 **4 GB RAM**（建議主機至少 **8 GB RAM** 以上，視 Worker 擴展副本數調整）。

## 本地快速檢查與啟動

```bash
# 1. 複製環境變數範本（Windows PowerShell 亦可用 Copy-Item .env.example .env）
cp .env.example .env

# 2. 啟動 PostgreSQL (docker-compose.yml 使用 postgres:19-alpine) 與 Temporal Server (Web UI: http://localhost:8080)
docker compose up -d --wait

# 3. 程式碼格式、靜態分析與工作區測試（含混沌壓測）
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# 4. 即時 Docker 驗證（Temporal E2E 與 PostgreSQL 整合測試）
cargo test -p workflows -- --ignored --nocapture
# 將 DATABASE_URL 指向全新的測試資料庫；稽核測試會寫入不同模式的測試鏈。
cargo test -p infrastructure --test postgres_integration -- --ignored --nocapture

# 5. Criterion 熱路徑微基準測試
cargo bench -p infrastructure --bench critical_paths -- --quick

# 6. 建置生產用多階段容器映像（內含 refund-api 與 refund-worker）
docker build -t refund-agent:latest .

# 啟動 API（加入 docker-compose.yml 固定的 refund-agent-net 網路，覆寫 .env 內的 localhost）
# 若同時開啟 TEMPORAL_ENABLED=true，請一併加上 -e TEMPORAL_TARGET_URL=http://temporal:7233
docker run --rm -p 3000:3000 \
  --network refund-agent-net \
  --env-file .env \
  -e DATABASE_URL=postgres://refund_agent:refund_agent_dev@postgres:5432/refund_agent \
  refund-agent:latest

# 啟動 Worker（需同時連線 PostgreSQL 與 Temporal）
docker run --rm \
  --network refund-agent-net \
  --env-file .env \
  -e DATABASE_URL=postgres://refund_agent:refund_agent_dev@postgres:5432/refund_agent \
  -e TEMPORAL_TARGET_URL=http://temporal:7233 \
  refund-agent:latest /usr/local/bin/refund-worker

# （僅限 Linux 本機快捷寫法：使用 --network host 可直接沿用 .env 內的 localhost）
# docker run --rm --network host --env-file .env refund-agent:latest
# docker run --rm --network host --env-file .env refund-agent:latest /usr/local/bin/refund-worker
```

### 本地接收 LINE Webhook（ngrok / Cloudflare Tunnel）

本地開發若要接收真實 LINE Messaging API 的 Webhook，需先啟動 API，再以 ngrok 或 Cloudflare Tunnel 將 `http://localhost:3000` 轉發為公開 HTTPS：

```bash
# 方式一：ngrok（首次使用需先執行 ngrok config add-authtoken <token>）
ngrok http 3000 --url https://<你的靜態網域>.ngrok-free.app

# 方式二：Cloudflare Tunnel（免帳號 Quick Tunnel）
cloudflared tunnel --url http://localhost:3000
```

將取得的 HTTPS 網址加上 `/webhooks/line`（例如 `https://xxxx.ngrok-free.app/webhooks/line`）填入 LINE Developers Console 的 **Webhook URL** 並點擊 **Verify**；若 API 直接執行於本機，建議於 `.env` 設定 `TRUSTED_PROXY_CIDRS=127.0.0.1` 以取得真實用戶端 IP。完整步驟、固定網域設定與疑難排解見 [docs/LINE_MESSAGING_API_SETUP.md](docs/LINE_MESSAGING_API_SETUP.md)。

> **真實 LINE 帳號測試提示**：由於 `lookup_order` 工具依 `customer_line_id` 嚴格隔離（防 IDOR），內建示範訂單（`ORD-2026-001`～`003`）僅歸屬於 `U-DEMO-CUSTOMER`。加好友或傳訊後，請至 `/ops` 以 `ADMIN` 登入並於「訂單查詢與建立」面板選取自動收錄的 LINE `userId` 建立測試訂單，再於 LINE 輸入「查詢現有訂單」即可驗證完整流程（詳見 [docs/LINE_MESSAGING_API_SETUP.md](docs/LINE_MESSAGING_API_SETUP.md) 第 6 節）。

### 查詢 LLM Provider 設定與可用模型

使用 [scripts/list_llm_models.py](scripts/list_llm_models.py)（僅需 Python 3 標準函式庫）檢查 `.env` / 環境變數設定並向對應 provider 查詢可用模型列表：

```bash
# 跨平台 (Windows / macOS / Linux；Windows 亦可用 python 或 py)
# 顯示目前設定並查詢啟用中的 LLM_PROVIDER 可用模型
python3 scripts/list_llm_models.py

# 僅顯示本地設定（不發出 API 請求，API key 會自動遮罩）
python3 scripts/list_llm_models.py --config-only

# 查詢所有已設定 API key 的 provider，並依關鍵字過濾模型
python3 scripts/list_llm_models.py --all --filter flash

# 指定單一 provider 並以 JSON 格式輸出
python3 scripts/list_llm_models.py --provider openai --json
```

## 生產環境設定與硬化設計重點

```bash
# 使用獨立的生產環境 Docker Compose 堆疊（詳細說明見 docs/PRODUCTION_DEPLOYMENT.md）
# 預設為 S3 附件儲存；單機或共享 NAS 部署可加 --storage local
python3 scripts/init_prod_env.py
# 編輯 .env.prod 填入 LINE / LLM / 金流 / S3 憑證後驗證與啟動
docker compose -f docker-compose.prod.yml --env-file .env.prod config
docker compose -f docker-compose.prod.yml --env-file .env.prod up -d --build --wait
```

- **退款額度與金流對帳**：API 與 Worker 共用 `RefundExecutionService`。呼叫金流前，以訂單為單位保留額度；`PENDING` 和 `UNKNOWN_TIMEOUT` 持續占用額度，退款成功後在同一筆 DB transaction 轉為已退款。正式啟用 `PAYMENT_GATEWAY_PROVIDER=http` 前，請依[金流 Sandbox 驗收](docs/PAYMENT_GATEWAY.md#sandbox-上線驗收)確認供應商如何回報結果未明與確定未受理。
- **HTTP 與 Auth 防護**：掛載請求逾時（30s）、Gzip 壓縮、Panic 防護、`/api/v1/auth/login` 限流，以及即時查詢使用者啟用狀態與角色的 JWT 驗證。
- **Workflow 與 AI 護欄**：`EscalatedApproval` 設有二次逾時保護、`REQUEST_INFO` 補件同步更新案件欄位、Cursor 分批驗證稽核鏈、`idempotency_keys` 定期過期清理，以及 LLM 呼叫逾時、歷史視窗裁剪與不安全歷史輪次隔離。
- **帳號啟動與生命週期管理**：內建 `refund-api bootstrap-admin` CLI（支援 `--password-stdin` / `BOOTSTRAP_ADMIN_PASSWORD`、`--update-existing`，禁用明文 `--password` 參數）與 `ADMIN` 專屬 `/api/v1/users`（建立／列表／變更角色／停用／重設密碼），並在交易層級防範停用或降級最後一位活躍 `ADMIN`。
- **異常案件人工結案**：`POST /api/v1/cases/{case_id}/manual-resolution` 支援 `MARK_REFUNDED` / `CLOSE_REJECTED`，需 `Idempotency-Key`、`FINANCE_APPROVER` / `ADMIN` 角色與 Maker-Checker 檢核。案件有非 `FAILED` 金流交易時，須先處理對帳。啟用顧客通知時，結案與通知 Outbox 一起提交，LINE 送達狀態獨立追蹤；可用 `GET /api/v1/notifications?status=DEAD_LETTER` 查詢送達失敗，並透過 `POST /api/v1/notifications/{notification_id}/retry` 重送。

## 分階段實作進度

- [x] **Phase 0**: Git / Cargo Workspace / 嚴格 Lints / Docker Compose / CI 地基
- [x] **Phase 1**: Domain 模型、SeaORM Migrations、冪等引擎、Hash-Chain 稽核鏈與 Auth 基礎設施
- [x] **Phase 2**: Axum Business API、LINE HMAC 驗簽、JWT/RBAC、Approval API 與 OpenAPI
- [x] **Phase 3**: `rig-core` Agent、唯讀工具與 Prompt Injection 防護
- [x] **Phase 4**: Temporal `RefundWorkflow` (Signal/Update/Query/Timer) 與 Worker 串接
- [x] **Phase 5**: 逾時對帳與 50-way 併發混沌測試、Criterion 效能基準與端對端課程演示
