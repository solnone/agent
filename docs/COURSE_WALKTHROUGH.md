# 課程實戰總覽：AI Agent 如何真正上線 — 從一則 LINE 退款訊息說起

本文件對應 60 分鐘課程議程，說明如何透過 **Rust**（`rig-core 0.47` + `temporalio-sdk 1.4` + `axum 0.8` + `sea-orm 2.0` + PostgreSQL 16 + Tokio）實作一個具備生產級安全性、冪等性與人工把關（HITL）機制的 LINE 退款系統。

---

## 系統全貌與四大角色分工

```mermaid
flowchart LR
    Cust["LINE 用戶"] -->|"1. Webhook (HMAC-SHA256)"| API["Role 3: Business API (Axum + SeaORM)"]
    API -->|"2. signal_with_start_workflow"| WF["Role 2: Temporal RefundWorkflow"]
    WF -->|"3. analyze_customer_message"| LLM["Role 1: Rig RefundAgent (唯讀工具)"]
    LLM -.->|"lookup_order / check_refund_policy (禁止寫帳)"| API
    WF -->|"4. evaluate_eligibility_and_prepare_case"| API
    WF -->|"5. High-Risk Pause + SLA Timer"| HITL["Role 4: Human Reviewer (/ops & Approval API)"]
    HITL -->|"6. Temporal #[update] submit_human_decision"| WF
    WF -->|"7. Two-Phase Refund & Reconcile-Before-Retry"| PGW["Payment Gateway"]
```

| 角色 | 對應 Crate / 檔案 | 核心權責 | 嚴格邊界（做不到／不能做的事） |
| :--- | :--- | :--- | :--- |
| **1. LLM Agent** | [crates/agent](file:///d:/sol/zeamtechz/agent/crates/agent/src/service.rs) | 理解客戶意圖、多輪補問缺件、呼叫唯讀工具查詢訂單與規則 | **嚴禁**呼叫任何寫入型工具（撥款、改單、核准）；強制鎖定當前客戶 `customer_line_id` 防 IDOR |
| **2. Workflow Engine** | [crates/workflows](file:///d:/sol/zeamtechz/agent/crates/workflows/src/refund_workflow.rs), [crates/worker](file:///d:/sol/zeamtechz/agent/crates/worker/src/main.rs) | 管理長生命週期進度、Signal/Update 停等人工審核、SLA 計時升級、重試與先對帳後重試 | Workflow 內保持**完全決定性**（無隨機 UUID／系統時間），所有 I/O 皆透過 Activities |
| **3. Business API** | [crates/domain](file:///d:/sol/zeamtechz/agent/crates/domain/src/policy.rs), [crates/infrastructure](file:///d:/sol/zeamtechz/agent/crates/infrastructure/src/), [crates/api](file:///d:/sol/zeamtechz/agent/crates/api/src/lib.rs) | LINE HMAC 驗簽與去重、決定性資格與送審門檻、JWT/RBAC、Maker-Checker、多層冪等鎖與 Hash-Chain 稽核 | 不依賴 LLM 判斷資格或授權；永遠先建 `Pending` 帳務紀錄再打外部金流 |
| **4. Human Reviewer** | [approvals.rs](file:///d:/sol/zeamtechz/agent/crates/api/src/handlers/approvals.rs), [manual_review.rs](file:///d:/sol/zeamtechz/agent/crates/api/src/handlers/manual_review.rs), [users.rs](file:///d:/sol/zeamtechz/agent/crates/api/src/handlers/users.rs), [ops.rs](file:///d:/sol/zeamtechz/agent/crates/api/src/handlers/ops.rs) | 確認「已出貨／高額／異常頻次」案件原因與影響，執行核准、拒絕或要求補件；財務／管理員處置 `FAILED_MANUAL_REVIEW` 異常案件；`ADMIN` 管理內部帳號 | 不可核准或人工結案自己發起的案件（Maker-Checker）；先送達 Temporal Update 再落庫避免 Split-Brain；禁止停用／降級最後一位活躍 `ADMIN` |

---

## 60 分鐘課程對應地圖

### 00–05｜開場案例：一則 LINE 訊息牽動哪些流程？
- 用戶傳來：「不好意思，這筆訂單還能退款嗎？」（出貨到一半，`ORD-2026-001` 狀態為 `Shipping`，金額 `3,500 TWD`）。
- 入口驗證在 [webhooks.rs](file:///d:/sol/zeamtechz/agent/crates/api/src/handlers/webhooks.rs)：
  1. 以 `subtle` 常數時間驗證 `X-Line-Signature`（HMAC-SHA256）。
  2. 以 `webhookEventId` 進入 `PgIdempotencyStore`（PostgreSQL `INSERT ... ON CONFLICT DO NOTHING` + `SELECT ... FOR UPDATE`），確保 LINE 平台重送不重複觸發工作流。
  3. 透過 `WorkflowDispatcher::dispatch_line_message` 原子呼叫 Temporal `signal_with_start_workflow`，統一歸戶至決定性 ID `refund-{customer_line_id}-active`。

### 05–15｜LLM 意圖判讀、補問與工具呼叫
- 對應實作：[agent/src/service.rs](file:///d:/sol/zeamtechz/agent/crates/agent/src/service.rs)、[tools.rs](file:///d:/sol/zeamtechz/agent/crates/agent/src/tools.rs)、[guardrails.rs](file:///d:/sol/zeamtechz/agent/crates/agent/src/guardrails.rs)。
- `LookupOrderTool` 與 `CheckRefundPolicyTool` 皆標記 `read_only_hint = true`、`destructive_hint = false`，且 `customer_line_id` 由系統端鎖定，模型與客戶端均無法傳入其他人的帳號（防 IDOR）。
- 當客戶詢問「查詢現有訂單」或未提供 `order_no` 時，Role 1 會先呼叫 `lookup_order(order_no: None)`（嚴格限定該 `customer_line_id`），並以繁體中文列出其訂單編號、金額（含幣別小數格式）與狀態供挑選。
- 若缺少 `order_no` 或 `reason`，輸出 `RefundIntentDecision::NeedClarification`，Workflow 回覆 LINE 並透過 `ctx.wait_condition` racing `clarification_timeout_secs` Durable Timer 等待下一則 `#[signal] customer_message`。
- 若觸發 Prompt Injection 偵測，強制阻斷並寫入 `LLM_PROMPT_INJECTION_DETECTED` 稽核紀錄。

### 15–27｜Workflow Engine 狀態、停等與重試
- 對應實作：[refund_workflow.rs](file:///d:/sol/zeamtechz/agent/crates/workflows/src/refund_workflow.rs)、[activities/evaluation.rs](file:///d:/sol/zeamtechz/agent/crates/workflows/src/activities/evaluation.rs)。
- `RefundWorkflow` 使用決定性 `ctx.run_id()` 推導 `deterministic_case_no`，搭配 `RefundCaseRepository` 確保同一 Run 的 Activity 重試不重複建立案件或重複建立 `ApprovalTask`；同時透過 Migration [m20261215_000002](file:///d:/sol/zeamtechz/agent/crates/migration/src/m20261215_000002_relax_refund_case_workflow_id_unique.rs) 允許同一位客戶在結案後開立下一筆退款案件。
- Workflow `#[signal]` 內以決定性 `BTreeSet<String>` 對 `event_id` 去重，保護重送訊號不重複計算對話輪次。

### 27–37｜Business API 資格、權限與避免重複退款
- 對應實作：[domain/src/policy.rs](file:///d:/sol/zeamtechz/agent/crates/domain/src/policy.rs)、[idempotency.rs](file:///d:/sol/zeamtechz/agent/crates/infrastructure/src/idempotency.rs)、[handlers/refunds.rs](file:///d:/sol/zeamtechz/agent/crates/api/src/handlers/refunds.rs)。
- **決定性規則門檻（預設）**：
  - 退款期限：`14` 天內。
  - 一般專員覆核（`RefundReviewer`）：金額 $\ge$ `3,000`（分／最小貨幣單位）、或訂單處於 `Shipping` / `Shipped`、或 30 天內退貨達 `3` 次。
  - 財務核准（`FinanceApprover`）：金額 $\ge$ `20,000`。
  - 低風險（如 `ORD-2026-002`：`Paid`、`1,200`）自動核准。
- **三層冪等防護**：
  1. HTTP Ingress：`Idempotency-Key` + 規範化 Request Hash 比對（不同 Payload 回傳 `409 Conflict`）。
  2. 交易帳本：`refund_transactions.provider_idempotency_key`（`wf-refund-{case_id}` / `refund-case-{case_id}`）唯一約束，執行前先建 `Pending` 紀錄。
  3. 訂單行鎖：PostgreSQL `SELECT ... FOR UPDATE`（`apply_refund_locked`）確保 `refunded_minor` 不超過訂單金額。

### 37–45｜人工審核：送審門檻與決策紀錄
- 對應實作：[handlers/approvals.rs](file:///d:/sol/zeamtechz/agent/crates/api/src/handlers/approvals.rs)、[handlers/ops.rs](file:///d:/sol/zeamtechz/agent/crates/api/src/handlers/ops.rs)、[audit.rs](file:///d:/sol/zeamtechz/agent/crates/infrastructure/src/audit.rs)。
- `/ops` 另提供受 RBAC 保護的 **Orders Management（訂單查詢與建立）** 面板：具備訂單讀取權限的角色可依 `customer_line_id` 查詢訂單；`ADMIN` / `AUDITOR` / `FINANCE_APPROVER` 可從稽核紀錄（`LINE_MESSAGE_RECEIVED` / `LINE_USER_FOLLOWED`）自動收錄並帶入最近互動的 LINE `userId`；`ADMIN` / `SERVICE_ACCOUNT` 可透過 `POST /api/v1/orders` 建立測試訂單。
- `/ops` 亦整合 **Cases & Manual Review（案件查詢與異常人工處理）** 與 `ADMIN` 專屬 **User Management（帳號管理）** 面板，分別對應 `GET /api/v1/cases`、`GET /api/v1/cases/{case_id}/transactions`、`POST /api/v1/cases/{case_id}/manual-resolution` 與 `GET/POST/PATCH /api/v1/users`；生產環境初始 `ADMIN` 可透過 `refund-api bootstrap-admin` 建立。
- 支援三種人工決策：
  - `APPROVE`：喚醒 Temporal Workflow 進入撥款執行。
  - `REJECT`：結束 Workflow 並通知用戶。
  - `REQUEST_INFO`：清空本輪 `approval_task_id` 與 `sla_escalated`，退回 `WaitingCustomerInfo` 等待用戶補件後重跑審核。
- 若超過 `approval_sla_secs` 未決策，SLA Durable Timer 觸發 `escalate_approval_task`，同步將 `ApprovalTask` 標記為 `Escalated`、將 `RefundCase` 轉為 `EscalatedApproval` 並寫入 `APPROVAL_SLA_ESCALATED`。
- 所有敏感欄位經過 `redact_pii` 遮罩後寫入 `audit_logs`（PostgreSQL Trigger 禁止 `UPDATE`/`DELETE`，且以 `pg_advisory_xact_lock` 串行維護 SHA-256 Hash-Chain）。

### 45–55｜案例走讀：退款逾時，怎麼確認結果？

```mermaid
sequenceDiagram
    participant WF as Temporal RefundWorkflow
    participant Act as RefundActivities
    participant DB as Ledger DB (refund_transactions)
    participant PGW as Payment Gateway

    WF->>Act: execute_refund_payment(key="wf-refund-{case_id}")
    Act->>DB: 建立 Pending tx
    Act->>PGW: POST /refund (key="wf-refund-{case_id}")
    PGW-->>Act: 逾時未回應 (TimeoutAfterCommit / TimeoutBeforeCommit)
    Act->>DB: 更新 tx = UnknownTimeout, Case = Reconciling
    Act-->>WF: 回傳 TimeoutUnknown (不直接拋 Retry Error!)
    WF->>WF: Durable Timer 等待 reconcile_backoff_secs
    WF->>Act: reconcile_refund_payment(tx_id)
    Act->>PGW: GET /refunds?idempotency_key=wf-refund-{case_id}
    alt Gateway 回報 FoundSucceeded (已扣款成功)
        Act->>DB: tx = Succeeded, 扣減 Order 餘額, Case = Refunded
        Act-->>WF: ConfirmedSucceeded (不重試 -> 零重複退款!)
    else Gateway 回報 NotFound (請求未到達)
        Act->>DB: tx = Pending (attempt_count + 1), Case = RefundExecuting
        Act-->>WF: NotFoundSafeToRetry -> 以原 key 安全重試
    end
```

- 對比「盲目重試」：若 `TimeoutAfterCommit` 發生後直接換新 Key 重試，將造成**退兩次**；本系統透過兩階段帳本與 `Reconcile-Before-Retry` 狀態機，保證無論面臨 `503`、`TimeoutBeforeCommit` 或 `TimeoutAfterCommit`，最終 `committed_refund_count` 嚴格等於 `1`。

### 55–60｜Q&A 與套用指南（從哪裡接續？）

| 失敗階段 | 系統當下狀態 | 自動或人工接續點 |
| :--- | :--- | :--- |
| LINE Webhook 傳送重複或中途斷線 | `idempotency_keys` 鎖定 `webhookEventId` | 成功即重播；若 Worker 啟動失敗則 `release` 讓 LINE 重試 |
| LLM 服務短暫 503／逾時 | Temporal Workflow 保留先前 `history` 狀態 | Temporal 依 `RetryPolicy` 自動重試 `analyze_customer_message` |
| 客戶遲未補件 / 審核員逾時未簽 | Durable Timer 持續存於 Temporal | 補件逾時結案 `Expired`；審核逾時觸發 `EscalatedApproval` 並持續等待 |
| 金流撥款逾時（結果未知） | `refund_transactions` 為 `UnknownTimeout` | 強制執行 `reconcile_refund_payment` 查明後才決定結案或沿用原 Key 重試 |
| 金流拒退／對帳次數耗盡／升級審核逾時 | `RefundCase` 標記為 `FailedManualReview` | 財務或管理員於 `/ops` 或 `POST /api/v1/cases/{case_id}/manual-resolution` 檢視交易紀錄後，執行 `MARK_REFUNDED`（原子扣帳）或 `CLOSE_REJECTED`（不扣帳），寫入稽核鏈並 best-effort 推播 LINE |

---

## 本地啟動與驗證指令（macOS / Linux / Windows）

```bash
# 1. 複製環境變數範本（若尚未建立 .env；Windows PowerShell 亦可用 Copy-Item .env.example .env）
cp .env.example .env

# 2. 啟動 PostgreSQL 16 與 Temporal Server
docker compose up -d --wait

# 3. 靜態檢查與單元 / 混沌 / 合約測試
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# 4. 執行即時 Docker 容器 E2E 測試 (Temporal 5 情境 + PostgreSQL 整合)
cargo test -p workflows -- --ignored --nocapture
cargo test -p infrastructure --test postgres_integration -- --ignored --nocapture

# 5. 啟動服務進行現場展示 (需兩個終端)
# macOS / Linux (bash/zsh):
TEMPORAL_ENABLED=true cargo run -p api
# Windows PowerShell:
# $env:TEMPORAL_ENABLED="true"; cargo run -p api
# 第二個終端啟動 Worker:
cargo run -p worker

# 6. 執行端對端 API 演示腳本 (瀏覽 http://localhost:3000/ops 與 http://localhost:8080)
# 跨平台 (Windows / macOS / Linux；Windows 亦可用 python 或 py):
python3 scripts/demo_e2e.py --approve-pending-task
```
