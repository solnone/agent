# LLM Provider 連線測試指南

本文件說明如何設定與驗證本專案支援的 LLM Provider（`mock`、`openai`、`gemini`、`sidrune`），包含透過專案整合測試驗證完整 `rig-core` Tool Calling 管線，以及使用跨平台終端指令（`curl` / PowerShell）直接測試 API 端點。

---

## 1. 支援的 Provider 與環境變數

參考 [`.env.example`](../.env.example)、[`crates/infrastructure/src/config/mod.rs`](../crates/infrastructure/src/config/mod.rs) 與 [`crates/agent/src/service.rs`](../crates/agent/src/service.rs)，在專案根目錄的 `.env` 設定 `LLM_PROVIDER` 及對應參數：

| `LLM_PROVIDER` | 必要環境變數 | 模型／端點預設值 | 說明 |
| :--- | :--- | :--- | :--- |
| `mock` | 無 | — | 離線確定性測試用（`MockRefundAgent`），預設值 |
| `openai` | `OPENAI_API_KEY` | `OPENAI_MODEL=gpt-6-luna` | OpenAI 官方 API |
| `gemini` | `GEMINI_API_KEY` | `GEMINI_MODEL=gemini-3.5-flash-lite` | Google Gemini API |
| `sidrune` | `SIDRUNE_API_KEY` | `SIDRUNE_BASE_URL=https://global.sidrune.ai/v1`<br>`SIDRUNE_MODEL=gpt-5.4-mini` | Sidrune AI（OpenAI 相容端點，請依帳號可用模型調整 `SIDRUNE_MODEL`） |

#### 選用逾時、輸出上限、上下文與備援設定

| 環境變數 | 預設值 | 合法範圍 | 說明 |
| :--- | :--- | :--- | :--- |
| `LLM_CALL_TIMEOUT_SECS` | `45` | `5..=300` | 單次 LLM 呼叫／structured finalization 逾時秒數 |
| `LLM_MAX_TOKENS` | 空（provider 預設） | `0` 或 `128..=16384` | 單次輸出 token 上限；避免冗長或思考鏈拖長延遲 |
| `LLM_MAX_HISTORY_TURNS` | `12` | `1..=50` | 帶入 prompt 的歷史對話輪數上限 |
| `LLM_MAX_TURN_CHARS` | `2000` | `200..=10000` | 單輪對話保留字元數上限 |
| `LLM_FALLBACK_PROVIDER` | 空（停用） | `mock` / `openai` / `gemini` / `sidrune` | 主 provider 發生 `AgentError::Provider` 時自動 failover；不得與 `LLM_PROVIDER` 相同，且 `production` 禁止 `mock` 並需設定備援 API Key |

> [!NOTE]
> 當 `APP_ENV=production` 且 `LLM_PROVIDER`（或 `LLM_FALLBACK_PROVIDER`）非 `mock` 時，啟動檢查會強制要求對應的 `*_API_KEY` 不可為空。

---

## 2. 方法一：執行專案整合測試（推薦，含 Tool Calling 驗證）

專案在 [`crates/agent/tests/agent_tests.rs`](../crates/agent/tests/agent_tests.rs) 提供了 `live_llm_provider_connectivity_smoke_test`（預設標記為 `#[ignore]`，不影響一般 `cargo test`）。此測試會讀取 `.env` 中的 `LLM_PROVIDER` 與金鑰，並實際執行一次 `RigRefundAgent::analyze` 流程（含 `lookup_order` 與 `check_refund_policy` 工具呼叫）。

### 執行步驟

1. 在 `.env` 設定目標 Provider 與金鑰，例如：
   ```env
   LLM_PROVIDER=gemini
   GEMINI_API_KEY=你的_Gemini_API_Key
   GEMINI_MODEL=gemini-3.5-flash-lite
   ```
2. 在專案根目錄執行：
   ```bash
   cargo test -p agent --test agent_tests live_llm_provider_connectivity_smoke_test -- --ignored --nocapture
   ```

### 預期成功輸出
測試會印出目前的 `LLM_PROVIDER`、工具呼叫紀錄（`lookup_order` / `check_refund_policy`）以及 `ReadyForEvaluation { order_no: "ORD-2026-002", ... }` 決策並通過斷言。

---

## 3. 方法二：直接測試端點與金鑰（跨平台指令）

若整合測試失敗，可先略過 Rust 層直接測試 API Key、模型名稱與網路連通性。以下提供 **macOS / Linux (`curl`)** 與 **Windows PowerShell (`Invoke-RestMethod`)** 兩種方式。

### OpenAI

**macOS / Linux (`curl`)**
```bash
curl -sS -X POST "https://api.openai.com/v1/chat/completions" \
  -H "Authorization: Bearer <YOUR_OPENAI_API_KEY>" \
  -H "Content-Type: application/json" \
  -d '{
    "model": "gpt-6-luna",
    "messages": [{"role": "user", "content": "Reply with OK"}]
  }'
```

**Windows PowerShell**
```powershell
$headers = @{
  "Authorization" = "Bearer <YOUR_OPENAI_API_KEY>"
  "Content-Type"  = "application/json"
}
$body = @{
  model    = "gpt-6-luna"
  messages = @(@{ role = "user"; content = "Reply with OK" })
} | ConvertTo-Json -Depth 5

Invoke-RestMethod -Uri "https://api.openai.com/v1/chat/completions" -Method Post -Headers $headers -Body $body
```

### Google Gemini

**macOS / Linux (`curl`)**
```bash
MODEL="gemini-3.5-flash-lite"
API_KEY="<YOUR_GEMINI_API_KEY>"
curl -sS -X POST "https://generativelanguage.googleapis.com/v1beta/models/${MODEL}:generateContent?key=${API_KEY}" \
  -H "Content-Type: application/json" \
  -d '{
    "contents": [{"parts": [{"text": "Reply with OK"}]}]
  }'
```

**Windows PowerShell**
```powershell
$model = "gemini-3.5-flash-lite"
$apiKey = "<YOUR_GEMINI_API_KEY>"
$body = @{
  contents = @(@{ parts = @(@{ text = "Reply with OK" }) })
} | ConvertTo-Json -Depth 5

Invoke-RestMethod -Uri "https://generativelanguage.googleapis.com/v1beta/models/${model}:generateContent?key=$apiKey" -Method Post -ContentType "application/json" -Body $body
```

### Sidrune AI

1. **查詢目前帳號可用的模型清單**

   **macOS / Linux (`curl`)**
   ```bash
   curl -sS "https://global.sidrune.ai/v1/models" \
     -H "Authorization: Bearer <YOUR_SIDRUNE_API_KEY>"
   ```

   **Windows PowerShell**
   ```powershell
   $headers = @{ "Authorization" = "Bearer <YOUR_SIDRUNE_API_KEY>" }
   (Invoke-RestMethod -Uri "https://global.sidrune.ai/v1/models" -Headers $headers).data | ForEach-Object { $_.id }
   ```

2. **測試 Chat Completions**

   **macOS / Linux (`curl`)**
   ```bash
   curl -sS --max-time 30 -X POST "https://global.sidrune.ai/v1/chat/completions" \
     -H "Authorization: Bearer <YOUR_SIDRUNE_API_KEY>" \
     -H "Content-Type: application/json" \
     -d '{
       "model": "<MODEL_FROM_LIST>",
       "messages": [{"role": "user", "content": "Reply with OK"}]
     }'
   ```

   **Windows PowerShell**
   ```powershell
   $headers = @{
     "Authorization" = "Bearer <YOUR_SIDRUNE_API_KEY>"
     "Content-Type"  = "application/json"
   }
   $body = @{
     model    = "<MODEL_FROM_LIST>"
     messages = @(@{ role = "user"; content = "Reply with OK" })
   } | ConvertTo-Json -Depth 5

   Invoke-RestMethod -Uri "https://global.sidrune.ai/v1/chat/completions" -Method Post -Headers $headers -Body $body -TimeoutSec 30
   ```

---

## 4. 常見問題與逾時／韌性設計說明

- **`401 Unauthorized` / `403 Forbidden`**：API Key 無效、過期，或 `.env` 未正確填入對應變數。
- **`404 Not Found` / `model_not_found`（模型下線或名稱錯誤）**：
  - [`crates/agent/src/service.rs`](../crates/agent/src/service.rs) 會將 HTTP `404` 或 `model_not_found` 分類為 `AgentError::ModelNotFound`，記錄 `llm_model_not_found_total{provider, model}`（對應 Prometheus `LlmModelNotFound` Critical 告警）。
  - 若有設定 `LLM_FALLBACK_PROVIDER`，`FallbackRefundAgent` 會**立即熔斷主 provider（預設冷卻 `300s`，不等連續失敗 3 次）**並切換至備援 provider；若無備援可用，Temporal 會將其視為 `non_retryable` 錯誤，不白費 4 次重試而是直接觸發 Workflow 優雅降級。
  - 可透過 `python3 scripts/list_llm_models.py --check`（驗證主／備援模型）或 `--all --check`（驗證所有已設定 API Key 的 provider）即時檢查模型是否仍在清單內；本專案亦附帶每日排程巡檢 workflow [`.github/workflows/llm-model-check.yml`](../.github/workflows/llm-model-check.yml)（需於 GitHub Repository Secrets/Variables 設定對應 `*_API_KEY` 與 `*_MODEL`）。
- **`transient LLM provider error: rig model call timed out` / `503 Server Unavailable`**：
  - **逾時與重試層級**：
    - 單次 LLM 呼叫由 `LLM_CALL_TIMEOUT_SECS` 控制（預設 `45s`，範圍 `5..=300s`），並會輸出包含 `provider`、`model`、`stage`、`turn`、`message_count`、`prompt_bytes`、`elapsed_ms` 的 `tracing::warn!`。
    - Temporal Activity `analyze_customer_message` 使用專屬 `llm_activity_options()`：`start_to_close_timeout = 180s`、`heartbeat_timeout = 60s`（每 `15s` 週期與每輪 tool turn 主動回報 heartbeat），`RetryPolicy` 為初始 `2s`、退避係數 `2.0`、上限 `30s`、最多 `4` 次重試。
  - **備援 Failover 與 Circuit Breaker**：
    - 設定 `LLM_FALLBACK_PROVIDER` 後，主 provider 發生逾時或上游錯誤時會自動切換至備援 provider。
    - 連續失敗達 `3` 次會開啟 circuit breaker 並冷卻 `60s`（期間直接 bypass 主 provider 至備援，避免每則訊息重複空等逾時）。
  - **Workflow 優雅降級**：
    - 若所有重試仍耗盡，Workflow 不會直接崩潰，而是回補 `clarification_turns` 配額、發送友善 LINE 忙碌提示並停在 `WaitingCustomerInfo` 等待客戶重試；連續 `3` 次訊息皆失敗才關閉諮詢。
  - **排查步驟**：
    1. 檢視 `refund-worker` 日誌中的 `LLM provider call timed out` 與 `LLM provider call succeeded slowly`（超過逾時預算 50% 即預警）。
    2. 以 `curl` / PowerShell 直連上游測試延遲，或啟用低延遲模型與 `LLM_MAX_TOKENS=1024`、`LLM_MAX_HISTORY_TURNS=6`、`LLM_MAX_TURN_CHARS=800`。
    3. 確認 `LLM_FALLBACK_PROVIDER` 與備援金鑰已配置，並參考 [Prometheus 告警規則範本](../deploy/prometheus/llm-alerts.yml.example)。

### 觀測指標（`refund-worker` `/metrics`）

| 指標 | 標籤 | 說明 |
| :--- | :--- | :--- |
| `llm_calls_total` | `stage`, `outcome` | 呼叫總數（`ok` / `error` / `timeout`） |
| `llm_provider_calls_total` | `provider`, `stage`, `outcome` | 依 provider 細分的呼叫總數 |
| `llm_call_duration_seconds` | `stage`, `outcome` | 呼叫延遲直方圖 |
| `llm_slow_calls_total` | `provider`, `stage` | 成功但耗時達逾時預算 50% 以上的慢請求 |
| `llm_model_not_found_total` | `provider`, `model` | 上游回傳 HTTP 404 / `model_not_found` 的次數（觸發立即熔斷與 Critical 告警） |
| `llm_provider_failover_total` | `primary`, `fallback` | 主 provider 失敗後切換至備援的次數 |
| `llm_provider_circuit_opened_total` | `primary` | 主 provider 熔斷器開啟次數 |
| `llm_provider_circuit_bypass_total` | `primary`, `fallback` | 熔斷冷卻期間直接走備援的次數 |
| `llm_workflow_fallback_total` | 無 | Temporal 重試耗盡後觸發友善降級的次數 |
