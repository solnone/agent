# LLM Provider 連線測試指南

本文件說明如何設定與驗證本專案支援的 LLM Provider（`mock`、`openai`、`gemini`、`sidrune`），包含透過專案整合測試驗證完整 `rig-core` Tool Calling 管線，以及使用跨平台終端指令（`curl` / PowerShell）直接測試 API 端點。

---

## 1. 支援的 Provider 與環境變數

參考 [`.env.example`](../.env.example)、[`crates/infrastructure/src/config.rs`](../crates/infrastructure/src/config.rs) 與 [`crates/agent/src/service.rs`](../crates/agent/src/service.rs)，在專案根目錄的 `.env` 設定 `LLM_PROVIDER` 及對應參數：

| `LLM_PROVIDER` | 必要環境變數 | 模型／端點預設值 | 說明 |
| :--- | :--- | :--- | :--- |
| `mock` | 無 | — | 離線確定性測試用（`MockRefundAgent`），預設值 |
| `openai` | `OPENAI_API_KEY` | `OPENAI_MODEL=gpt-4o-mini` | OpenAI 官方 API |
| `gemini` | `GEMINI_API_KEY` | `GEMINI_MODEL=gemini-3.5-flash-lite` | Google Gemini API |
| `sidrune` | `SIDRUNE_API_KEY` | `SIDRUNE_BASE_URL=https://global.sidrune.ai/v1`<br>`SIDRUNE_MODEL=gpt-4o-mini` | Sidrune AI（OpenAI 相容端點，請依帳號可用模型調整 `SIDRUNE_MODEL`） |

> [!NOTE]
> 當 `APP_ENV=production` 且 `LLM_PROVIDER` 非 `mock` 時，啟動檢查會強制要求對應的 `*_API_KEY` 不可為空。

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
    "model": "gpt-4o-mini",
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
  model    = "gpt-4o-mini"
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

## 4. 常見問題與逾時設計說明

- **`401 Unauthorized` / `403 Forbidden`**：API Key 無效、過期，或 `.env` 未正確填入對應變數。
- **`404 Not Found`**：`*_MODEL` 名稱不存在（例如 Sidrune 上沒有該模型），或 `SIDRUNE_BASE_URL` 路徑設定有誤。
- **`timed out after 20s` / `503 Server Unavailable`**：
  - [`crates/agent/src/service.rs`](../crates/agent/src/service.rs) 對單次 LLM 呼叫設有 `LLM_CALL_TIMEOUT_SECS = 20` 秒逾時保護，而 [`crates/workflows/src/refund_workflow.rs`](../crates/workflows/src/refund_workflow.rs) 的 `STANDARD_ACTIVITY_TIMEOUT_SECS` 為 `30` 秒。
  - 若直接以 `curl` 或 PowerShell 實測也出現逾時或 `503`，代表上游 LLM 閘道或模型服務暫時不可用，並非專案程式碼問題；建議先切換至 `gemini` 或 `mock` 繼續開發測試。
  - 若未來需使用回應時間超過 20 秒的推理模型，請同步評估調高 `LLM_CALL_TIMEOUT_SECS` 與 Temporal Activity 的 `start_to_close_timeout`。
