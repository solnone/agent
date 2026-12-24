# LLM Token 與費用記錄評估文件

本文件針對 `refund-agent`（LINE 退款 AI Agent 系統）評估是否需要記錄 LLM Token 用量與費用，盤點現有架構的可觀測性缺口與成本放大風險，比較四種可行方案，並提出分階段實作藍圖與技術注意事項。

- **評估日期**：2026-12-22
- **適用範圍**：Role 1（`crates/agent`）、Role 2（`crates/workflows`、`crates/worker`）、可觀測性與稽核（Prometheus `/metrics`、`tracing`、`audit_logs`）
- **評估結論**：**建議採用「Token 記錄內建化、費率換算外部化」的漸進式方案（方案 B）**——在應用程式內記錄每次與每案的 Token 用量（Metrics + Structured Log + `audit_logs`），金額換算則交由 Prometheus / Grafana 規則處理，暫不將模型單價寫死於 Rust 程式碼或新增計費資料表。

---

## 1. 摘要與決策建議

| 項目 | 建議 | 理由 |
| :--- | :--- | :--- |
| **記錄 Token 用量（input / output / cached / total）** | **強烈建議（Phase 1）** | 專案已具備完整的延遲、錯誤與 Failover 監控，補齊 Token 維度即可完成 LLM 可觀測性拼圖，且無需變更 DB Schema |
| **以 `audit_logs` 記錄單次分析累計 Token** | **強烈建議（Phase 1）** | 直接擴充 `LLM_AGENT_ANALYZED` 的 `payload_json`，免 migration 即可依 `workflow_id` 與客戶追蹤單案消耗 |
| **在 Prometheus / Grafana 換算估算費用** | **建議（Phase 2）** | 模型單價常變動，將費率留在監控層設定可免去因調價而重新編譯與部署二進位檔 |
| **於應用程式內硬編碼模型費率表** | **不建議** | OpenAI / Gemini / Sidrune AI 單價與 cached / reasoning token 計價規則經常異動，維護成本高且易失真 |
| **獨立 `llm_usage_ledger` 資料表與預算熔斷** | **暫緩（Phase 3 視需求）** | 僅在未來有「多租戶對外計費（chargeback）」或「硬性財務預算上限」需求時再導入 |

---

## 2. 現況盤點（As-Is Analysis）

### 2.1 既有 LLM 監控與防呆機制

目前專案在 [`crates/agent/src/service.rs`](../crates/agent/src/service.rs)、[`crates/workflows/src/refund_workflow.rs`](../crates/workflows/src/refund_workflow.rs) 與 [`deploy/prometheus/llm-alerts.yml.example`](../deploy/prometheus/llm-alerts.yml.example) 已具備完善的可靠性監控與上下文上限控制：

| 面向 | 現有實作 | 位置 |
| :--- | :--- | :--- |
| **呼叫次數與狀態** | `llm_calls_total{stage, outcome}`、`llm_provider_calls_total{provider, stage, outcome}` | [`crates/agent/src/service.rs`](../crates/agent/src/service.rs) |
| **延遲與慢呼叫** | `llm_call_duration_seconds{stage, outcome}`、`llm_slow_calls_total{provider, stage}` | [`crates/agent/src/service.rs`](../crates/agent/src/service.rs) |
| **故障與備援** | `llm_model_not_found_total`、`llm_provider_failover_total`、`llm_provider_circuit_opened_total`、`llm_provider_circuit_bypass_total`、`llm_workflow_fallback_total` | [`crates/agent/src/service.rs`](../crates/agent/src/service.rs)、[`crates/workflows/src/refund_workflow.rs`](../crates/workflows/src/refund_workflow.rs) |
| **安全防呆** | `llm_prompt_injection_blocked_total`、Prompt 隔離與輸出清理 | [`crates/agent/src/guardrails.rs`](../crates/agent/src/guardrails.rs) |
| **上下文／輸出上限** | `LLM_MAX_TOKENS`（選用，128..=16384）、`LLM_MAX_HISTORY_TURNS`（預設 12）、`LLM_MAX_TURN_CHARS`（預設 2,000）、`MAX_REPLY_TEXT_CHARS`（1,000） | [`crates/infrastructure/src/config/parse.rs`](../crates/infrastructure/src/config/parse.rs)、[`crates/agent/src/guardrails.rs`](../crates/agent/src/guardrails.rs) |
| **稽核紀錄** | `audit_logs` 表（具 Hash-Chain 不可竄改鏈），記錄 `LLM_AGENT_ANALYZED` 與 `LLM_PROMPT_INJECTION_DETECTED` | [`crates/agent/src/service.rs`](../crates/agent/src/service.rs)、[`crates/migration/src/m20261215_000001_create_core_tables.rs`](../crates/migration/src/m20261215_000001_create_core_tables.rs) |

### 2.2 現況缺口（Gap）

1. **無 Token 指標**：`call_model_with_timeout` 取得 `rig_core::completion::CompletionResponse` 後僅提取 `tool_calls()` 與 `text()`，未讀取或記錄 Provider 回傳的 Token Usage。
2. **無模型層級消耗歸因**：現有 `llm_provider_calls_total` 僅記錄 `provider`、`stage`、`outcome`，缺少 `model` 與 token 數量，無法量化主／備援模型切換後的成本變化。
3. **無單案消耗追蹤**：`LLM_AGENT_ANALYZED` 的 `payload_json` 目前僅包含 `decision`、`tool_calls`、`injection_flagged`，無法回答「平均處理一筆退款案消耗多少 Token / 費用」。
4. **成本告警空白**：[`deploy/prometheus/llm-alerts.yml.example`](../deploy/prometheus/llm-alerts.yml.example) 涵蓋逾時、錯誤率、延遲、Failover 與 Fallback，但缺少 Token 突增或異常消耗告警。

---

## 3. 成本風險與放大因子分析

對一般單輪問答 API 而言，呼叫次數與費用大致呈線性關係；但本專案為 **多輪工具呼叫 + 狀態機重試 + 自動 Failover** 的 Agent 架構，單一退款案件的實際 LLM 消耗存在顯著的乘數效應：

```mermaid
flowchart TD
    Msg["單一 LINE 客戶訊息"] --> Clarify["Workflow 澄清階段<br/>(最多 5 輪 clarification_turns)"]
    Clarify --> Retry["Temporal Activity 重試<br/>(最多 4 次 attempts)"]
    Retry --> Failover["Primary 失敗觸發 Failover<br/>(Primary + Fallback 雙重消耗)"]
    Failover --> Loop["Rig Tool Loop<br/>(最多 MAX_TOOL_TURNS = 4 輪)"]
    Loop --> Finalize["Structured Finalization<br/>(工具回應非 JSON 時多 1 次呼叫)"]
```

### 3.1 呼叫次數放大上限（Worst-Case Amplification）

| 層級 | 程式碼參數／常數 | 上限值 | 成本影響說明 |
| :--- | :--- | :--- | :--- |
| **單次分析 Tool Loop** | `MAX_TOOL_TURNS` | `4` 輪 | 每輪重送 `SYSTEM_PREAMBLE` + 歷史對話 + 累積的 tool call / tool result，input tokens 呈等差級數放大 |
| **JSON 結構化補轉** | `rig structured finalization` | `+1` 次 | 如 Gemini 等 Provider 不支援 `tools` 與 `output_schema` 併用，模型未直接吐純 JSON 時需重送完整對話進行第二次呼叫 |
| **主／備援切換** | `FallbackRefundAgent` | 最高 `2x` | 若 Primary 在第 2～3 輪工具呼叫後逾時或報錯，前面已消耗的 tokens 仍會計費，且 Fallback 會從頭重新執行完整分析 |
| **Temporal Activity 重試** | `LLM_ACTIVITY_RETRY_MAX_ATTEMPTS` | `4` 次 | 瞬斷或逾時重試時，先前的失敗呼叫若已由上游模型完成推論仍可能被計費 |
| **客戶多輪補件** | `max_clarification_turns` | `5` 輪 | 客戶逐次補充訂單號與原因時，每輪皆帶入最多 `12` 輪歷史（單輪上限 `2,000` 字元） |

> [!NOTE]
> 在正常情境下（1 輪工具呼叫 + 直接輸出 JSON），一則訊息約消耗 2 次 LLM 呼叫；但在異常情境（多輪工具 + 結構化補轉 + Failover + Temporal Retry）下，單則訊息的 Token 消耗可能放大 **5～10 倍以上**。僅靠 `llm_calls_total` 無法分辨正常短呼叫與異常長上下文重試。

### 3.2 其他營運風險

1. **多 Provider 單價落差**：系統支援 `openai`、`gemini`、`sidrune` 並允許互為備援。不同模型的輸入／輸出單價落差可達 10 倍以上；一旦主 Provider 熔斷開路（`60s` 或 `300s`），切換到較昂貴的備援模型若無 Token 監控將難以即時察覺。
2. **外部入口濫用風險**：LINE Webhook 面向所有外部使用者；即使已有 prompt injection 偵測，合法格式但極長（接近 `2,000` 字元）或頻繁發起新案件的訊息仍會持續消耗 Token。
3. **調參缺少量測依據**：若想調整 `LLM_MAX_HISTORY_TURNS`、`LLM_MAX_TURN_CHARS`、`LLM_MAX_TOKENS` 或優化 `SYSTEM_PREAMBLE` 降低 `structured finalization` 觸發率，需要實際的 input/output token 分布作為前後對照基準（baseline）。

---

## 4. 方案比較（Options Analysis）

以下評估四種處理策略：

### 方案 A：維持現狀（不記錄 Token，僅依賴 Provider 官方帳單）
- **作法**：程式碼不做任何更動，定期登入 OpenAI / Google Cloud / Sidrune 後台查看總帳單。
- **優點**：零開發、零維運成本。
- **缺點**：無法對應到單一案件或特定階段（`rig model call` vs `rig structured finalization`）；帳單異常通常延遲數小時至隔日才發現；無法對比 failover 前後或調參前後的消耗變化。
- **適用時機**：純教學、PoC 或僅跑 `mock` Provider。

### 方案 B（推薦）：內建 Token 追蹤 ＋ 監控層換算費用
- **作法**：
  1. 在 `crates/agent/src/service.rs` 擷取每次 `CompletionResponse` 的 Token Usage，輸出至 Prometheus Counters 與 `tracing` Structured Logs。
  2. 在 `LLM_AGENT_ANALYZED` 稽核紀錄的 `payload_json` 加入本次分析累計的 `provider`、`model` 與 token 統計。
  3. 費用換算（USD / TWD）透過 Prometheus Recording Rules 或 Grafana Dashboard 的可調參數公式計算。
- **優點**：
  - **零 DB Migration**：沿用既有 `audit_logs.payload_json`（JSONB）與 `/metrics` 端點。
  - **無費率維護債**：模型降價、改版或新增模型時，只需調整 Grafana / Prometheus 規則，免改 Rust 程式碼與重部署。
  - **同時滿足即時告警與單案追溯**：Prometheus 負責即時趨勢與異常告警，`audit_logs` 負責按 `workflow_id` / 客戶回溯單案消耗。
- **缺點**：無法直接從 API 回傳精確至小數點後多位的財務金額；若需對帳仍須核對 Provider 官方帳單。
- **適用時機**：絕大多數生產環境（包含本專案的企業內部退款客服上線營運）。

### 方案 C：應用程式內即時估算費用（可配置費率表）
- **作法**：在方案 B 的基礎上，於 `AppConfig` 或設定檔（如 JSON / TOML / Env）載入各 `(provider, model)` 的 `input_per_1m`、`output_per_1m`、`cached_input_per_1m` 單價，由 Worker 即時算出 `estimated_cost_usd` 寫入 Metrics 與 `audit_logs`。
- **優點**：在單一系統內即可直接查詢每案估算金額，不依賴 Grafana 公式。
- **缺點**：
  - 各 Provider 計價規則差異日漸複雜（長上下文階梯計價、Prompt Caching 折扣、Reasoning / Thinking tokens、工具檢索附加費），應用程式內估算容易與帳單產生系統性誤差。
  - 每次更換 `OPENAI_MODEL` / `GEMINI_MODEL` / `SIDRUNE_MODEL` 時，若忘記同步更新費率設定，會產出錯誤成本報表。
- **適用時機**：團隊沒有使用 Prometheus / Grafana，僅依賴資料庫報表或後台 UI 呈現預估成本。

### 方案 D：獨立 `llm_usage_ledger` 資料表 ＋ 版本化費率 ＋ 預算熔斷
- **作法**：新增資料表記錄每一次底層 LLM HTTP 呼叫（含失敗重試與 failover），建立具生效時間區間的費率版本表，並在 API / Worker 層實作每日或每租戶預算上限熔斷。
- **優點**：最完整的財務歸因與多租戶分攤（chargeback）能力；可做精細的預算控制。
- **缺點**：開發與測試範圍大（新增 SeaORM entity、migration、GC 保留策略、費率管理介面）；對單一品牌內部客服系統屬於過度設計（over-engineering）。
- **適用時機**：SaaS 多租戶平台（需向不同客戶計費）或月 LLM 支出極高且須強制執行硬預算上限。

### 綜合比較矩陣

| 評估維度 | 方案 A（不記） | 方案 B（Token 內建＋外部算費）【推薦】 | 方案 C（程式內估算費用） | 方案 D（獨立帳本＋預算熔斷） |
| :--- | :---: | :---: | :---: | :---: |
| **開發工時** | 0 | 低（約 0.5～1 人日） | 中（約 1.5～2 人日） | 高（約 4～6 人日） |
| **DB Schema 異動** | 無 | **無**（沿用 `audit_logs`） | 無或低 | 需要（新增資料表與索引） |
| **即時異常告警能力** | 無 | **高**（Prometheus） | 高 | 高 |
| **單案消耗追溯能力** | 無 | **高**（`audit_logs` JSONB） | 高 | 極高（含失敗重試明細） |
| **面對模型改價的韌性** | 高 | **高**（不需改碼重部署） | 中（須更新設定） | 中（須維護費率版本表） |
| **財務精確度** | 官方帳單 | 估算（以官方帳單對帳） | 估算（易因特殊計價漂移） | 高（仍須對帳） |

---

## 5. 建議架構與分階段實作藍圖

建議採用 **方案 B** 作為核心，並規劃三個階段演進，確保前期低成本上線、後期具備擴展彈性。

### Phase 1：Token 可觀測性基礎建設（建議上線前完成）

#### 1.1 資料擷取與彙總點（`crates/agent`）
- 在 [`crates/agent/src/service.rs`](../crates/agent/src/service.rs) 的 `call_model_with_timeout` 成功分支中，從 `rig_core::completion::CompletionResponse` 讀取 usage 欄位（實作時須依 `rig-core 0.47.2` 實際型別確認 `input_tokens`、`output_tokens`、`total_tokens` 及是否支援 `cached_input_tokens`）。
- 在 `run_tool_loop` 維護一次 `analyze()` 週期內的 `LlmUsageAccumulator`：
  - `calls: u32`（本次分析實際完成的 LLM 呼叫次數）
  - `input_tokens: u64`
  - `output_tokens: u64`
  - `cached_input_tokens: Option<u64>`
  - `total_tokens: u64`
  - `usage_reported_calls: u32`（區分「真的為 0」與「Provider 未回傳 usage」）
- `MockRefundAgent` 保持不回報或回報零成本標記，避免污染真實指標。

#### 1.2 Prometheus Metrics 設計（低基數原則）
延續 Worker `/metrics`（[`crates/worker/src/probes.rs`](../crates/worker/src/probes.rs)），新增以下指標：

| Metric 名稱 | 類型 | Labels | 說明 |
| :--- | :--- | :--- | :--- |
| `llm_tokens_total` | Counter | `provider`, `model`, `stage`, `token_type` (`input` / `output` / `cached_input`) | 累計實際消耗 Token 數 |
| `llm_call_tokens` | Histogram | `provider`, `stage`, `token_type` (`input` / `output`) | 觀察單次呼叫的 P50 / P95 / P99 Token 分布，供調整 `LLM_MAX_HISTORY_TURNS` 與 `LLM_MAX_TOKENS` |
| `llm_usage_missing_total` | Counter | `provider`, `model`, `stage` | 記錄成功回應但未附帶 usage 的次數，避免第三方相容端點靜默漏計 |

> [!WARNING]
> **嚴格禁止高基數（High-Cardinality）Label**：絕對不可將 `workflow_id`、`trace_id`、`customer_line_id` 或 `order_no` 放入 Prometheus Metric Labels，否則將導致 Prometheus 記憶體暴增。單案與單客層級的查詢應走 `tracing` Logs 與 PostgreSQL `audit_logs`。

#### 1.3 Structured Logging 與 `audit_logs`
- **Structured Log**：在 `call_model_with_timeout` 每次成功呼叫時以 `info!` 或 `debug!` 輸出 `provider`、`model`、`stage`、`turn`、`elapsed_ms`、`input_tokens`、`output_tokens`、`total_tokens`。
- **`audit_logs`（免改 Schema）**：於 [`record_analysis_audit`](../crates/agent/src/service.rs) 寫入 `LLM_AGENT_ANALYZED` 時，在 `payload_json` 補充 `llm_usage` 物件：
  ```json
  {
    "decision": { "...": "..." },
    "tool_calls": [ "..." ],
    "injection_flagged": false,
    "llm_usage": {
      "provider": "gemini",
      "model": "gemini-3.5-flash-lite",
      "calls": 2,
      "usage_reported_calls": 2,
      "input_tokens": 1840,
      "output_tokens": 215,
      "total_tokens": 2055
    }
  }
  ```
- **Hash-Chain 相容性確認**：`audit_logs` 的 `entry_hash` 係對單筆紀錄的 `payload_json` 計算，新增選用 JSON 欄位僅影響新寫入的列，完全不破壞既有資料的 Hash-Chain 驗證與向後相容性。

#### 1.4 告警規則補強（[`deploy/prometheus/llm-alerts.yml.example`](../deploy/prometheus/llm-alerts.yml.example)）
建議新增三條範例規則：
1. **`LlmTokenBurnRateHigh`**：每小時消耗 Token 數超過基準閾值（如單小時超過設定上限或突增 3 倍），提早抓出濫用或異常迴圈。
2. **`LlmUsageTelemetryMissing`**：非 `mock` Provider 連續回傳缺少 usage 的回應，提示相容端點或 SDK 欄位解析異常。
3. **`LlmFinalizationTokenShareHigh`**：`stage="rig structured finalization"` 的 Token 占比過高（例如 > 25%），提示需優化 `SYSTEM_PREAMBLE` 以節省無謂的二次呼叫費用。

---

### Phase 2：監控層費用換算與單案 ROI 分析（上線後視需求配置）

#### 2.1 Prometheus Recording Rules / Grafana 換算範例
在監控層維護模型單價（每百萬 Token 美元單價），避免應用程式綁死價格：

```promql
# 範例：估算過去 24 小時各 provider/model 的 USD 花費（實際單價請依官方最新價目表調整）
(
  sum by (provider, model) (increase(llm_tokens_total{token_type="input"}[24h])) / 1e6
  * on(provider, model) group_left() llm_model_input_price_per_1m_usd
)
+
(
  sum by (provider, model) (increase(llm_tokens_total{token_type="output"}[24h])) / 1e6
  * on(provider, model) group_left() llm_model_output_price_per_1m_usd
)
```

#### 2.2 PostgreSQL 單案 Token 統計查詢範例
透過既有 `audit_logs` 即可直接計算「每筆 Workflow / 每個退款案的平均 Token 成本」：

```sql
SELECT
    workflow_id,
    payload_json->'llm_usage'->>'provider' AS provider,
    payload_json->'llm_usage'->>'model'    AS model,
    COUNT(*)                               AS analysis_rounds,
    SUM((payload_json->'llm_usage'->>'input_tokens')::bigint)  AS total_input_tokens,
    SUM((payload_json->'llm_usage'->>'output_tokens')::bigint) AS total_output_tokens,
    SUM((payload_json->'llm_usage'->>'total_tokens')::bigint)  AS total_tokens
FROM audit_logs
WHERE action = 'LLM_AGENT_ANALYZED'
  AND payload_json ? 'llm_usage'
  AND created_at >= NOW() - INTERVAL '30 days'
GROUP BY 1, 2, 3
ORDER BY total_tokens DESC
LIMIT 50;
```

---

### Phase 3：進階帳務與預算治理（僅在特定觸發條件下啟動）

當滿足以下任一條件時，再評估升級至方案 D（獨立 `llm_usage_records` 表 + 預算控制）：
- 月 LLM 支出超過團隊設定門檻（例如 > USD 1,000/月）且需要自動降級／限流保護。
- 系統轉型為多品牌／多租戶 SaaS，需依租戶拆分費用帳單。
- 稽核或財務部門明確要求在資料庫內保存包含失敗重試與 failover 在內的每一筆底層 API 呼叫計費快照。

---

## 6. 關鍵技術風險與注意事項

1. **Provider 回傳差異（尤其 OpenAI-Compatible 端點）**
   - `openai`、`gemini` 與 `sidrune` 透過 `rig-core` 回傳的 `usage` 欄位完整度可能不同；部分第三方相容端點在特定模型或錯誤邊界可能回傳 `0` 或缺值。
   - **對策**：以 `llm_usage_missing_total` 顯式監測漏報，絕不把「未回報」靜默混同為「0 tokens」。
2. **Fail-Open 可觀測性原則**
   - Token 記錄屬於觀測層，任何 usage 欄位缺失、整數溢位（使用 `saturating_add`）或序列化異常都**不得影響退款流程執行**。
3. **Failover 與 Retry 的歸因差異**
   - **Prometheus `llm_tokens_total`**：每次底層模型呼叫成功回應即遞增（即使後續 JSON 解析失敗、或 Primary 第 2 輪失敗後改走 Fallback），確保總量貼近實際帳單。
   - **`audit_logs` 的 `LLM_AGENT_ANALYZED`**：記錄最終完成該次分析的 Agent 累計用量；若需追查失敗 attempt 的浪費，可透過 `trace_id` 關聯 Structured Logs。
4. **與官方帳單的口徑差異**
   - Cached input 折扣、Reasoning/Thinking tokens（如部分推理模型內部思考 token 計入 output）、批次方案折扣或免費額度，都會使「Token × 牌價」與實際帳單存在差異。
   - **原則**：內部系統數據定位為**營運監控、異常偵測與單案歸因**；正式財務結帳一律以各 Provider 官方 Billing 報表為準。
5. **資料隱私與安全**
   - 記錄內容僅限數值與模型識別資訊（`provider`、`model`、`stage`、token counts），不額外記錄客戶原始訊息或 PII。
6. **Workspace 靜態檢查規範**
   - 實作時須嚴格遵守根目錄 [`Cargo.toml`](../Cargo.toml) 的 Clippy 規則（禁止 `unwrap_used`、`expect_used`、`panic`，啟用 `pedantic` 並注意 `u64` / `f64` 轉型精度與溢位處理）。

---

## 7. 決策與驗收檢核表

若團隊核准執行 **Phase 1（方案 B）**，建議以以下條件作為驗收標準（**Phase 1 已於 2026-12-22 實作並通過驗證**）：

- [x] `crates/agent` 完成每次 LLM 呼叫的 Token 擷取與單次 `analyze()` 累計統計（含 `MockRefundAgent` 與 `FallbackRefundAgent` 相容性）。
- [x] `refund-worker` 的 `/metrics` 端點正確輸出 `llm_tokens_total`、`llm_call_tokens` 與 `llm_usage_missing_total`，且不含任何高基數 Label。
- [x] `audit_logs` 的 `LLM_AGENT_ANALYZED` 紀錄包含 `llm_usage` 欄位，且既有 `audit_logs` 查詢與 Hash-Chain 驗證測試全數通過。
- [x] 更新 [`deploy/prometheus/llm-alerts.yml.example`](../deploy/prometheus/llm-alerts.yml.example) 加入 Token 異常告警範例。
- [x] 補齊單元測試（含 usage 正常累加、多輪 tool loop 累加、usage 缺失容錯、failover 統計）。
- [x] 通過工作區完整驗證：`cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace`。

### Phase 2 監控層費用換算與儀表板（已實作範例資產）

- [x] 新增 [`deploy/prometheus/llm-cost-rules.yml.example`](../deploy/prometheus/llm-cost-rules.yml.example)（外部化費率 Recording Rules、1h/24h 估算費用與單次呼叫均價規則，以及 `LlmDailyEstimatedCostHigh` / `LlmHourlyEstimatedCostSpike` / `LlmEstimatedCostPerAnalysisHigh` 告警）。
- [x] 新增 [`deploy/grafana/refund-agent-overview.json`](../deploy/grafana/refund-agent-overview.json) 匯入用 Grafana 儀表板（涵蓋 HTTP/Webhook、金流與 HITL、Outbox/稽核鏈、LLM Token 與估算費用）。
