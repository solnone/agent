# OpenCode 連線 Sidrune AI 設定指南

本文件說明如何使用專案提供的 OpenCode 設定範本 [`docs/opencode.jsonc`](./opencode.jsonc)，將 [OpenCode](https://opencode.ai) 連線至 **Sidrune AI** 多模型閘道（`https://global.sidrune.ai`），並說明設定檔建議放置位置與金鑰安全注意事項。

> [!NOTE]
> 此設定僅用於 **開發者本機的 OpenCode AI 編程助手**，與本專案 Rust 執行期的 `LLM_PROVIDER=sidrune`（設定於 `.env`）各自獨立；兩者可共用同一組 Sidrune AI API Key。若要測試專案後端的 Sidrune AI 連線，請參閱 [`docs/LLM_PROVIDER_TESTING.md`](./LLM_PROVIDER_TESTING.md)。

---

## 1. 設定檔建議放置位置

OpenCode 會依序載入並合併多層設定檔（越後層優先權越高）。為避免覆寫其他協作者的預設 Provider 或誤將 API Key 提交到 Git，建議區分 **「專案範本」** 與 **「本機生效位置」**：

| 用途 | 建議路徑 | 說明 |
| :--- | :--- | :--- |
| **團隊共用範本（進 Git）** | `docs/opencode.jsonc`（目前位置） | OpenCode 不會自動讀取 `docs/` 內的檔案，適合作為版本控制的範本，不會干擾未使用 Sidrune AI 的開發者。 |
| **本機全域設定（推薦）** | **macOS / Linux**：`~/.config/opencode/opencode.jsonc`<br>**Windows**：`%USERPROFILE%\.config\opencode\opencode.jsonc` | 所有專案皆可使用 Sidrune AI 模型，且檔案位於專案目錄外，完全沒有誤 commit 金鑰的風險。 |
| **僅限本專案覆寫** | `<project-root>/opencode.jsonc`<br>（或 `<project-root>/.opencode/opencode.jsonc`） | 僅在開啟本專案時生效。本專案已在 [`.gitignore`](../.gitignore) 排除根目錄 `opencode.json` / `opencode.jsonc` 與 `.opencode/opencode.json*`。 |
| **臨時指定路徑** | 環境變數 `OPENCODE_CONFIG` | 透過 `export OPENCODE_CONFIG=/path/to/opencode.jsonc` 臨時切換，不改動預設設定檔。 |

> [!WARNING]
> **切勿將已填入真實 API Key 的 `opencode.jsonc` 提交至 Git，也不要直接將專案根目錄的 `opencode.jsonc` 加入版本控制**（該設定會將 `openai`、`gemini`、`anthropic` 等內建 Provider 的 `baseURL` 全部導向 Sidrune AI，會影響使用官方 API 的協作者）。

---

## 2. 快速啟用步驟

### 方式一：安裝至本機全域設定（推薦）

**macOS / Linux**

```bash
mkdir -p ~/.config/opencode
cp docs/opencode.jsonc ~/.config/opencode/opencode.jsonc
```

**Windows PowerShell**

```powershell
New-Item -ItemType Directory -Force -Path "$env:USERPROFILE\.config\opencode" | Out-Null
Copy-Item docs\opencode.jsonc "$env:USERPROFILE\.config\opencode\opencode.jsonc"
```

### 方式二：僅於本專案生效

**macOS / Linux**

```bash
cp docs/opencode.jsonc ./opencode.jsonc
```

**Windows PowerShell**

```powershell
Copy-Item docs\opencode.jsonc .\opencode.jsonc
```

---

## 3. 設定 API Key

複製完成後，編輯你本機的 `opencode.jsonc`（**不要編輯 `docs/opencode.jsonc` 範本**），將各 Provider 的金鑰欄位填入對應值。

### 建議作法：使用環境變數參照（避免明文金鑰）

OpenCode 支援在設定檔字串中使用 `{env:變數名稱}` 語法動態讀取環境變數：

```jsonc
"options": {
  "baseURL": "https://global.sidrune.ai/v1",
  "apiKey": "{env:SIDRUNE_API_KEY}"
}
```

接著在 Shell 設定環境變數後啟動 OpenCode：

**macOS / Linux（可加入 `~/.zshrc` 或 `~/.bashrc`）**

```bash
export SIDRUNE_API_KEY="你的_Sidrune_API_Key"
opencode
```

**Windows PowerShell**

```powershell
$env:SIDRUNE_API_KEY = "你的_Sidrune_API_Key"
opencode
```

### 常見注意事項

1. **`apiKey` 與 `apikey` 大小寫**：範本保留了 Sidrune 匯出格式的 `"apikey": ""`。若你使用的 OpenCode 版本在載入設定時出現 schema 驗證警告或認證失敗，請將本機副本中的 `"apikey"` 改為駝峰命名 `"apiKey"`，或改用 OpenCode 內建的 `/connect` 指令登入憑證。
2. **驗證可用模型**：若不確定目前 Sidrune 帳號開通哪些模型，可先用專案腳本查詢：
   ```bash
   python3 scripts/list_llm_models.py --provider sidrune
   ```

---

## 4. 設定檔內容總覽

[`docs/opencode.jsonc`](./opencode.jsonc) 預設配置了 5 組透過 Sidrune AI 代理的 Provider 與常用代理行為：

| Provider | 端點（`baseURL`） | SDK 介面（`npm`） | 涵蓋模型系列 |
| :--- | :--- | :--- | :--- |
| `openai` | `https://global.sidrune.ai/v1` | OpenCode 內建 OpenAI | GPT-5.2 / 5.3 Codex / 5.4 / 5.5 / 5.6 / GPT-6 系列 |
| `gemini` | `https://global.sidrune.ai/v1beta` | `@ai-sdk/google` | Gemini 3.1 Pro / 3.5–3.8 Flash / Gemini 4 系列 |
| `anthropic` | `https://global.sidrune.ai/v1` | `@ai-sdk/anthropic` | Claude 4.5–4.8 / Claude 5 / Fable 5 系列 |
| `deepseek` | `https://global.sidrune.ai/v1` | `@ai-sdk/openai-compatible` | DeepSeek V4 / V4.1 系列（支援 `reasoning_content`） |
| `zai` | `https://global.sidrune.ai/v1` | `@ai-sdk/openai-compatible` | GLM-5.2 / 5.3 系列（支援 `reasoning_content`） |

- **`agent.build.options.store: false` / `agent.plan.options.store: false`**：預設關閉上游對話狀態儲存（stateless），降低透過第三方閘道傳送程式碼時的資料留存風險。
- 若僅需部分模型，可自行於本機副本刪除不需要的 Provider 或模型項目，以精簡 OpenCode 模型選單。
