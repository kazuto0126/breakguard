# BreakGuard — 本機專案依賴異動與破壞性更新降噪雷達

**一句話簡介**：這是一個「幫你自動檢查電腦裡所有程式專案零件（套件）有沒有資安漏洞或升級地雷，而且平常絕不亂發廢話吵你」的自動化安檢工具。

---

## 為什麼需要 BreakGuard？

開發網站、腳本或應用程式時，專案裡往往使用了數十個第三方套件（npm / PyPI）。日常維護常陷入兩難：

1. **不檢查很危險**：正在使用的版本可能被通報嚴重資安漏洞（CVE），或是原作者已宣布棄坑停止維護（Deprecated）。
2. **用常見工具檢查又太吵**：傳統自動化工具（如 Dependabot）只要套件有微小的修補更新就會發通知，幾個專案加起來每週收到幾十封信，最後全部被當成垃圾訊息忽略——導致真正致命的漏洞與破壞性改版反而被淹沒。
3. **怕一升級就把程式弄壞**：許多人不敢更新套件，是因為上游大改版刪除了舊寫法，或是新版要求的 Node.js / Python 版本比目前電腦還新，盲目升級會讓原本正常的專案直接報錯。

### BreakGuard 如何解決？

- **自動去資料夾盤點**：只要指定放專案的母資料夾，系統會自動找出裡面所有的 Node.js（`package.json` / `package-lock.json`）與 Python（`pyproject.toml` / `requirements.txt`）專案，完全不用手動輸入清單。
- **自動擋掉 90% 無痛雜訊**：一般安全無虞的小版號更新，系統會自動歸類為「已靜默雜訊」，絕不打擾你。
- **只報真正的大事，並附上白話行動建議**：只有遇到以下 5 種情況才會發出提醒，並直接從冗長的英文更新日誌（Changelog）中抽出關鍵變動條目：
  1. **已知安全漏洞（OSV / CVE）**：標示嚴重度，並直接告知「升到哪一版可以無痛修補」或「需跨主版本評估」。
  2. **官方棄用或撤回（Deprecated / Yanked）**：提醒套件已停產，應提早規劃替代方案。
  3. **執行環境不相容（Engine Drift）**：提前警告上游新版要求的執行環境與你目前的電腦版本衝突。
  4. **破壞性版本變更（Breaking Changes）**：擷取新版本中移除舊功能、修改 API 的具體段落，防止盲目升級踩雷。
  5. **長期停滯維護**：提醒長期停留在 `0.x` 且超過兩年未更新的高風險依賴。
- **完全零成本、零外部套件依賴**：直接基於 Node.js 內建模組（`node:sqlite`、原生 `fetch`）運作，不需安裝任何第三方 `npm` 套件，也不需綁定任何付費服務。

---

## 系統需求

- **Node.js `>= 22.5.0`**（建議使用 Node.js 24 LTS；使用內建 SQLite 與原生網路模組，免 `npm install` 即可直接啟動）

---

## 快速開始與日常使用方式

將專案下載至本機後，共有**「網頁視覺化介面」**與**「終端機快速指令」**兩種操作方式：

### 用法一：網頁監控控制台（推薦日常使用）

1. **啟動服務**
   在專案目錄開啟終端機執行：
   ```bash
   npm start
   ```
2. **開啟控制台**
   使用瀏覽器造訪 `http://127.0.0.1:4310`。
3. **加入你自己的專案資料夾**
   - 點擊右上角 **「新增監控目錄」**。
   - 輸入你存放開發專案的本機資料夾路徑（例如 `D:\projects` 或 `/Users/name/work`），點擊 **「儲存並立即掃描」**。
   - 服務運行期間會自動監聽清單檔異動（當你安裝或更新套件時自動重新檢查），並依排程定時巡檢。
4. **檢視與處置風險信號**
   - 點擊任一項目的 **「佐證詳情」**，即可查看具體的 CVE 編號、最低修復版本，以及從上游 Release Notes 提煉出的破壞性變更說明。
   - 已確認暫不處理的項目，可點擊 **「知悉」** 或 **「靜音」** 將其收合，保持清單乾淨。

> 若要停止背景服務，回到終端機按下 `Ctrl + C` 即可。

---

### 用法二：終端機單鍵快篩（免開瀏覽器）

只想快速檢查所有納管專案目前有沒有安全漏洞或改版地雷，直接執行：

```bash
npm run scan
```

若用於自動化腳本或 CI 流程，可加上參數：

```bash
# 以 JSON 格式輸出完整結構化報告
node src/cli.js scan --json

# 若偵測到 High / Critical 等級風險時回傳非零結束碼 (Exit Code 2)
node src/cli.js scan --strict
```

---

## 進階設定（選用）

若需要調整連接埠、監控路徑或啟用手機／通訊軟體推播，請將 `.env.example` 複製為 `.env` 後修改：

```bash
cp .env.example .env
```

| 環境變數 | 預設值 | 說明 |
| :--- | :--- | :--- |
| `HOST` | `127.0.0.1` | Web 介面監聽位址 |
| `PORT` | `4310` | Web 介面監聽連接埠 |
| `DB_PATH` | `./data/breakguard.sqlite` | 本機 SQLite 資料庫與快取檔案路徑 |
| `WATCH_PATHS` | `./examples/sample-workspace` | 預設監控的本機資料夾路徑（多個路徑可用 `;` 或 `,` 分隔） |
| `SCAN_INTERVAL_MINUTES` | `360` | 背景定時自動掃描間隔（分鐘，`0` 代表停用定時輪詢） |
| `CACHE_TTL_MINUTES` | `360` | 外部公開 API 快取存活時間（分鐘） |
| `WEBHOOK_URL` | *(空白)* | 推播通知網址（支援 `ntfy.sh`、Discord Webhook、Slack Webhook 或通用 JSON POST） |
| `WEBHOOK_MIN_SEVERITY` | `high` | 觸發推播的最低風險等級（`critical` / `high` / `medium`） |
| `GITHUB_TOKEN` | *(空白)* | 選填；系統預設透過免認證的 GitHub Releases Atom Feed 運作，不填亦可完整執行 |

### 免費手機推播設定技巧（免註冊）
1. 在手機安裝免費開源的 **ntfy** App，訂閱一個你自訂的專屬頻道名稱（例如 `my-breakguard-9527`）。
2. 在 `.env` 中設定：
   ```env
   WEBHOOK_URL=https://ntfy.sh/my-breakguard-9527
   ```
3. 當系統在背景發現新的高風險漏洞或套件棄用時，手機就會收到推播，且**同一個問題只會通知一次，絕不重複轟炸**。

---

## 電腦關機也能持續追蹤（GitHub Actions 免費雲端排程）

如果你希望在個人電腦關機期間，依然能定期追蹤專案套件是否爆出新漏洞：

1. **匯出脫敏依賴快照**
   點擊網頁右上角 **「匯出雲端快照」**，或在終端機執行：
   ```bash
   npm run snapshot
   ```
   這會在專案根目錄產生 `breakguard-snapshot.json`（僅記錄套件名稱與版本號，**不包含任何原始碼與本機隱私路徑**）。
2. **推送至 GitHub 儲存庫**
   將 `breakguard-snapshot.json` 一併提交並推送到你的 GitHub 儲存庫（公開或私有儲存庫皆享有免費 Actions 額度）。
3. **自動排程與推播**
   儲存庫內建的 `.github/workflows/scheduled-audit.yml` 會於每日 UTC `00:00` 與 `12:00` 自動執行巡檢。若在 GitHub 儲存庫的 `Settings -> Secrets and variables -> Actions` 新增名為 `BREAKGUARD_WEBHOOK_URL` 的 Secret，發現新風險時就會自動推播通知你。

---

## 開發與測試

執行內建的單元測試與端對端整合測試：

```bash
npm test
```

## 專案目錄結構

```text
├── .github/workflows/
│   └── scheduled-audit.yml   # GitHub Actions 離機免費定時巡檢工作流
├── examples/sample-workspace/# 內建示範專案（Node.js 與 Python），啟動即可體驗降噪效果
├── public/                   # 極簡自適應深淺色 Web 監控介面（原生 HTML / CSS / ES Module）
├── src/
│   ├── config.js             # 環境變數與預設組態載入器
│   ├── db.js                 # node:sqlite 儲存層、信號指紋去重與 HTTP TTL 快取
│   ├── version.js            # SemVer / PEP 440 解析比較與 Node Engine 相容性檢查
│   ├── scanner.js            # 本機多專案遞迴探索與鎖定檔解析器
│   ├── providers.js          # OSV 批次漏洞查詢、npm/PyPI 註冊表與 GitHub Atom 解析
│   ├── denoiser.js           # 核心降噪邏輯、CVE 去重與破壞性變更語句擷取引擎
│   ├── notifier.js           # 多通道 Webhook 推播器（ntfy / Slack / Discord / JSON）
│   ├── engine.js             # 掃描生命週期協調與雲端快照評估器
│   ├── server.js             # HTTP API 伺服器、fs.watch 檔案監聽與定時排程
│   └── cli.js                # 命令列掃描與快照匯出入口
├── test/
│   └── breakguard.test.js    # 自動化測試套件
└── .env.example              # 設定檔範本
```

## 授權條款

MIT License
