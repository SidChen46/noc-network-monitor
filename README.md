<p align="center">
  <img src="docs/images/hero-banner.svg" alt="Enterprise NOC Network Monitor Hero Banner" width="100%" />
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.12%2B-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python" />
  <img src="https://img.shields.io/badge/Platform-Windows%2010%2F11-0078D6?style=for-the-badge&logo=windows&logoColor=white" alt="Platform" />
  <img src="https://img.shields.io/badge/GUI-Tkinter%20%2B%20Matplotlib-0B0F19?style=for-the-badge" alt="GUI" />
  <img src="https://img.shields.io/badge/Packaging-PyInstaller%20(.exe)-10B981?style=for-the-badge" alt="PyInstaller" />
  <img src="https://img.shields.io/badge/Verified%20Scale-385%2B%20Nodes-38BDF8?style=for-the-badge" alt="Scale" />
  <img src="https://img.shields.io/badge/License-MIT-F59E0B?style=for-the-badge" alt="License" />
</p>

# Enterprise NOC Network Monitor Suite — 企業級網路維運與自動化巡檢系統

> **專案定位**：一套專為企業與大型廠區打造的 Windows 桌面端網路監控、自動化巡檢與智慧告警系統。單機即可流暢監控 **385+ 個網路節點**（核心防火牆、交換器、伺服器、多樓層 Wi-Fi AP 等），並可透過 PyInstaller 封裝為免安裝可攜式 `.exe` 執行檔。

---

## 🖼️ 系統介面預覽

<p align="center">
  <img src="docs/images/ui-preview-mockup.svg" alt="Enterprise NOC Network Monitor UI Preview" width="100%" />
</p>

> 💡 **實際截圖替換區**：若日後公開展示，可將脫敏後的實機截圖放至 `docs/images/`（例如 `dashboard.png`、`nodes_management.png`、`full_scan.png`），直接替換下方表格即可。

<details>
<summary>📸 點擊展開：實機脫敏截圖預留版位（4 大核心畫面）</summary>

| 監控儀表板 | 節點與資產管理（快速即時編輯 & 搜尋） |
| :---: | :---: |
| *待放入 `docs/images/dashboard.png`* | *待放入 `docs/images/nodes_management.png`* |

| 全廠單次巡檢進度儀表 | 節點完整性與 DNS/IP 校驗中心 |
| :---: | :---: |
| *待放入 `docs/images/full_scan.png`* | *待放入 `docs/images/node_audit.png`* |

</details>

---

## 📌 一、開發背景與解決的真實痛點

在企業／大型廠區日常 IT 維運中，面對數百台分散於各樓層的核心網路設備與 Wi-Fi AP，傳統人工巡檢或簡易 Ping 工具經常面臨以下瓶頸：

| 痛點場景 | 傳統做法的問題 | 本系統的工程解法 |
| :--- | :--- | :--- |
| **大量節點假高延遲／誤報** | `subprocess` 呼叫 `ping.exe` 建立大量子行程，導致 CPU 抖動與假 FAIL | 透過 `ctypes` 直接呼叫 Windows `iphlpapi.dll` **`IcmpSendEcho`** API，搭配 35ms 滑動微間隔與動態執行緒池 |
| **Wi-Fi AP 重啟更換 DHCP IP** | AP 取得新 IP 後，監控清單仍對舊 IP 狂發斷線告警 | 斷線排查時自動反查 DNS / NetBIOS，驗證新 IP 可連通即**自動遷移 IP 並抑制誤報** |
| **夜間大範圍斷線信箱轟炸** | 網段瞬斷或深夜維護造成數百封告警信，甚至 `mailto:` 彈窗雪崩卡死 OS | **二次快速驗證** ＋ **累進制冷卻退避 (10→60m)** ＋ **大範圍斷線熔斷 (≥5 節點彙整)** |
| **385+ 節點 GUI 卡頓與死鎖** | 每筆 Ping 重刷整表（O(N²)）拖垮介面；鎖內彈窗引發 Self-Deadlock | 重構為 **O(1) 單列原地更新**、**Lazy Rendering**、**`RLock` 鎖外彈窗**與 **300ms 非同步防抖存檔** |
| **跨部門報表資安脫敏** | 報表需對跨部門呈現健康度，但不能外洩實體 IP 與網卡 MAC | **分級資訊披露**：Excel/CSV/Email 全面隱蔽 IP 與 MAC；本機技術 `.log` 完整留存供稽核 |

---

## 🏗️ 二、系統核心架構與智慧告警流程

### 1. 整體模組架構

```mermaid
flowchart TD
    UI["Tkinter 莫蘭迪暗黑風 GUI (9 大整合分頁)"]
    UI --> Lazy["Lazy Rendering 分頁延遲渲染引擎"]
    UI --> QEdit["上方快速即時編輯列 + O(1) 單列原地更新"]

    Engine["背景多執行緒輪詢引擎 (Dynamic ThreadPool)"]
    Engine --> ICMP["Windows Kernel-Level ICMP (IcmpSendEcho)"]
    Engine --> Roam["AP 動態 DHCP IP 漫遊偵測 (DNS/NetBIOS)"]

    ICMP --> Alert["智慧告警中樞 (Autopsy & Alert)"]
    Alert --> DC["二次快速驗證 (Double-Check 防假告警)"]
    Alert --> Mute["單機維護靜音模式 (Mute)"]
    Alert --> Backoff["累進制冷卻退避 (10 → 15 → ... → 60 分鐘)"]
    Alert --> CB["大範圍斷線熔斷 (Circuit Breaker ≥ 5 節點彙整)"]

    Alert --> Mail["郵件派發引擎 (Classic Outlook COM / SMTP)"]
    UI --> Report["全廠巡檢報告引擎 (Excel 最適欄寬 / CSV / LOG)"]
    UI --> Store["非同步防抖存檔 (300ms Async YAML + 30 天自動清理)"]
```

### 2. 智慧告警防風暴決策流

```mermaid
flowchart LR
    P["ICMP 輪詢逾時"] --> M{"節點是否 Mute？"}
    M -- "是" --> S1["僅記錄狀態 / 不發告警"]
    M -- "否" --> DC{"二次快速驗證<br/>(Double-Check)"}
    DC -- "通過" --> S2["攔截假告警 (計入統計)"]
    DC -- "仍失敗" --> R{"DNS / NetBIOS<br/>AP 漫遊偵測"}
    R -- "新 IP 可通" --> S3["自動遷移 IP 並存檔"]
    R -- "確認離線" --> CB{"同時離線 ≥ 5 台？"}
    CB -- "是" --> S4["觸發熔斷：發送單一彙整告警"]
    CB -- "否" --> BO["依累進冷卻 (10→60m) 發送單機告警"]
```

---

## ✨ 三、核心功能模組總覽（9 大分頁）

| # | 分頁名稱 | 核心功能說明 |
| :-: | :--- | :--- |
| **1** | **監控儀表板** | 即時呈現健康度指數、正常／高延遲／斷線統計、Matplotlib 圓餅圖、異常設備稽核表與防假告警攔截次數。 |
| **2** | **服務連線狀態** | 支援「視覺方塊牆」與「高效表格 (Treeview)」自動切換（>100 節點自動啟用高效表格）、即時搜尋、群組篩選、僅看斷線節點、單點歷史延遲折線圖。 |
| **3** | **預約排程巡檢** | 支援單次 (Once)、每日 (Daily)、每週 (Weekly)、每月 (Monthly) 自動定時執行全廠巡檢與報表寄送。 |
| **4** | **網段自動掃描** | 針對指定網段（如 `192.0.2.0/24`）進行高速併發存活掃描，自動反解 Hostname 並支援一鍵匯入監控清單。 |
| **5** | **單點診斷與萬用排查** | 內建 Ping、TraceRoute、NSLookup、IPConfig 互動式終端機工具，支援一鍵深度體檢。 |
| **6** | **巡檢報告與歷史 Log** | 集中檢視每日系統日誌、告警排查檔與全廠巡檢報告，支援關鍵字即時篩選與一鍵開啟。 |
| **7** | **即時動態牆** | 聚焦異常／高延遲設備或自訂關鍵字盯梢（上限 18 台卡片維持極致流暢），即時滾動顯示最新 Ping 紀錄。 |
| **8** | **節點與資產管理** | 385+ 節點集中管理：即時搜尋與群組／樓層過濾、上方快速即時編輯列（Enter 存檔無彈窗）、批次開關／靜音／改群組樓層、YAML/TXT 匯入匯出、**節點校驗與同步中心**。 |
| **9** | **平台與郵件範本設定** | 網卡綁定、告警／巡檢獨立收件人與 CC 副本拆分、自訂郵件範本（支援動態變數）、全站設定備份與還原。 |

---

## ⚡ 四、關鍵工程效能優化實績（v3 → v4）

| 優化項目 | 重構前 | 重構後（現行 v4.0） |
| :--- | :--- | :--- |
| **底層探測機制** | `subprocess` 呼叫 `ping.exe`（高 CPU 抖動） | Windows Kernel `IcmpSendEcho` API（零子行程開銷） |
| **385 節點 UI 更新** | 每輪掃描約 14.8 萬次 Tk 呼叫（O(N²) 重繪風暴） | **O(1) 單列原地更新** ＋ 隱藏分頁 Lazy Rendering |
| **大量編輯存檔延遲** | 同步寫檔阻塞主執行緒 | **300ms 非同步防抖存檔**（連續改 100 筆核心運算僅 **0.16 ms**） |
| **多執行緒併發安全** | 不可重入 `Lock()` 鎖內彈窗導致 Self-Deadlock | 升級 `threading.RLock()` ＋ 靜態驗證 **0 個鎖內彈窗** |
| **常駐穩定性** | 易重複雙開互蓋設定、舊 Log 持續堆積 | **Single-Instance Mutex** ＋ 監控中防誤關 ＋ **30 天自動清理** |

---

## 🛠️ 五、技術棧與專案結構

* **開發語言**：Python 3.12+
* **GUI 框架**：`tkinter` / `ttk` + `matplotlib`（TkAgg）+ `Pillow`
* **網路與系統底層**：Windows `iphlpapi.dll` (`IcmpSendEcho`)、`ctypes`、`socket`、`concurrent.futures`、`threading`
* **報表與自動化**：`openpyxl`（中英文雙倍寬度最適欄寬）、`PyYAML`、`pywin32`（Classic Outlook Win32 COM）
* **封裝發布**：`PyInstaller`（獨立目錄可攜式 `.exe`）

```text
noc-network-monitor/
├── main.py                      # 主程式核心原始碼（約 6,530 行，10 類別）
├── NOC_Network_Monitor.spec     # PyInstaller 可攜式 .exe 打包設定檔
├── create_icon.py               # 應用程式圖示產生腳本
├── app_icon.ico / app_icon.png  # 應用程式圖示資源
├── config.example.yaml          # 監控節點清單範本（實際 config.yaml 由 .gitignore 排除）
├── app_settings.example.yaml    # 系統與郵件範本設定（實際 app_settings.yaml 由 .gitignore 排除）
├── requirements.txt             # Python 相依套件清單
├── CHANGELOG.md                 # 版本演進紀錄
├── LICENSE                      # MIT License
└── docs/
    └── images/                  # README 視覺橫幅、架構預覽與脫敏截圖
```

---

## 💻 六、快速開始與打包指南

### 1. 安裝相依套件
```bash
pip install -r requirements.txt
```

### 2. 建立本機設定檔（不納入 Git 追蹤）
```powershell
Copy-Item config.example.yaml config.yaml
Copy-Item app_settings.example.yaml app_settings.yaml
```
編輯 `config.yaml` 與 `app_settings.yaml` 填入您的監控節點、網卡與告警收件人。

### 3. 以原始碼啟動
```bash
python main.py
```

### 4. 打包為 Windows 獨立執行檔（`.exe`）
```bash
python -m PyInstaller NOC_Network_Monitor.spec --noconfirm
```
> 打包產物位於 `dist/`（已由 `.gitignore` 忽略）。未來更版建議將壓縮後的 `.exe` 上傳至 **GitHub Releases**，讓 Git 倉庫維持輕量且乾淨。

---

## 📝 七、未來規劃（Roadmap）

- [ ] 系統匣（System Tray）背景常駐圖示與氣泡通知
- [ ] 將單檔 `main.py` 模組化拆分為 `core/`、`ui/`、`services/` 提升可維護性
- [ ] 支援 SNMP / HTTP(S) / TCP Port 多協議健康度檢測
- [ ] 新增 Webhook 通知整合（Microsoft Teams / LINE / Slack）
