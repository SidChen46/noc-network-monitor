# Changelog

本專案遵循 [Keep a Changelog](https://keepachangelog.com/zh-TW/1.1.0/) 規範紀錄版本變更。

## [4.0.0] - 2026-11-30
### Added
- 新增「上方快速即時編輯列」（無彈窗 Enter 存檔）、節點即時搜尋／群組樓層過濾。
- 新增單機維護靜音模式（Mute）與多選批次修改群組／樓層。
- 實作累進制告警冷卻退避機制（10 → 15 → ... → 60 分鐘）。
- 新增 Single-Instance Mutex 防重複雙開、監控中防誤關保護與 30 天過期報表／Log 自動清理。

### Fixed & Optimized
- 根治 385+ 節點 O(N²) 介面重繪卡頓，改採 O(1) 單列原地更新與分頁延遲渲染（Lazy Rendering）。
- 根治大量修改 IP 時的不可重入鎖自鎖（Self-Deadlock）問題，全面升級為 `threading.RLock()` 並確保鎖外彈窗。
- 實作 300ms 非同步防抖存檔（Async Debounce YAML），大幅降低 UI 主執行緒阻塞。

## [3.0.0] - 2026-10-15
### Added
- 重寫底層為 Windows Kernel-Level ICMP（`iphlpapi.dll` `IcmpSendEcho`），根治大量子行程造成的假高延遲。
- 新增筆電高 DPI 視窗自適應、告警與巡檢 CC 副本拆分、異常表格雙擊編輯。
- 新增跨部門報告資安脫敏（隱藏 IP / MAC）、節點校驗與同步中心、AP 動態 DHCP 漫遊自動偵測與大範圍斷線熔斷（Circuit Breaker）。

## [2.0.0] - 2026-09-01
### Added
- 導入莫蘭迪暗黑風主題 UI、Classic Outlook Win32 COM 郵件發送、Excel 最適欄寬報表、網段自動掃描與預約排程巡檢。

## [1.0.0] - 2026-08-01
### Added
- 原型建置：基礎 Tkinter GUI、多節點 Ping 監控、基本 CSV 紀錄與 YAML 存檔。
