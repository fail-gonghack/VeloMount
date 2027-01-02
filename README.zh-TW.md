# VeloMount

[English](./README.md) | [한국어](./README.ko.md) | [日本語](./README.ja.md) | [简体中文](./README.zh-CN.md) | **繁體中文** | [更新紀錄 (Changelog)](./CHANGELOG.md)

[![CI](https://github.com/fail-gonghack/VeloMount/actions/workflows/ci.yml/badge.svg)](https://github.com/fail-gonghack/VeloMount/actions/workflows/ci.yml)
[![下載最新版本](https://img.shields.io/github/v/release/fail-gonghack/VeloMount?color=0078D4&label=download)](https://github.com/fail-gonghack/VeloMount/releases/latest)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](./LICENSE)
[![Platform: Windows x64](https://img.shields.io/badge/platform-Windows%2010%2F11%20x64-0078D4.svg)](#新手-3-步驟快速安裝)
[![支援語言: English, 한국어, 日本語, 简体中文, 繁體中文](https://img.shields.io/badge/languages-English%20%7C%20한국어%20%7C%20日本語%20%7C%20简体中文%20%7C%20繁體中文-109E60.svg)](#支援語言)
[![意見回饋與討論](https://img.shields.io/badge/feedback-Issues%20%26%20Discussions-8A2BE2.svg)](#意見回饋與社群)

**VeloMount** 是一款以 Rust 為 Windows 原生打造的無廣告、超輕量開源 (`Apache-2.0`) 遠端儲存磁碟機掛載工具。

**支援語言：** **繁體中文**、**English**、**한국어**、**日本語**、**简体中文** — 自動偵測您的 Windows 顯示語言，並可從主畫面右下角選單即時切換（無須重新啟動）。

它透過原生 UTF-16 **WinFsp API** 直接與 Windows 核心銜接 — 徹底擺脫 POSIX FUSE 轉換層、臃腫的瀏覽器介面、訂閱牆與檔案總管卡頓問題 — 同時在系統匣待機時僅佔用 **`~3.4 MiB`** 記憶體。

| 無廣告磁碟機主畫面（系統匣待機 `~3.4 MiB`） | 掛載前一鍵連線測試 & Win11 Fluent 設定介面 |
| :---: | :---: |
| ![VeloMount Drive Dashboard](./docs/assets/dashboard-en.png) | ![VeloMount Drive Settings](./docs/assets/edit-profile-en.png) |

---

## 新手 3 步驟快速安裝

完全不需要指令列操作 — 動動滑鼠 1 分鐘即可開始使用。

**步驟 1. 安裝 WinFsp（僅首次需要）**
要在 Windows 檔案總管中將遠端資料夾顯示為磁碟機代號，請先安裝免費開源的 **WinFsp** 執行階段。
👉 前往 [WinFsp 官方下載頁面](https://winfsp.dev/rel/)，下載最新的 `.msi` 安裝檔並雙擊執行，點擊 **Next → Install** 即可。*（VeloMount 不會內嵌 WinFsp 執行檔；就算略過此步驟直接啟動，程式也會引導您安裝，裝完後無須重啟即可立刻掛載。）*

**步驟 2. 下載並啟動 VeloMount**
👉 前往 [VeloMount Releases 頁面](https://github.com/fail-gonghack/VeloMount/releases/latest) 選擇任一版本：
- **標準安裝版（建議）：** 執行 `velomount-v0.1.11-windows-x64-setup.exe` 並依精靈完成安裝*（預設安裝於個人使用者目錄，無須系統管理員 UAC 權限）*。
- **免安裝可攜版 (Portable ZIP)：** 解壓縮 `velomount-v0.1.11-windows-x64-portable.zip` 至任意位置，雙擊 `velomount.exe`。

> **出現藍色的「Windows 已保護您的電腦」(SmartScreen) 視窗？**
> 早期非營利開源版本尚未購買昂貴的 EV 程式碼簽章憑證，因此 Windows 可能會跳出標準提醒。點擊左側的 **`其他資訊`**，再點 **`仍要執行`** 即可正常啟動。

**步驟 3. 連線您的磁碟機**
1. 啟動 VeloMount 後會直接開啟主畫面*（自動對應您的 Windows 系統語言：繁體中文、簡體中文、英文、韓文或日文，並可於右下角語言選單即時切換；Windows 開機自動啟動時會以 `--minimized` 靜音縮至系統匣）*。
2. 點擊 **`+ 新增磁碟機`**，選擇服務類型（SFTP、NAS SMB/WebDAV、OneDrive、S3 等）並填入伺服器與帳號資訊。
3. 點擊 **`測試連線`** 確認可正常存取，再按 **`儲存並連線`** — 新的磁碟機便會連同 VeloMount 圖示立即出現在檔案總管中！
   *（按下右上角 `×` 關閉視窗並不會中斷磁碟機連線，VeloMount 會安靜地留在系統匣常駐；隨時可由系統匣圖示重新開啟主畫面、連線／中斷、重新整理快取或管理檔案鎖。）*

<details>
<summary>進階：透過終端機 (<code>winget</code>) 安裝與 SHA-256 雜湊校驗</summary>

使用 `winget` 安裝 WinFsp：
```powershell
winget install -e --id WinFsp.WinFsp
```

比對發布頁面的 `SHA256SUMS.txt` 確認檔案完整性：
```powershell
Get-FileHash .\velomount-v0.1.11-windows-x64-portable.zip -Algorithm SHA256
```

</details>

---

## 技術架構與核心優勢

| 層級 | 採用技術 | 核心價值 |
| --- | --- | --- |
| **核心橋接層** | 自研 **`winfsp-dl`**（Zero-SDK、零相依 Rust FFI） | 直接以原生 UTF-16 與 `FSP_FILE_SYSTEM_INTERFACE` 通訊（無 POSIX FUSE 層）。不需 WinFsp SDK (`.h`/`.lib`) 或 `bindgen`，純 `cargo build` 即可編譯；所有 C 回呼皆以 `catch_unwind` 保護。 |
| **VFS 與快取引擎** | **`velomount-core`** (`#![forbid(unsafe_code)]`) | 100% 記憶體安全的虛擬檔案系統，徹底隔絕網路延遲避免檔案總管凍結：探索雜訊負快取（`desktop.ini`/`Thumbs.db` 遠端 RPC `0` 次）、縮圖風暴並行信號量、**自適應 2 階段區塊快取**（隨機搜尋 `256 KiB` → 循序讀取自動升級 `4 MiB` + 預讀）、以及寫入後驗證的小型檔案 Write-Through 快取（`<= 1 MiB`）。 |
| **桌面與系統匣介面** | 純 **Win32** + **`dwmapi.dll`** + **`gdiplus.dll`** | 零 Electron、零 WebView2、無內嵌字型或肥大框架。原生 Windows 11 Fluent 雙視圖介面（即時偵測系統 `Segoe Fluent Icons` / `Segoe MDL2 Assets`、依語系自動採用 `Microsoft JhengHei UI` / `Segoe UI` / `Malgun Gothic` / `Yu Gothic UI` / `Microsoft YaHei UI`、單獨設定網路磁碟機／本機磁碟掛載模式、深淺色即時同步、自繪 Fluent 彈出選單、遠端資料夾瀏覽器、即時傳輸速率與上傳進度、純記憶體活動紀錄、mDNS 區網探索，以及透過 [`crates/velomount-app/locales/`](./crates/velomount-app/locales/) 實現的 5 語系即時切換）。關閉設定視窗即完全銷毀視窗 (`DestroyWindow`)，掛載運作中常駐記憶體回落至 **`~3.4 MiB`**。 |
| **通訊協定與加密** | 純 Rust **`russh 0.67+`**、**`rustls 0.23`**、**`ring`**、**`Apache OpenDAL 0.60`** | 中繼資料與資料傳輸物理分離的 **Dual-Plane 管線化 SFTP**（64 深度 Raw `SSH_FXP_READ`/`WRITE`、`AES-256-GCM` 預設 + 低規格伺服器 `ChaCha20` 模式），內建零外部 C 函式庫的純 Rust 原生 **Microsoft Graph v1.0 OneDrive**、**Dropbox HTTP API v2**、**SMB 2.1/3.0** 與 **NFS v3** 用戶端。統一使用經審計的 `ring` 加密堆疊 — 無 OpenSSL、無 `aws-lc-rs`，全部 316 個相依套件中 **0 個 Copyleft 授權**。 |
| **憑證與主機安全** | **Windows DPAPI** + **`zeroize`** + **TOFU / SHA-256 釘選** | 磁碟 (`%APPDATA%\VeloMount\profiles.json`) 絕不儲存任何明文密碼、私鑰或權杖，僅存放 Windows DPAPI 密文。禁用盲目 `accept-all` 模式；SSH 多重資料通道強制執行 Anti-Split-MITM 主機金鑰釘選；自動阻擋惡意遠端檔名 (`..`, ADS, `CON`/`NUL`) 與 FTP Bounce SSRF。 |

---

## 支援通訊協定（11 種）

全部 11 種協定整合於單一 `~16.9 MiB` 獨立執行檔（可攜版 ZIP 僅 `7.4 MiB`）：

| 通訊協定 | 寫入模式 | 主要特色 |
| --- | --- | --- |
| **SFTP** | 直接隨機寫入 | Dual-Plane TCP+SSH 分離、64 深度 Raw 管線化、`AES-256-GCM` 預設 + `低規格伺服器` (`ChaCha20`) 模式、TOFU / `known_hosts` / SHA-256 釘選、斷線透明自動重連 |
| **SMB 2.1 / 3.0 / 3.0.2** | 直接隨機寫入 | 純 Rust 使用者空間用戶端（NTLMv2 + HMAC-SHA256 / AES-128-CMAC 簽章）、**支援自訂非 445 連接埠（如 `:4450`）**、**同一主機同時掛載多個帳號**（繞過 Windows 錯誤 1219） |
| **NFS v3** | 直接隨機寫入 | 純 Rust 使用者空間 ONC-RPC / Portmapper / MOUNTv3 / NFSv3 — **Windows 家用版無須額外功能即可直接使用** |
| **WebDAV / WebDAVS** | 暫存後上傳 | 支援 Synology、QNAP、Nextcloud、ownCloud；Basic、Bearer 與 **RFC 7616 HTTP Digest** 驗證；區網自簽 HTTPS（TOFU / SHA-256 釘選）；**RFC 4918 Class 2 共享檔案鎖** 與 `If-Match` 衝突副本保護 |
| **FTP / FTPES / FTPS** | 暫存後上傳 | 明文、Explicit TLS (`AUTH TLS` + `PROT P`)、Implicit TLS；`REST` 區段讀取（免整檔下載）、FTP Bounce SSRF 防禦、`UTF-8` + `CP949 (EUC-KR)` 自動容錯 |
| **HTTP / HTTPS 網頁資料夾** | 唯讀 | 掛載 Apache、Nginx (HTML/JSON)、lighttpd、Caddy 或 Python 目錄索引 (Autoindex)，支援 HTTP `Range` 區段跳轉讀取 |
| **S3 / MinIO / R2 / B2** | 暫存後上傳 | AWS SigV4、虛擬資料夾支援、8 MiB 串流分段上傳、伺服器端 `CopyObject` 重新命名、自架 MinIO 自訂 TLS 釘選／TOFU |
| **Microsoft OneDrive** | 暫存後上傳 | 純 Rust 原生 Microsoft Graph v1.0 用戶端（個人與商務版皆支援）、RFC 8252 + RFC 7636 Public Client PKCE 登入與 DPAPI Refresh Token 自動輪替保存、6.25 MiB 串流上傳工作階段、1-RTT 預簽署 CDN Range 讀取 |
| **Dropbox** | 暫存後上傳 | 純 Rust 原生 Dropbox HTTP API v2 用戶端、RFC 8252 + RFC 7636 PKCE 瀏覽器登入與離線自動續期、安全 Unicode 標頭編碼、8 MiB 串流上傳、直接 1-RTT HTTP `Range` 讀取 |
| **Google Drive** *（進階）* | 暫存後上傳 | 一鍵匯入個人 Google 桌面應用程式 OAuth `client_secret_*.json` + PKCE 瀏覽器登入*（避免開源專案無法負擔的年度付費 CASA 審查）* |
| **本機資料夾** | 直接或暫存 | 本機目錄虛擬磁碟機對應，並支援嚴格唯讀掛載模式 |

👉 **雲端硬碟一分鐘設定與排錯（Dropbox `Team Scopes` / Redirect URI 注意事項、OneDrive、Google Drive 及 MEGA 串接）：** [Cloud Drive & OAuth Setup Guide (English)](./docs/cloud-drive-setup.md)

---

## 團隊共享檔案鎖與衝突保護

與同事共用同一個 NAS 資料夾 — 即使 4–5 位成員都使用 **完全相同的 WebDAV 帳號** 登入，也能安心協作避免覆寫：

- **依電腦區分編輯者 & 自訂顯示名稱：** 自動以 `Windows使用者名稱@電腦名稱` 標記鎖定持有人，亦可於主畫面 **`工具 → 共享檔案鎖顯示名稱`** 自訂友善名稱（例如 `陳小明 - 設計`）。
- **自動轉為唯讀與編輯者提示：** 在磁碟機設定開啟 **`共享檔案鎖`** 後，其他人開啟編輯中的檔案將自動呈現唯讀，並透過系統匣通知顯示目前編輯者，亦可從 **`已鎖定檔案`** 選單檢視或強制解鎖。
- **依協定自動切換機制：** 於 Synology、QNAP、Nextcloud、Apache 等標準伺服器自動採用 RFC 4918 Class 2 伺服器鎖定；於 Class-1 WebDAV (Nginx)、SFTP、SMB、FTP、NFS 與雲端硬碟則自動切換為具逾時回收機制的輕量隱藏鎖定檔。
- **常駐衝突副本備份 & 團隊範本匯出：** 即使關閉鎖定（或有人透過網頁／手機同時修改），VeloMount 仍會保護原始檔案，並將衝突寫入另存為 `file (conflict - PCName - Timestamp).ext`。透過 **`工具 → 匯出／匯入設定檔`** 可一鍵將不含密碼與權杖的 JSON 設定範本分享給全團隊。

👉 **詳細通知說明與常見問題：** [Shared File Locking & Conflict Guide (English)](./docs/shared-file-locking.md)

---

## 永久 SSD 區塊快取（L2 快取）

可選擇性將內建 NVMe 剩餘空間或 Thunderbolt／USB 外接 SSD 設為全域共用 **永久 SSD 區塊快取**，讓 11 種通訊協定的重複讀取全面提速至本機 SSD 水準：

- **雙區對齊區塊池 + L1/L2 `S3-FIFO` + 零複製：** 僅快取實際讀過的 `256 KiB` / `4 MiB` 區塊於 `<= 256 MiB` exFAT/NTFS 安全容器中，具備零複製尾端讀取（繞過 OS 快取之 `FILE_FLAG_NO_BUFFERING` Cold Direct I/O 實測：內建 NVMe **`3,680–3,840 MiB/s`** / Thunderbolt 外接 SSD **`2,380–2,400 MiB/s`**）、雙執行緒並行寫入、上傳後 Write-Through，以及面對大檔掃描仍 `100%` 保留熱門工作檔案的抗污染能力。
- **三段壽命預設與選擇性加密：** 提供 **`高效能`**、**`平衡（建議）`**、**`護碟 (2-Hit)`** *（減少高達 `81.7%` SSD 寫入損耗 TBW）*，並支援硬體加速 **`AES-256-GCM`** 加密（AES-NI CPU 上 Cold 額外開銷僅 `0.9–4.2%`）。
- **外接 SSD 熱拔除容錯與自動縮容：** 拔除隨身 SSD 時自動無縫回退至記憶體快取、不中斷任何掛載，插回後自動恢復；當主機磁碟空間吃緊時會自動縮減尾端 `256 MiB` 容器歸還空間給 Windows。*（建議將快取放在與 `C:` 系統碟分離的次要或外接 SSD。）*

👉 **適用族群、硬體建議、設定步驟與 FAQ：** [Persistent SSD Block Cache Guide (English)](./docs/ssd-block-cache.md)

---

## 效能實測重點

以下數據皆可透過 `cargo run --release -p velomount-core --example sftp_mount -- --bench --size-mib 64` 重現（完整 LAN/WAN 數據表、多協定 Wi-Fi 區網實測與加密調校建議請參閱 [docs/benchmarks.md](./docs/benchmarks.md)）：

| 指標 / 工作負載 | 實測結果 | 關鍵工程設計 |
| --- | ---: | --- |
| **系統匣待機常駐記憶體** | **`2.7 ~ 3.4 MiB`** | 隨開隨建 Win32 `DestroyWindow` + Working Set 釋放 |
| **傳輸中記憶體用量 (Working Set)** | **`~35.9 MiB`** | 嚴格位元組上限 LRU `ChunkCache` |
| **LAN (`0 ms`, 本機迴路合成) 循序讀取 (`VFS + RA`, 64K IRP)** | **`259.66 MiB/s`** | 零複製 `Arc<Vec<u8>>` 區塊 + 多 TCP 預讀 |
| **WAN (`30 ms` RTT, 合成代理) 循序讀取 (`VFS + RA`)** | **`74.18 MiB/s`** *（相較逐次 `9.91` 達 **`7.5×`**）* | 64 深度 Raw `SSH_FXP_READ` 管線化 + 3 條 Data TCP 通道 |
| **滿載傳輸期間並行 `stat` 延遲** | **`p50 0.39 ms`** *(LAN 合成)* / **`0 ms` HoL 阻塞** *(WAN 合成)* | 物理隔離的 Metadata 專屬 TCP+SSH 通道 |
| **Cold 隨機搜尋 (`16×64K`, 不同 4M 區塊)** | **`0.009 s`** *(LAN 合成，快 **`42.4×`**)* / **`30.6 ms`** *(Wi-Fi HTTPS 實測)* | 自適應 `256 KiB` 子區塊抓取（網路流量減少 `16×`） |
| **小檔 `30×32K` 寫入 → 立即讀取** | **`0.0001 s`** *(遠端讀取 0 次)* | 經遠端驗證之 Write-Through 區塊快取 |

---

## 專案工作區結構

| Crate | 路徑 | 安全性模型 | 職責 |
| --- | --- | --- | --- |
| **`winfsp-dl`** | [`crates/winfsp-dl`](./crates/winfsp-dl/README.md) | 隔離 FFI + `catch_unwind` | 可獨立發布的 Zero-SDK、零相依 WinFsp Native API 動態載入器與安全 Rust `FileSystem` Trait |
| **`velomount-core`** | [`crates/velomount-core`](./crates/velomount-core) | `#![forbid(unsafe_code)]` | 防凍結 VFS、中繼資料／負快取、並行信號量、自適應 2 階段區塊快取 + Write-Through、暫存上傳佇列與全部 11 種協定後端 |
| **`velomount-app`** | [`crates/velomount-app`](./crates/velomount-app) | `catch_wndproc` 保護 | 原生 Win32 系統匣主程式、隨開隨建 Win11 Fluent 雙視圖 GUI、Windows DPAPI 憑證保存庫、系統匣通知與開機自動啟動整合 |

---

## 支援語言

- **English** (`en.json`, 預設備援)
- **한국어 / Korean** (`ko.json`)
- **日本語 / Japanese** (`ja.json`)
- **简体中文 / Simplified Chinese** (`zh-CN.json`)
- **繁體中文 / Traditional Chinese** (`zh-TW.json`)

VeloMount 啟動時會自動偵測您的 Windows 顯示語言，並可隨時從主畫面右下角語言選單（`自動 / English / 한국어 / 日本語 / 简体中文 / 繁體中文`）即時切換。未使用的語言採延遲載入設計，不會額外佔用待機記憶體。新增語系只需翻譯 [`crates/velomount-app/locales/`](./crates/velomount-app/locales/) 內的單一 JSON 檔案，歡迎提交翻譯 PR！

---

## 意見回饋與社群

VeloMount 仰賴真實 NAS、自架伺服器與雲端儲存使用者的回饋持續進化，哪怕只是短短一句心得都非常珍貴！

- **💬 [10 秒快速一句回饋](https://github.com/fail-gonghack/VeloMount/issues/new?template=quick_feedback.yml)** — 歡迎分享您測試的 NAS／伺服器型號、好用之處或卡住的地方*（繁體中文、簡體中文、英文、韓文、日文皆歡迎）*。
- **💡 [GitHub Discussions（問答與點子交流）](https://github.com/fail-gonghack/VeloMount/discussions)** — 詢問設定問題、分享調校技巧或為許願功能按讚投票。
- **🐛 [回報 Bug](https://github.com/fail-gonghack/VeloMount/issues/new?template=bug_report.yml)** / **✨ [功能建議](https://github.com/fail-gonghack/VeloMount/issues/new?template=feature_request.yml)** — 也可直接從 VeloMount 主畫面右上角 **`回饋`** 按鈕、系統匣選單或 `關於 VeloMount` 視窗開啟。
- **🌍 歡迎貢獻多國語系翻譯：** 只需在 [`crates/velomount-app/locales/`](./crates/velomount-app/locales/) 新增一個 JSON 檔案即可支援新語言。

---

## 安全性政策

完整安全架構說明、實際 TLS 憑證驗證截圖與私密漏洞回報流程，請參閱 [SECURITY.md](./SECURITY.md)（[한국어](./SECURITY.ko.md)）。

---

## 從原始碼建置

### 前置需求
- Windows 10/11 x64
- Rust **`1.95+`**（`x86_64-pc-windows-msvc` 搭配 Visual Studio Build Tools，**或** `x86_64-pc-windows-gnullvm` 並將 `ring` 所需的 LLVM-MinGW 加入 `PATH`）
- 編譯與執行單元測試 **完全不需要 WinFsp SDK** 或 `LLVM/libclang` (`bindgen`)。

### 建置與測試指令
```powershell
# 靜態檢查（零警告）與單元測試（未安裝 WinFsp 亦可執行）
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked

# 建置 Release 執行檔 (target\release\velomount.exe)
cargo build --release --locked -p velomount-app

# 執行真實 WinFsp 端對端自我測試（需先安裝 WinFsp）
.\target\release\velomount.exe --self-test 2>&1 | Out-String
cargo run -p winfsp-dl --example memfs -- --self-test
cargo run -p velomount-core --example velo_mount -- --self-test
cargo run -p velomount-core --example sftp_mount -- --self-test

# 執行可重現的 LAN/WAN SFTP 演算法基準測試
cargo run --release -p velomount-core --example sftp_mount -- --bench --size-mib 64

# 稽核授權／安全不變量、更新 THIRD_PARTY_NOTICES.txt 並於 dist\ 打包發布檔案
.\scripts\package-release.ps1
```

---

## 授權與第三方聲明

本儲存庫內所有原始碼均依 **Apache License, Version 2.0** (`Apache-2.0`) 授權釋出。詳情請見 [LICENSE](./LICENSE) 與 [THIRD_PARTY_NOTICES.txt](./THIRD_PARTY_NOTICES.txt)。

VeloMount 不會捆綁 WinFsp 執行檔，而是在執行階段動態載入 (`LoadLibraryExW`) 使用者自行安裝的 **WinFsp** 執行階段，並依 WinFsp **GPLv3 FLOSS Special Exception** 條款附註以下著作權聲明：

> WinFsp - Windows File System Proxy, Copyright (C) Bill Zissimopoulos (https://github.com/winfsp/winfsp)

**下游與商業／閉源採納注意事項：** 雖然 VeloMount 與 `winfsp-dl` 本身採用 `Apache-2.0` 授權，但 WinFsp 的 GPLv3 FLOSS Special Exception **僅適用於以符合資格之自由及開源軟體 (FOSS) 授權散佈的專案**，明確排除與專有／閉源軟體結合。若您 Fork VeloMount 或將 `winfsp-dl` 整合至閉源／商業產品並連結 WinFsp，您必須另行向 WinFsp 作者取得 **WinFsp Commercial License**。
