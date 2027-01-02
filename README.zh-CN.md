# VeloMount

[English](./README.md) | [한국어](./README.ko.md) | [日本語](./README.ja.md) | **简体中文** | [繁體中文](./README.zh-TW.md) | [更新日志 (Changelog)](./CHANGELOG.md)

[![CI](https://github.com/fail-gonghack/VeloMount/actions/workflows/ci.yml/badge.svg)](https://github.com/fail-gonghack/VeloMount/actions/workflows/ci.yml)
[![下载最新版本](https://img.shields.io/github/v/release/fail-gonghack/VeloMount?color=0078D4&label=download)](https://github.com/fail-gonghack/VeloMount/releases/latest)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](./LICENSE)
[![Platform: Windows x64](https://img.shields.io/badge/platform-Windows%2010%2F11%20x64-0078D4.svg)](#新手-3-步快速安装)
[![支持语言: English, 한국어, 日本語, 简体中文, 繁體中文](https://img.shields.io/badge/languages-English%20%7C%20한국어%20%7C%20日本語%20%7C%20简体中文%20%7C%20繁體中文-109E60.svg)](#支持语言)
[![意见反馈与讨论](https://img.shields.io/badge/feedback-Issues%20%26%20Discussions-8A2BE2.svg)](#反馈与社区)

**VeloMount** 是一款使用 Rust 为 Windows 原生打造的纯净无广告、超轻量开源 (`Apache-2.0`) 远程存储虚拟驱动器挂载工具。

**支持语言：** **简体中文**、**English**、**한국어**、**日本語**、**繁體中文** — 启动时自动识别您的 Windows 显示语言，也可在主界面右下角菜单中实时切换（无需重启）。

它通过原生 UTF-16 **WinFsp API** 直接与 Windows 内核对接 — 彻底省去 POSIX FUSE 转换层、臃肿的浏览器前端框架、订阅付费墙以及 Windows 资源管理器卡死问题 — 托盘常驻待机内存仅 **`~3.4 MiB`**。

| 纯净无广告主界面（托盘常驻 `~3.4 MiB`） | 挂载前一键测试连接 & Win11 Fluent 原生设置 |
| :---: | :---: |
| ![VeloMount Drive Dashboard](./docs/assets/dashboard-en.png) | ![VeloMount Drive Settings](./docs/assets/edit-profile-en.png) |

---

## 新手 3 步快速安装

无需任何命令行操作 — 动动鼠标 1 分钟即可上手。

**第 1 步：安装 WinFsp（仅首次需要）**
要在 Windows 资源管理器中将远程目录映射为本地盘符，请先安装免费开源的 **WinFsp** 运行库。
👉 打开 [WinFsp 官方下载页](https://winfsp.dev/rel/)，下载最新的 `.msi` 安装包并双击运行，点击 **Next → Install** 即可。*（VeloMount 不捆绑 WinFsp 二进制文件；即使跳过此步直接运行，软件也会弹窗引导安装，装完后无需重启即可直接挂载。）*

**第 2 步：下载并运行 VeloMount**
👉 前往 [VeloMount Releases 页面](https://github.com/fail-gonghack/VeloMount/releases/latest) 任选其一：
- **标准安装包（推荐）：** 运行 `velomount-v0.1.11-windows-x64-setup.exe` 按向导安装*（默认安装至当前用户目录，无需管理员 UAC 权限）*。
- **绿色便携版 (Portable ZIP)：** 解压 `velomount-v0.1.11-windows-x64-portable.zip` 到任意文件夹，双击 `velomount.exe` 即可使用。

> **弹出蓝色的“Windows 已保护你的电脑”(SmartScreen) 提示？**
> 早期非营利开源版本尚未购买昂贵的 EV 代码签名证书，Windows 可能会显示标准安全提醒。点击左侧的 **`更多信息`**，然后点击 **`仍要运行`** 即可正常启动。

**第 3 步：连接您的远程驱动器**
1. 启动 VeloMount 后会直接打开主界面*（自动匹配您的 Windows 系统语言：简体中文、繁体中文、英文、韩文或日文，也可在右下角语言菜单随时切换；开机自动启动时以 `--minimized` 静默驻留托盘）*。
2. 点击 **`+ 添加驱动器`**，选择协议类型（SFTP、NAS SMB/WebDAV、OneDrive、S3 等）并填写服务器与账号信息。
3. 点击 **`测试连接`** 确认配置无误，再点击 **`保存并连接`** — 新的驱动器便会带着 VeloMount 专属图标立即出现在资源管理器中！
   *（点击右上角 `×` 关闭窗口不会断开任何驱动器，VeloMount 会在系统托盘静默运行；随时点击或右键托盘图标即可重新打开主界面、连接/断开、刷新缓存或管理文件锁。）*

<details>
<summary>可选：终端 (<code>winget</code>) 安装与 SHA-256 校验</summary>

使用 `winget` 安装 WinFsp：
```powershell
winget install -e --id WinFsp.WinFsp
```

对比发布页 `SHA256SUMS.txt` 校验下载文件的完整性：
```powershell
Get-FileHash .\velomount-v0.1.11-windows-x64-portable.zip -Algorithm SHA256
```

</details>

---

## 技术架构与核心优势

| 层级 | 采用技术 | 核心优势 |
| --- | --- | --- |
| **内核桥接层** | 自研 **`winfsp-dl`**（Zero-SDK、零外部依赖 Rust FFI） | 直接以原生 UTF-16 对接 `FSP_FILE_SYSTEM_INTERFACE`（无 POSIX FUSE 转换层）。无需 WinFsp SDK (`.h`/`.lib`) 或 `bindgen`，纯 `cargo build` 即可编译；所有 C 回调均由 `catch_unwind` 隔离保护。 |
| **VFS 与缓存引擎** | **`velomount-core`** (`#![forbid(unsafe_code)]`) | 100% 内存安全虚拟文件系统，彻底隔离网络延迟防止资源管理器假死：探索杂讯负缓存（`desktop.ini`/`Thumbs.db` 远程 RPC `0` 次）、缩略图风暴并发信号量、**自适应 2 级分块缓存**（随机定位 `256 KiB` → 顺序读取自动升级 `4 MiB` + 预读）、以及刷盘校验后的小文件 Write-Through 缓存（`<= 1 MiB`）。 |
| **桌面与托盘界面** | 纯 **Win32** + **`dwmapi.dll`** + **`gdiplus.dll`** | 零 Electron、零 WebView2、无内嵌字体或臃肿框架。原生 Windows 11 Fluent 双视图设计（运行时探测系统 `Segoe Fluent Icons` / `Segoe MDL2 Assets`、按语言自动匹配 `Microsoft YaHei UI` / `Segoe UI` / `Malgun Gothic` / `Yu Gothic UI` / `Microsoft JhengHei UI` 字体、按配置独立选择网络驱动器/本地磁盘挂载模式、深浅色实时同步、自绘 Fluent 弹出菜单、远程文件夹浏览器、实时传输速率与上传进度、纯内存活动日志、mDNS 局域网发现，以及基于 [`crates/velomount-app/locales/`](./crates/velomount-app/locales/) 的 5 语种按需懒加载切换）。关闭设置窗口即彻底销毁窗体 (`DestroyWindow`)，保持驱动器挂载的同时常驻内存回落至 **`~3.4 MiB`**。 |
| **协议与加密** | 纯 Rust **`russh 0.67+`**、**`rustls 0.23`**、**`ring`**、**`Apache OpenDAL 0.60`** | 元数据与数据传输物理隔离的 **Dual-Plane 流水线 SFTP**（64 深度 Raw `SSH_FXP_READ`/`WRITE`、`AES-256-GCM` 默认 + 低配服务器 `ChaCha20` 模式），内置零外部 C 库的纯 Rust 原生 **Microsoft Graph v1.0 OneDrive**、**Dropbox HTTP API v2**、**SMB 2.1/3.0** 与 **NFS v3** 客户端。统一采用经审计的 `ring` 加密栈 — 无 OpenSSL、无 `aws-lc-rs`，全部 316 个依赖包中 **0 个 Copyleft 协议**。 |
| **凭据与主机安全** | **Windows DPAPI** + **`zeroize`** + **TOFU / SHA-256 指纹固定** | 磁盘 (`%APPDATA%\VeloMount\profiles.json`) 绝不保存任何明文密码、私钥或令牌，仅以 Windows DPAPI 密文存储。禁止盲目 `accept-all` 模式；SSH 多数据通道强制执行 Anti-Split-MITM 主机密钥固定；自动拦截恶意远程文件名 (`..`, ADS, `CON`/`NUL`) 与 FTP Bounce SSRF。 |

---

## 支持协议（11 种）

全部 11 种存储后端集成在单个 `~16.9 MiB` 独立可执行文件中（便携版 ZIP 仅 `7.4 MiB`）：

| 协议 | 写入模型 | 主要特性 |
| --- | --- | --- |
| **SFTP** | 直接随机写入 | Dual-Plane TCP+SSH 隔离、64 深度 Raw 流水线、`AES-256-GCM` 默认 + `低配服务器` (`ChaCha20`) 模式、TOFU / `known_hosts` / SHA-256 固定、断线透明自动重连 |
| **SMB 2.1 / 3.0 / 3.0.2** | 直接随机写入 | 纯 Rust 用户态客户端（NTLMv2 + HMAC-SHA256 / AES-128-CMAC 签名）、**支持自定义非 445 端口（如 `:4450`）**、**同一服务器同时挂载多个账号**（绕过 Windows 错误 1219） |
| **NFS v3** | 直接随机写入 | 纯 Rust 用户态 ONC-RPC / Portmapper / MOUNTv3 / NFSv3 — **Windows 家庭版无需额外系统组件即可使用** |
| **WebDAV / WebDAVS** | 暂存后上传 | 兼容群晖、威联通、Nextcloud、ownCloud、科研云盘；Basic、Bearer 及 **RFC 7616 HTTP Digest** 认证；局域网自签名 HTTPS (TOFU / SHA-256 固定)；**RFC 4918 Class 2 共享文件锁**与 `If-Match` 冲突副本保护 |
| **FTP / FTPES / FTPS** | 暂存后上传 | 明文、Explicit TLS (`AUTH TLS` + `PROT P`)、Implicit TLS；`REST` 分段读取（免整文件下载）、FTP Bounce SSRF 防御、`UTF-8` + `CP949 (EUC-KR)` 自动兼容 |
| **HTTP / HTTPS 网页目录** | 只读 | 挂载 Apache、Nginx (HTML/JSON)、lighttpd、Caddy 或 Python 目录索引 (Autoindex)，支持 HTTP `Range` 随机定位读取 |
| **S3 / MinIO / R2 / B2** | 暂存后上传 | AWS SigV4、虚拟文件夹支持、8 MiB 流式分片上传、服务端 `CopyObject` 重命名、自建 MinIO 自定义 TLS 固定/TOFU |
| **Microsoft OneDrive** | 暂存后上传 | 纯 Rust 原生 Microsoft Graph v1.0 客户端（个人版与企业版均支持）、RFC 8252 + RFC 7636 Public Client PKCE 登录与 DPAPI Refresh Token 自动轮换保存、6.25 MiB 流式上传会话、1-RTT 预签名 CDN Range 读取 |
| **Dropbox** | 暂存后上传 | 纯 Rust 原生 Dropbox HTTP API v2 客户端、RFC 8252 + RFC 7636 PKCE 浏览器登录与离线自动续期、安全 Unicode 标头转义、8 MiB 流式上传、直连 1-RTT HTTP `Range` 读取 |
| **Google Drive** *（高级）* | 暂存后上传 | 一键导入个人 Google 桌面应用 OAuth `client_secret_*.json` + PKCE 浏览器登录*（规避开源项目难以承担的年度付费 CASA 审计）* |
| **本地文件夹** | 直接或暂存 | 本地目录映射为虚拟驱动器，支持严格只读挂载模式 |

👉 **云盘 1 分钟配置与排错指南（Dropbox `Team Scopes` / Redirect URI 常见坑、OneDrive、Google Drive 以及通过 `MEGAcmd` / S4 接入 MEGA）：** [Cloud Drive & OAuth Setup Guide (English)](./docs/cloud-drive-setup.md)

---

## 团队共享文件锁与冲突保护

与团队成员共用同一个 NAS 文件夹 — 即使 4–5 人使用 **完全相同的 WebDAV 账号** 登录，也能安心协作避免互相覆盖：

- **按电脑区分编辑者 & 自定义显示名称：** 自动以 `Windows用户名@计算机名` 标识锁持有人，也可在主界面 **`工具 → 共享文件锁显示名称`** 自定义友好名称（例如 `张三 - 研发`）。
- **自动只读保护与编辑者提醒：** 在驱动器设置开启 **`共享文件锁`** 后，他人正在编辑的文件将自动以只读方式打开，并通过托盘通知显示当前编辑者，还可在 **`已锁定文件`** 菜单中查看或强制解锁。
- **按协议自动切换机制：** 在群晖、威联通、Nextcloud、Apache 等标准服务器上自动使用 RFC 4918 Class 2 服务端锁；在 Class-1 WebDAV (Nginx)、SFTP、SMB、FTP、NFS 和云盘上自动回退为带超时自动回收的轻量级隐藏锁文件。
- **常驻冲突副本备份 & 团队模板分享：** 即使关闭了文件锁（或有人通过网页/手机端同时编辑），VeloMount 依然会保护原文件，并将冲突修改另存为 `file (conflict - PCName - Timestamp).ext`。通过 **`工具 → 导出/导入配置`** 可一键向团队分享不含密码与令牌的安全 JSON 模板。

👉 **详细通知说明与常见问题：** [Shared File Locking & Conflict Guide (English)](./docs/shared-file-locking.md)

---

## 持久化 SSD 块缓存（L2 缓存）

可将内置 NVMe 剩余空间或雷电/USB 外置 SSD 设为全局共享的 **持久化 SSD 块缓存**，让全部 11 种协议的重复读取都达到本地 SSD 速度：

- **双区对齐容器 + L1/L2 `S3-FIFO` + 零拷贝：** 仅缓存实际读取过的 `256 KiB` / `4 MiB` 数据块于 `<= 256 MiB` exFAT/NTFS 安全容器中，支持零拷贝尾部读取（绕过系统缓存的 `FILE_FLAG_NO_BUFFERING` Cold Direct I/O 实测：内置 NVMe **`3,680–3,840 MiB/s`** / 雷电外置 SSD **`2,380–2,400 MiB/s`**）、双线程并行写入、上传后 Write-Through，以及在大文件扫描下 `100%` 保留热点工作集的抗污染能力。
- **三档护盘预设与可选加密：** 提供 **`高性能`**、**`均衡（推荐）`**、**`护盘 (2-Hit)`** *（降低高达 `81.7%` SSD 写入损耗 TBW）*，并支持硬件加速 **`AES-256-GCM`** 加密（AES-NI CPU 上 Cold 额外开销仅 `0.9–4.2%`）。
- **外置 SSD 热拔出容错与自动缩容：** 拔出移动 SSD 时自动无缝回退到内存缓存而不中断挂载，插回后自动恢复；主机磁盘余量不足时自动收缩尾部 `256 MiB` 容器并将空间归还 Windows。*（建议将缓存目录放在与 `C:` 系统盘分离的副盘或外置 SSD 上。）*

👉 **适用场景、硬件建议、配置步骤与 FAQ：** [Persistent SSD Block Cache Guide (English)](./docs/ssd-block-cache.md)

---

## 性能实测亮点

以下全部数据均可通过 `cargo run --release -p velomount-core --example sftp_mount -- --bench --size-mib 64` 复现（完整 LAN/WAN 表格、多协议 Wi-Fi 局域网实测与加密调优建议见 [docs/benchmarks.md](./docs/benchmarks.md)）：

| 指标 / 工作负载 | 实测结果 | 关键工程设计 |
| --- | ---: | --- |
| **托盘待机常驻内存** | **`2.7 ~ 3.4 MiB`** | 按需创建 Win32 窗口 + `DestroyWindow` 彻底释放与工作集修剪 |
| **传输中内存占用 (Working Set)** | **`~35.9 MiB`** | 严格字节上限 LRU `ChunkCache` |
| **LAN (`0 ms`, 本机回环合成) 顺序读取 (`VFS + RA`, 64K IRP)** | **`259.66 MiB/s`** | 零拷贝 `Arc<Vec<u8>>` 分块 + 多 TCP 预读 |
| **WAN (`30 ms` RTT, 合成代理) 顺序读取 (`VFS + RA`)** | **`74.18 MiB/s`** *（相较逐包 `9.91` 达 **`7.5×`**）* | 64 深度 Raw `SSH_FXP_READ` 流水线 + 3 条 Data TCP 通道 |
| **满载传输期间并发 `stat` 延迟** | **`p50 0.39 ms`** *(LAN 合成)* / **`0 ms` 队头阻塞** *(WAN 合成)* | 物理隔离的 Metadata 专用 TCP+SSH 通道 |
| **Cold 随机定位 (`16×64K`, 不同 4M 分块)** | **`0.009 s`** *(LAN 合成，快 **`42.4×`**)* / **`30.6 ms`** *(Wi-Fi HTTPS 实测)* | 自适应 `256 KiB` 子块抓取（网络流量减少 `16×`） |
| **小文件 `30×32K` 写入 → 立即读取** | **`0.0001 s`** *(远程读取 0 次)* | 经远程确认后的 Write-Through 分块缓存 |

---

## 工作区结构

| Crate | 路径 | 安全模型 | 职责 |
| --- | --- | --- | --- |
| **`winfsp-dl`** | [`crates/winfsp-dl`](./crates/winfsp-dl/README.md) | 隔离 FFI + `catch_unwind` | 可独立发布的 Zero-SDK、零依赖 WinFsp Native API 动态加载器与安全 Rust `FileSystem` Trait |
| **`velomount-core`** | [`crates/velomount-core`](./crates/velomount-core) | `#![forbid(unsafe_code)]` | 防假死 VFS、元数据/负缓存、并发信号量、自适应 2 级分块缓存 + Write-Through、暂存上传队列与全部 11 种协议后端 |
| **`velomount-app`** | [`crates/velomount-app`](./crates/velomount-app) | `catch_wndproc` 保护 | 原生 Win32 系统托盘宿主、按需 Win11 Fluent 双视图 GUI、Windows DPAPI 凭据库、托盘通知与开机自启管理 |

---

## 支持语言

- **English** (`en.json`, 默认回退)
- **한국어 / Korean** (`ko.json`)
- **日本語 / Japanese** (`ja.json`)
- **简体中文 / Simplified Chinese** (`zh-CN.json`)
- **繁體中文 / Traditional Chinese** (`zh-TW.json`)

VeloMount 启动时会自动检测 Windows 显示语言，并可随时在主界面右下角语言菜单（`自动 / English / 한국어 / 日本語 / 简体中文 / 繁體中文`）中实时切换。未使用的语言采用懒加载机制，不额外占用待机内存。新增语言只需翻译 [`crates/velomount-app/locales/`](./crates/velomount-app/locales/) 下的单个 JSON 文件，欢迎提交翻译 PR！

---

## 反馈与社区

VeloMount 根据真实 NAS、家庭实验室与云存储用户的反馈持续迭代，哪怕一句话的使用体验都非常有帮助！

- **💬 [10 秒一句话快速反馈](https://github.com/fail-gonghack/VeloMount/issues/new?template=quick_feedback.yml)** — 欢迎分享您测试的 NAS/服务器型号、好用的地方或遇到的痛点*（简体中文、繁体中文、英文、韩文、日文均欢迎）*。
- **💡 [GitHub Discussions（问答与想法交流）](https://github.com/fail-gonghack/VeloMount/discussions)** — 咨询配置问题、分享调优技巧或为新功能投票。
- **🐛 [报告 Bug](https://github.com/fail-gonghack/VeloMount/issues/new?template=bug_report.yml)** / **✨ [功能建议](https://github.com/fail-gonghack/VeloMount/issues/new?template=feature_request.yml)** — 也可直接从 VeloMount 主界面右上角 **`反馈`** 按钮、托盘菜单或 `关于 VeloMount` 窗口打开。
- **🌍 欢迎贡献多语言翻译：** 只需在 [`crates/velomount-app/locales/`](./crates/velomount-app/locales/) 中新增一个 JSON 文件即可支持新语言。

---

## 安全策略

完整安全架构说明、实际 TLS 证书验证截图以及私密漏洞报告流程，请参阅 [SECURITY.md](./SECURITY.md)（[한국어](./SECURITY.ko.md)）。

---

## 从源码构建

### 环境要求
- Windows 10/11 x64
- Rust **`1.95+`**（`x86_64-pc-windows-msvc` 配合 Visual Studio Build Tools，**或** `x86_64-pc-windows-gnullvm` 并将 `ring` 所需的 LLVM-MinGW 加入 `PATH`）
- 编译与运行单元测试 **完全不需要 WinFsp SDK** 或 `LLVM/libclang` (`bindgen`)。

### 常用命令
```powershell
# 静态检查（零警告）与单元测试（未安装 WinFsp 也可运行）
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked

# 构建 Release 可执行文件 (target\release\velomount.exe)
cargo build --release --locked -p velomount-app

# 运行真实 WinFsp 端到端自检（需已安装 WinFsp）
.\target\release\velomount.exe --self-test 2>&1 | Out-String
cargo run -p winfsp-dl --example memfs -- --self-test
cargo run -p velomount-core --example velo_mount -- --self-test
cargo run -p velomount-core --example sftp_mount -- --self-test

# 运行可复现的 LAN/WAN SFTP 算法基准测试
cargo run --release -p velomount-core --example sftp_mount -- --bench --size-mib 64

# 审计协议/安全不变量、更新 THIRD_PARTY_NOTICES.txt 并在 dist\ 打包发布产物
.\scripts\package-release.ps1
```

---

## 开源协议与第三方声明

本仓库内所有源代码均基于 **Apache License, Version 2.0** (`Apache-2.0`) 开源。详情请参阅 [LICENSE](./LICENSE) 与 [THIRD_PARTY_NOTICES.txt](./THIRD_PARTY_NOTICES.txt)。

VeloMount 不会捆绑 WinFsp 二进制文件，而是在运行时通过 `LoadLibraryExW` 动态链接用户自行安装的 **WinFsp** 运行库，并根据 WinFsp 的 **GPLv3 FLOSS Special Exception** 条款包含以下版权声明：

> WinFsp - Windows File System Proxy, Copyright (C) Bill Zissimopoulos (https://github.com/winfsp/winfsp)

**下游与商业/闭源集成注意事项：** 尽管 VeloMount 与 `winfsp-dl` 本身采用 `Apache-2.0` 协议，但 WinFsp 的 GPLv3 FLOSS Special Exception **仅适用于以符合条件的自由/开源软件 (FOSS) 协议分发的项目**，明确排除与专有/闭源软件结合。如果您 Fork VeloMount 或将 `winfsp-dl` 集成到闭源/商业产品并链接 WinFsp，您必须另行向 WinFsp 作者获取 **WinFsp Commercial License**。
