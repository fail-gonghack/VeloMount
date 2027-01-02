# VeloMount

**English** | [한국어](./README.ko.md) | [日本語](./README.ja.md) | [简体中文](./README.zh-CN.md) | [繁體中文](./README.zh-TW.md) | [Changelog](./CHANGELOG.md)

[![CI](https://github.com/fail-gonghack/VeloMount/actions/workflows/ci.yml/badge.svg)](https://github.com/fail-gonghack/VeloMount/actions/workflows/ci.yml)
[![Download Latest](https://img.shields.io/github/v/release/fail-gonghack/VeloMount?color=0078D4&label=download)](https://github.com/fail-gonghack/VeloMount/releases/latest)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](./LICENSE)
[![Platform: Windows x64](https://img.shields.io/badge/platform-Windows%2010%2F11%20x64-0078D4.svg)](#easy-3-step-setup-for-beginners)
[![Languages: English, Korean, Japanese, Simplified Chinese, Traditional Chinese](https://img.shields.io/badge/languages-English%20%7C%20한국어%20%7C%20日本語%20%7C%20简体中文%20%7C%20繁體中文-109E60.svg)](#supported-languages)
[![Feedback & Discussions](https://img.shields.io/badge/feedback-Issues%20%26%20Discussions-8A2BE2.svg)](#feedback--community)

**VeloMount** is an ultra-lightweight, ad-free, open-source (`Apache-2.0`) remote storage drive mounter built natively for Windows in Rust.

**Supported Languages:** **English**, **Korean (한국어)**, **Japanese (日本語)**, **Simplified Chinese (简体中文)**, **Traditional Chinese (繁體中文)** — automatically detected from your Windows UI language, with instant in-app switching (no restart required).

It connects directly to the Windows kernel via the native UTF-16 **WinFsp** API — eliminating POSIX FUSE translation layers, browser-based UI bloat, subscription walls, and Windows Explorer freezes — while keeping idle tray memory at **`~3.4 MiB`**.

| Ad-Free Drive Dashboard (`~3.4 MiB` Idle Tray RAM) | Pre-Mount Connection Test & Win11 Fluent Settings |
| :---: | :---: |
| ![VeloMount Drive Dashboard](./docs/assets/dashboard-en.png) | ![VeloMount Drive Settings](./docs/assets/edit-profile-en.png) |

---

## Easy 3-Step Setup (For Beginners)

No terminal commands required — get started in under a minute with mouse clicks.

**Step 1. Install WinFsp (One-Time Setup)**
To display remote folders as drive letters in Windows Explorer, install the free open-source **WinFsp** runtime first.
👉 Open the [official WinFsp download page](https://winfsp.dev/rel/), download the latest `.msi` installer, double-click it, and click **Next → Install**. *(VeloMount never bundles WinFsp binaries; if you skip this step, VeloMount will guide you to install it and can mount immediately afterward without restarting.)*

**Step 2. Download & Run VeloMount**
👉 Go to the [VeloMount Releases page](https://github.com/fail-gonghack/VeloMount/releases/latest) and choose either option:
- **Standard Installer (Recommended):** Run `velomount-v0.1.11-windows-x64-setup.exe` and follow the wizard *(installs per-user by default — no administrator UAC prompt needed)*.
- **Portable ZIP (No Install):** Extract `velomount-v0.1.11-windows-x64-portable.zip` anywhere and double-click `velomount.exe`.

> **Seeing a blue "Windows protected your PC" (SmartScreen) popup?**
> Early open-source releases are not signed with a paid EV certificate yet, so Windows may show a standard warning. Click **More info** on the left, then click **Run anyway**.

**Step 3. Connect Your Drive**
1. Launching VeloMount opens the main Dashboard window directly *(matching your Windows UI language — English, Korean, Japanese, Simplified Chinese, or Traditional Chinese — with instant switching from the bottom-right Language selector; Windows logon auto-start uses `--minimized` to stay quietly in the tray)*.
2. Click **Add Drive**, select your service (SFTP, NAS SMB/WebDAV, OneDrive, S3, etc.), and enter your server/account details.
3. Click **Test Connection** to verify connectivity, then click **Save & Connect** — your new drive will appear immediately in File Explorer with VeloMount's drive icon!
   *(Closing the window with `X` does not disconnect your drives; VeloMount stays quietly in the tray, and you can reopen the Dashboard, connect/disconnect, refresh caches, or manage locks anytime from the tray icon.)*

<details>
<summary>Optional: Terminal (<code>winget</code>) installation &amp; SHA-256 checksum verification</summary>

Install WinFsp via `winget`:
```powershell
winget install -e --id WinFsp.WinFsp
```

Verify your downloaded VeloMount archive or installer against `SHA256SUMS.txt` from the release page:
```powershell
Get-FileHash .\velomount-v0.1.11-windows-x64-portable.zip -Algorithm SHA256
```

</details>

---

## Built With & Architectural Advantages

| Layer | Technology | Why It Matters |
| --- | --- | --- |
| **Kernel Bridge** | Custom **`winfsp-dl`** (Zero-SDK, Zero-Dependency Rust FFI) | Talks directly to `FSP_FILE_SYSTEM_INTERFACE` in native UTF-16 (no POSIX FUSE layer). Compiles with plain `cargo build` (no WinFsp SDK `.h`/`.lib` or `bindgen`). Every C callback is wrapped in `catch_unwind`. |
| **VFS & Cache Engine** | **`velomount-core`** (`#![forbid(unsafe_code)]`) | 100% memory-safe virtual filesystem isolating Windows Explorer from network latency via shell-spam negative caching (`0` remote RPCs for `desktop.ini`/`Thumbs.db`), thumbnail-storm concurrency semaphores, adaptive 2-tier chunk caching (`256 KiB` random seeks → `4 MiB` sequential + Read-Ahead), and post-flush small-file Write-Through caching. |
| **Desktop & Tray UI** | Pure **Win32** + **`dwmapi.dll`** + **`gdiplus.dll`** | Zero Electron, zero WebView2, zero bundled fonts or proprietary UI toolkits. Native Windows 11 Fluent 2-view design (`Segoe Fluent Icons` / `Segoe MDL2 Assets` runtime probe, locale-aware `Segoe UI` / `Malgun Gothic` / `Yu Gothic UI` / `Microsoft YaHei UI` / `Microsoft JhengHei UI` fonts, per-profile Network Drive / Local Disk mount mode, dark/light sync, custom Fluent popup menus, Remote Folder Browser, live transfer throughput/progress, in-memory Activity Log, mDNS LAN discovery, and live **English / Korean / Japanese / Simplified Chinese / Traditional Chinese** lazy-loaded i18n via [`crates/velomount-app/locales/`](./crates/velomount-app/locales/)). Closing Settings destroys all windows (`DestroyWindow`) and drops resident RAM to **`~3.4 MiB`** while mounted drives keep running. |
| **Protocols & Crypto** | Pure-Rust **`russh 0.67+`**, **`rustls 0.23`**, **`ring`**, **`Apache OpenDAL 0.60`** | Dual-Plane pipelined SFTP (dedicated Metadata + multi-TCP Data lanes, 64-deep raw `SSH_FXP_READ`/`WRITE`, `AES-256-GCM` default + `ChaCha20` Low-Spec mode), plus pure-Rust native **Microsoft Graph v1.0 OneDrive**, **Dropbox HTTP API v2**, **SMB 2.1/3.0**, and **NFS v3** clients. Single audited `ring` crypto stack — no OpenSSL, no `aws-lc-rs`, **0 copyleft crates** across all 316 dependencies. |
| **Credential & Host Security** | **Windows DPAPI** + **`zeroize`** + **TOFU / SHA-256 Pinning** | Zero plaintext secrets on disk (`%APPDATA%\VeloMount\profiles.json` stores DPAPI ciphertext only). Blind `accept-all` modes are disallowed; SSH secondary Data lanes enforce Anti-Split-MITM host-key pinning; malicious remote filenames (`..`, ADS, `CON`/`NUL`) and FTP Bounce SSRF are blocked. |

---

## Supported Protocols (11)

All 11 backends ship in a single `~16.9 MiB` standalone executable (`7.4 MiB` portable ZIP):

| Protocol | Write Model | Key Capabilities |
| --- | --- | --- |
| **SFTP** | Direct Random Write | Dual-Plane TCP+SSH isolation, raw 64-deep pipelining, `AES-256-GCM` default + `Low-Spec Server` (`ChaCha20`) mode, TOFU / `known_hosts` / SHA-256 pin, transparent auto-reconnect |
| **SMB 2.1 / 3.0 / 3.0.2** | Direct Random Write | Pure-Rust user-space client (NTLMv2 + HMAC-SHA256 / AES-128-CMAC signing), **custom non-445 ports**, and **simultaneous multi-account mounts to the same host** (bypasses Windows Error 1219) |
| **NFS v3** | Direct Random Write | Pure-Rust user-space ONC-RPC / Portmapper / MOUNTv3 / NFSv3 client — **works on Windows Home editions** without optional OS features |
| **WebDAV / WebDAVS** | Stage & Upload | Nextcloud, ownCloud, Synology/QNAP NAS; Basic, Bearer, and **RFC 7616 HTTP Digest** auth; self-signed LAN HTTPS via TOFU or SHA-256 pin; **RFC 4918 Class 2 shared file locking** & `If-Match` conflict backup |
| **FTP / FTPES / FTPS** | Stage & Upload | Plain, Explicit TLS (`AUTH TLS` + `PROT P`), Implicit TLS; `REST` partial range seeks (no full download), FTP Bounce SSRF defense, automatic `UTF-8` + `CP949 (EUC-KR)` fallback |
| **HTTP / HTTPS Autoindex** | Read-Only | Mount Apache, Nginx (HTML/JSON), lighttpd, Caddy, or Python web directory listings with HTTP `Range` partial seeking |
| **S3 / MinIO / R2 / B2** | Stage & Upload | AWS SigV4, virtual folder handling, 8 MiB streaming multipart uploads, server-side `CopyObject` rename, custom TLS pin/TOFU for self-hosted MinIO |
| **Microsoft OneDrive** | Stage & Upload | Pure-Rust native Microsoft Graph v1.0 client (Personal & Business), RFC 8252 + RFC 7636 Public Client PKCE sign-in with DPAPI refresh-token rotation, 6.25 MiB streaming upload sessions, and 1-RTT pre-signed CDN Range reads |
| **Dropbox** | Stage & Upload | Pure-Rust native Dropbox HTTP API v2 client, RFC 8252 + RFC 7636 PKCE browser sign-in with automatic offline refresh-token renewal, header-safe Unicode path escaping, 8 MiB streaming upload sessions, and direct 1-RTT HTTP `Range` reads |
| **Google Drive** *(Advanced)* | Stage & Upload | One-click import of personal Google Desktop OAuth `client_secret_*.json` + PKCE browser login *(avoids paid annual CASA audit requirements for open-source apps)* |
| **Local Folder** | Direct or Staged | Local directory drive mapping, including strict Read-Only mount mode |

👉 **Step-by-step OAuth setup & troubleshooting (Dropbox `Team Scopes` / Redirect URI pitfalls, OneDrive, Google Drive, and MEGA via `MEGAcmd` / S4):** [Cloud Drive & OAuth Setup Guide](./docs/cloud-drive-setup.md)

---

## Shared File Locking & Conflict Protection

Work safely with teammates sharing the same NAS folder — even when 4–5 users log in with the **exact same WebDAV account**:

- **Per-PC Owner Identification & Custom Display Name:** Automatically tags active locks with `WindowsUsername@PCName`, or set a friendly display name (e.g. `Alex - Design`) from Dashboard **`Tools → Shared Lock Display Name`**.
- **Automatic Read-Only & Owner Notice:** Enable **`Shared file lock`** in drive settings so files being edited elsewhere open Read-Only with a tray notice showing who holds the lock and a **`Locked Files`** tray menu for inspection or force-unlock.
- **Automatic Protocol Handling:** Uses standard RFC 4918 Class 2 server locks on Synology, QNAP, Nextcloud, and Apache, and seamlessly falls back to auto-expiring hidden lock files on Class-1 WebDAV (Nginx), SFTP, SMB, FTP, NFS, and cloud drives.
- **Always-On Conflict Backup & Shareable Team Templates:** Even when locking is OFF (or someone edits via web/mobile), VeloMount preserves the original and saves conflicting writes as `file (conflict - PCName - Timestamp).ext`. Use **`Tools → Export / Import Profiles`** to share secret-free drive JSON templates across your team in one click.

👉 **Notification reference & troubleshooting:** [Shared File Locking & Conflict Guide](./docs/shared-file-locking.md)

---

## Persistent SSD Block Cache (L2 Cache)

Accelerate repeat reads across all 11 protocols with an optional shared **Persistent SSD Block Cache** on your internal NVMe or external Thunderbolt/USB SSD:

- **Dual-Zone Aligned Slabs + L1/L2 S3-FIFO + Zero-Copy:** Stores only the `256 KiB` / `4 MiB` blocks you actually read inside `<= 256 MiB` exFAT/NTFS-safe containers with zero-copy trailer reads (honest `FILE_FLAG_NO_BUFFERING` Cold Direct I/O measured at **`3,680–3,840 MiB/s`** internal NVMe / **`2,380–2,400 MiB/s`** Thunderbolt external SSD), 2-thread parallel writers, post-upload Write-Through, and `100%` hot working-set survival through giant one-shot scans.
- **3-Tier Endurance Presets & Optional Encryption:** Choose **`Performance`**, **`Balanced`** *(default)*, or **`Endurance (2-Hit)`** *(cuts SSD TBW up to `81.7%`)*, plus optional hardware-accelerated **`AES-256-GCM`** encryption (`0.9–4.2%` cold overhead on AES-NI CPUs).
- **External SSD Hot-Unplug Resilience & Automatic Slab Shrink:** Unplugging a portable SSD seamlessly falls back to RAM without dropping mounted drives and reconnects automatically; under low host disk space, trailing `256 MiB` slabs shrink back to Windows automatically. *(Placing the cache on a secondary/external SSD separate from your `C:` OS drive is recommended.)*

👉 **Recommended users, hardware specs, setup & FAQ:** [Persistent SSD Block Cache Guide](./docs/ssd-block-cache.md)

---

## Performance Highlights

All numbers below are reproducible with `cargo run --release -p velomount-core --example sftp_mount -- --bench --size-mib 64` (see [docs/benchmarks.md](./docs/benchmarks.md) for full LAN/WAN tables, multi-protocol Wi-Fi LAN tests, and cipher tuning guides):

| Metric / Workload | Measured Result | Engineering Driver |
| --- | ---: | --- |
| **Idle Tray Resident Memory** | **`2.7 ~ 3.4 MiB`** | On-demand Win32 `DestroyWindow` + working-set trim |
| **Active Transfer Working Set** | **`~35.9 MiB`** | Fixed-ceiling byte-bounded LRU `ChunkCache` |
| **LAN (`0 ms`, loopback synthetic) Seq Read (`VFS + RA`, 64K IRP)** | **`259.66 MiB/s`** | Zero-copy `Arc<Vec<u8>>` blocks + multi-TCP Read-Ahead |
| **WAN (`30 ms` RTT, synthetic proxy) Seq Read (`VFS + RA`)** | **`74.18 MiB/s`** *(vs `9.91` stop-and-wait, **`7.5×`**)* | 64-deep raw `SSH_FXP_READ` pipelining + 3 Data TCP lanes |
| **Concurrent `stat` During Saturated Transfer** | **`p50 0.39 ms`** *(LAN synthetic)* / **`0 ms` HoL stall** *(WAN synthetic)* | Physically isolated Metadata TCP+SSH lane |
| **Cold Random Seek (`16×64K`, distinct 4M chunks)** | **`0.009 s`** *(LAN synthetic, **`42.4×`** faster)* / **`30.6 ms`** *(live Wi-Fi HTTPS)* | Adaptive `256 KiB` sub-chunk fetch (`16×` less wire traffic) |
| **Small `30×32K` Write → Immediate Read** | **`0.0001 s`** *(0 remote reads)* | Verified post-flush Write-Through chunk caching |

---

## Workspace Structure

| Crate | Path | Safety Model | Role |
| --- | --- | --- | --- |
| **`winfsp-dl`** | [`crates/winfsp-dl`](./crates/winfsp-dl/README.md) | Isolated FFI + `catch_unwind` | Standalone-ready Zero-SDK, Zero-Dependency dynamic loader & safe Rust `FileSystem` trait for the WinFsp Native API |
| **`velomount-core`** | [`crates/velomount-core`](./crates/velomount-core) | `#![forbid(unsafe_code)]` | Anti-freeze VFS, metadata/negative cache, concurrency semaphore, adaptive 2-tier chunk cache + Write-Through, staging upload queue, and all 11 protocol backends |
| **`velomount-app`** | [`crates/velomount-app`](./crates/velomount-app) | `catch_wndproc` guarded | Native Win32 system tray host, on-demand Win11 Fluent 2-view GUI, Windows DPAPI credential vault, tray notifications, and startup integration |

---

## Supported Languages

- **English** (`en.json`, canonical fallback)
- **Korean / 한국어** (`ko.json`)
- **Japanese / 日本語** (`ja.json`)
- **Simplified Chinese / 简体中文** (`zh-CN.json`)
- **Traditional Chinese / 繁體中文** (`zh-TW.json`)

VeloMount detects your Windows display language automatically on launch and lets you switch anytime from the Dashboard bottom bar (`Auto / English / 한국어 / 日本語 / 简体中文 / 繁體中文`). Unused language catalogs are loaded lazily so they consume zero idle memory. Adding a new language only requires translating a single JSON file in [`crates/velomount-app/locales/`](./crates/velomount-app/locales/) — PRs for additional languages are welcome!

---

## Feedback & Community

VeloMount is actively shaped by real-world NAS, homelab, and cloud storage users. Even a one-line note is genuinely helpful!

- **💬 [Quick 10-Second Feedback](https://github.com/fail-gonghack/VeloMount/issues/new?template=quick_feedback.yml)** — Share which NAS/server you tested, what worked well, or what felt awkward *(English or 한국어 welcome)*.
- **💡 [GitHub Discussions (Q&A & Ideas)](https://github.com/fail-gonghack/VeloMount/discussions)** — Ask setup questions, share tuning tips, or upvote feature requests.
- **🐛 [Report a Bug](https://github.com/fail-gonghack/VeloMount/issues/new?template=bug_report.yml)** / **✨ [Request a Feature](https://github.com/fail-gonghack/VeloMount/issues/new?template=feature_request.yml)** — Or click **Feedback** directly from the VeloMount Dashboard, tray menu, or `About` dialog.
- **🌍 Translations Welcome:** Adding a new UI language only requires translating one JSON file in [`crates/velomount-app/locales/`](./crates/velomount-app/locales/).

---

## Security Policy

Full architecture details, live TLS verification screenshots, and private vulnerability reporting instructions are documented in [SECURITY.md](./SECURITY.md) ([한국어](./SECURITY.ko.md)).

---

## Building from Source

### Prerequisites
- Windows 10/11 x64
- Rust **`1.95+`** (`x86_64-pc-windows-msvc` with Visual Studio Build Tools, **or** `x86_64-pc-windows-gnullvm` with LLVM-MinGW on `PATH` for `ring`)
- **No WinFsp SDK** or `LLVM/libclang` (`bindgen`) is needed to compile or run unit tests.

### Commands
```powershell
# Lint (zero warnings) & unit tests (works without WinFsp installed)
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked

# Build release executable (target\release\velomount.exe)
cargo build --release --locked -p velomount-app

# Run live WinFsp end-to-end self-tests (requires WinFsp installed)
.\target\release\velomount.exe --self-test 2>&1 | Out-String
cargo run -p winfsp-dl --example memfs -- --self-test
cargo run -p velomount-core --example velo_mount -- --self-test
cargo run -p velomount-core --example sftp_mount -- --self-test

# Run reproducible LAN/WAN SFTP algorithm benchmark
cargo run --release -p velomount-core --example sftp_mount -- --bench --size-mib 64

# Audit licenses/invariants, refresh THIRD_PARTY_NOTICES.txt, and build release artifacts in dist\
.\scripts\package-release.ps1
```

---

## License & Third-Party Acknowledgments

All source code in this repository is licensed under the **Apache License, Version 2.0** (`Apache-2.0`). See [LICENSE](./LICENSE) and [THIRD_PARTY_NOTICES.txt](./THIRD_PARTY_NOTICES.txt) for details.

VeloMount dynamically links to the user-installed **WinFsp** runtime at run time (`LoadLibraryExW`) without bundling WinFsp binaries, and includes the following copyright notice pursuant to the WinFsp **GPLv3 FLOSS Special Exception**:

> WinFsp - Windows File System Proxy, Copyright (C) Bill Zissimopoulos (https://github.com/winfsp/winfsp)

**Note for downstream / proprietary adopters:** While VeloMount and `winfsp-dl` are licensed under `Apache-2.0`, the WinFsp GPLv3 FLOSS Special Exception applies **only to software distributed under a qualifying FOSS license** and explicitly excludes mixing with proprietary/closed-source software. If you fork VeloMount or integrate `winfsp-dl` into a closed-source / proprietary product that links to WinFsp, you must obtain a separate **WinFsp Commercial License** from the WinFsp author.
