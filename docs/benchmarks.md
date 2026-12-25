# VeloMount Benchmarks & Performance Guide

This document records reproducible performance measurements for **VeloMount**'s VFS caching engine (`velomount-core`), Dual-Plane SFTP transport, multi-protocol LAN backends, and native Win32 tray footprint.

All core algorithm benchmarks below can be reproduced locally with a single command — no external server required.

---

## 1. Memory Footprint (`velomount.exe` Release Build, Windows 11 x64)

| State | Working Set | Notes |
| --- | ---: | --- |
| **Release binary size** | `15.57 MiB` | Single standalone executable (`7.11 MiB` portable ZIP) with embedded `.ico` & DPI/ComCtl32 v6 manifest |
| **Idle tray resident (active drive mounted, Settings closed)** | **`2.7 ~ 3.4 MiB`** | Pure Win32 `Shell_NotifyIconW`; Settings & About HWNDs destroyed via `DestroyWindow` + working-set trim |
| **During 64–128 MiB active SFTP transfer** | **`~35.9 MiB`** | Bounded strictly by `ChunkCacheConfig::max_cache_bytes` LRU ceiling |

Reproduce the live tray & on-demand window working-set test (requires WinFsp installed):
```powershell
cargo build --release -p velomount-app
.\target\release\velomount.exe --self-test 2>&1 | Out-String
```

---

## 2. Reproducible SFTP Algorithm & Cache Benchmark (`64 MiB` Payload)

Run against an embedded encrypted SSH2/SFTP v3 server (OpenSSH 9+ `limits@openssh.com` `255 KiB` packet negotiation) on both loopback (`0 ms` RTT) and a FIFO TCP latency proxy simulating a WAN link (`30 ms` RTT, non-serializing):

```powershell
cargo run --release -p velomount-core --example sftp_mount -- --bench --size-mib 64
```

### 2.1 Throughput & Concurrent Metadata Isolation

| Workload (`64 MiB`) | WAN (`30 ms` RTT) Stop-and-Wait (`depth=1, conns=1`) | **WAN (`30 ms` RTT) VeloMount Dual-Plane (`depth=64, conns=3`)** | **LAN (`0 ms` loopback) VeloMount Dual-Plane** |
| --- | ---: | ---: | ---: |
| **Seq Read (`4 MiB` raw pipelined)** | `5.46 MiB/s` (`11.717 s`) | **`43.62 MiB/s`** (`1.467 s`, **`8.0×`**) | **`193.78 MiB/s`** (`0.330 s`) |
| **Seq Read (`VFS + Read-Ahead`, 64K IRP)** | `9.91 MiB/s` (`6.460 s`) | **`74.18 MiB/s`** (`0.863 s`, **`7.5×`**) | **`259.66 MiB/s`** (`0.246 s`) |
| **Seq Write (`64 KiB` Windows IRPs)** | `5.44 MiB/s` (`11.766 s`) | **`34.03 MiB/s`** (`1.881 s`, **`6.3×`**) | **`231.09 MiB/s`** (`0.277 s`) |
| **Concurrent `stat` during saturated read** | `p50 41.80 ms` / `p99 58.69 ms` | **`p50 41.26 ms` / `p99 58.79 ms`** *(0 ms HoL stall)* | **`p50 0.39 ms`** |

### 2.2 Adaptive Sub-Chunk Fetch & Small-File Write-Through (Track B)

- **Adaptive Two-Tier Sub-Chunk Fetch (`256 KiB` → `4 MiB`):** Cold non-sequential seeks (e.g., MP4 `moov` atom, MKV cue index, Explorer thumbnail/header sniffing) fetch an aligned `256 KiB` sub-chunk instead of `4 MiB`, cutting wire traffic by up to **`16×`** and keeping sequential streaming at full `4 MiB` + Read-Ahead speed.
- **Post-Flush Small-File Write-Through (`<= 1 MiB`):** Small files written sequentially from offset `0` are cached into chunk 0 immediately after remote `flush_file`/`close_file` succeeds (strictly rejected if remote flush fails or another handle mutates the file), serving subsequent reads from RAM with **0 remote round-trips**.

| Workload (`64 MiB` file / `30×32 KiB` files) | Fixed `4 MiB` / Write-Through OFF | **Adaptive `256 KiB` / Write-Through ON** | Improvement |
| --- | ---: | ---: | ---: |
| **LAN (`0 ms`) Cold Random Seek (`16×64K`, 16 distinct 4M chunks)** | `0.398 s` (`p50 21.5 ms`) | **`0.009 s` (`p50 0.5 ms`)** | **`42.4×`** *(`16×` less data)* |
| **LAN (`0 ms`) Small `30×32K` Write → Immediate Read** | `0.010 s` | **`0.0001 s`** *(0 remote reads)* | **`104.9×`** |
| **WAN (`30 ms`, Stop-and-Wait) Cold Random Seek (`16×64K`)** | `12.581 s` (`p50 767.4 ms`) | **`1.367 s` (`p50 83.7 ms`)** | **`9.21×`** |
| **WAN (`30 ms`, Dual-Plane) Cold Random Seek (`16×64K`)** | `1.164 s` (`p50 70.4 ms`) | **`0.764 s` (`p50 49.7 ms`)** | **`1.52×`** *(`16×` less data)* |
| **WAN (`30 ms`, Dual-Plane) Small `30×32K` Write → Immediate Read** | `2.571 s` | **`0.0001 s`** *(0 remote reads)* | **`22,572×`** |

---

## 3. Multi-Protocol Live WinFsp Mount Verification (Wi-Fi LAN, `8 MiB` Payload)

Measured end-to-end through live Windows drive-letter mounts (`std::fs` CRUD, Korean UTF-8 paths, cache-cleared cold reads, and tail seeks) against a RAM-backed Linux test host over Wi-Fi LAN:

| Protocol | Sequential Write | Sequential Read | Cold Tail Seek (`256 KiB` sub-chunk) | Special Verification |
| --- | ---: | ---: | ---: | --- |
| **WebDAV (Basic)** | `4.58 MiB/s` | `14.25 MiB/s` | `56.7 ms` | Async staging + Korean UTF-8 CRUD |
| **WebDAV (RFC 7616 Digest)** | `4.86 MiB/s` | `15.02 MiB/s` | `52.6 ms` | Preemptive `nc` reuse |
| **WebDAVS (HTTPS TOFU + Digest)** | `5.67 MiB/s` | `14.70 MiB/s` | `49.6 ms` | `SystemRoots` & wrong-pin MITM rejection |
| **FTP (Plain + `REST` Range)** | `6.57 MiB/s` | `8.28 MiB/s` | `140.6 ms` | Partial byte range without full download |
| **FTPS (Explicit + Implicit TLS)** | `4.96 MiB/s` | `7.49 MiB/s` | `206.1 ms` | TLS 1.3 `NewSessionTicket` drain on `STOR` |
| **NFS v3 (User-Space ONC-RPC)** | `8.38 MiB/s` | `12.08 MiB/s` | `96.1 ms` | Direct random write on Windows Home |
| **SMB 2.1 / 3.0.2 (Custom Port)** | `7.51 MiB/s` | `11.99 MiB/s` | `102.0 ms` | Non-445 port + 2 simultaneous accounts on same host |
| **HTTPS Autoindex (Read-Only)** | *(Write-Blocked)* | — | **`30.6 ms`** *(was `80.7 ms` at 1 MiB chunk)* | Nested Korean paths + 6 MiB tail `Range` seek (`2.64×` faster) |

---

## 4. SFTP Cipher & Server Mode Tuning Guide

VeloMount ships with two SFTP performance profiles:

| Setting | **Standard Mode (Default)** | **Low-Spec Server Mode** (`--low-spec` / GUI toggle) |
| --- | --- | --- |
| **SSH Cipher Preference** | `aes256-gcm@openssh.com` → `aes128-gcm@openssh.com` → `chacha20-poly1305@openssh.com` | `chacha20-poly1305@openssh.com` → `aes128-gcm@openssh.com` → `aes256-gcm@openssh.com` |
| **Data TCP+SSH Sessions** | Up to `3` (+ `1` Metadata, pre-warm ON) | `1` (+ `1` Metadata, lazy connect) |
| **SSH Window / Pipeline / Read-Ahead** | `8 MiB` window, `64` in-flight, `2` RA chunks | `2 MiB` window, `16` in-flight, `1` RA chunk |
| **Best Suited For** | Any x86-64 CPU with AES-NI (Intel/AMD 2013+, including Celeron J/N-series), Raspberry Pi 5, Apple Silicon, AWS Graviton / Ampere ARMv8, modern NAS | Raspberry Pi 1–4 / Zero 2W (no ARMv8 AES instructions), OpenWrt/router NAS (`dropbear`), legacy 32-bit ARM NAS, hosts with `<= 512 MB` RAM |

> **Quick Linux Server Check:** Run `grep -m1 -o aes /proc/cpuinfo` on your server. If `aes` is printed and the server has `> 512 MB` RAM, keep **Standard Mode**; otherwise enable **Low-Spec Server Mode**.
