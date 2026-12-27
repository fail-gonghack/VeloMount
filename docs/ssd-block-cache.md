# Persistent SSD Block Cache (L2 Cache) User Guide

**English** | [한국어](./ssd-block-cache.ko.md)  
[← Back to VeloMount README](../README.md)

VeloMount's **Persistent SSD Block Cache** stores only the exact blocks you actually read (`256 KiB` random-seek blocks and `4 MiB` sequential blocks) on an internal NVMe or external SSD — never downloading entire multi-gigabyte files — so repeated opens and scrubs launch at local SSD speed even after rebooting Windows.

---

## 1. Who Benefits Most (Recommended Users)

| Role / Workflow | Typical Apps & Files | Key Benefit from Persistent SSD Cache |
| --- | --- | --- |
| **🎬 Video Editors, YouTubers & Colorists** | Premiere Pro, DaVinci Resolve, After Effects *(large NAS / S3 footage & proxies)* | Keep active timeline segments on NVMe/Thunderbolt SSD without copying hundreds of GB locally — repeat playback & scrubbing run at **true physical SSD speed (2,400–3,800 MiB/s)** and stay warm after reboot |
| **📷 Photographers, Designers & 3D Artists** | Lightroom, Photoshop, Blender, Unreal/Unity *(thousands of RAWs, PSDs, textures, asset libraries)* | Dedicated `256 KiB` sub-block zone isolates thumbnail/header random seeks while **dual L1 (RAM) + L2 (SSD) `S3-FIFO`** protects frequent assets even if a huge file copy passes through |
| **🎧 Music Producers & Sound Designers** | DAW sample packs, VST libraries, multitrack stems on NAS | Automatically keeps frequently previewed sample segments on SSD while leaving terabytes on your NAS |
| **💻 Developers, Data & AI Researchers** | SFTP / S3 / MinIO datasets (Parquet, CSV, image shards), documentation archives | Avoid repeated `aws s3 cp` local dumps; `Endurance (2-Hit)` mode avoids burning SSD wear on one-off dataset scans |
| **🏢 Hybrid / Field Professionals (CAD, BIM, Remote Teams)** | AutoCAD/Revit drawings, heavy PDFs, company NAS (WebDAV/SMB) & OneDrive projects | Reopen yesterday's drawings in **`~0.2 ms`** even over slow cafe Wi-Fi or VPN, with **block encryption** protecting company files if a laptop or external SSD is lost |
| **🏠 Homelab & Personal NAS Power Users** | Synology, QNAP, TrueNAS, Ubuntu servers holding photo libraries & archives | Turn a laptop or mini-PC with limited internal storage into a fast window over multi-terabyte NAS storage |

> **💡 When you do NOT need to enable it (default OFF is fine):**
> - You only open occasional small office/text files *(the built-in `256 MiB` L1 RAM cache already covers this)*.
> - You only perform **one-shot copies/backups** where each file is read once and never reopened.
> - Your only available cache drive is a **mechanical HDD or budget USB flash stick**.

---

## 2. Ideal Usage Environments

1. **High-Latency or Variable Networks:** Wi-Fi NAS, remote VPN, or cloud drives (OneDrive, Google Drive, S3, WAN SFTP) where cold random seeks normally take `50–400 ms` — cold physical L2 SSD hits cut that down to **`0.16–0.23 ms`** (`~0.05 ms` when warm in OS cache).
2. **Multi-Day Active Projects:** Working on the same project folders, footage, or photo sets across days or weeks — `index.vmeta` persists cleanly across reboots, and freshly saved/uploaded files are automatically Write-Through seeded into L2 SSD so reopening them requires zero remote re-downloads.
3. **Small Internal Drive + Large Remote Storage:** Allocate `32–64 GiB` on a secondary NVMe SSD or plug in a **Thunderbolt external SSD** without syncing terabytes locally. *(Unplugging the external SSD seamlessly falls back to RAM without dropping any mounted drive.)*
4. **Mixed Workloads (Hot Files + Giant 1-Shot Scans):** Unlike naive LRU caches that get wiped out by a single huge movie or backup copy, VeloMount's **`S3-FIFO` eviction in both L1 RAM and L2 SSD** preserves your hot working set.

---

## 3. Recommended Hardware Specifications

| Component | Minimum *(Noticeable Gain)* | Recommended *(Everyday, Photo, Teams)* | Workstation *(4K Video, Large Assets)* |
| --- | --- | --- | --- |
| **Cache Storage Media** | Internal **SATA SSD** or **USB 3.2 Gen 1 (5 Gbps)** external SSD | Internal **NVMe M.2 SSD** or **USB 3.2 Gen 2 (10 Gbps)** external SSD | Dedicated **NVMe PCIe 4.0 SSD** or **USB4 / Thunderbolt 3·4** external NVMe SSD |
| **Pool Allocation** | `8 – 16 GiB` *(plus 5 GiB free-space guard)* | `32 – 128 GiB` | `256 GiB – 1 TiB` |
| **Filesystem** | **NTFS** or **exFAT** | **NTFS** *(journaling aids crash recovery)* | **NTFS** or **exFAT** *(256 MiB slab files stay exFAT-safe and shrink granularly)* |
| **Suggested Cache Mode** | `Endurance (2-Hit)` *(protects C: OS SSD)* | `Balanced (Rec.)` | `Performance` *(dedicated/external SSD)* |
| **Block Encryption** | Optional | Recommended on laptops (`AES-256-GCM`) | **Strongly recommended on external SSDs** *(1–4% cold overhead with AES-NI)* |
| **RAM / CPU / OS** | Windows 10/11 x64, 4 GB+ RAM | 8 GB+ RAM, AES-NI CPU *(Intel 4th Gen+ / all AMD Ryzen)* | 16 GB+ RAM, multi-core x64 *(2,400–3,800 MiB/s Direct I/O parallel reads)* |

> **💡 Recommended Placement: Separate From Your Windows (`C:`) Drive**  
> **Whenever possible, place the cache folder on a secondary internal NVMe SSD or a fast external SSD (USB 3.2 Gen 2 10 Gbps / Thunderbolt 3·4+) that does not host Windows (`C:`).**  
> - **Avoids OS I/O contention:** Keeps heavy background cache writes and SSD garbage collection isolated from `C:` paging (`pagefile.sys`), Windows Update, and Defender scans.  
> - **Isolates SSD wear (TBW):** Keeps disposable cache write wear off your primary OS drive (especially soldered laptop SSDs) and on an easily replaceable secondary or external drive.  
> - **OS capacity & reinstall independence:** Eliminates any risk of exhausting `C:` free space, and lets you wipe or reinstall either drive independently.  
>
> *Exception (single-SSD laptops):* If your PC only has one internal SSD (`C:`), do **not** move the cache to a slow budget USB stick — keeping it on `C:` with **`Endurance (2-Hit)` mode** and a `10–20%` free-space reserve is both faster and safer.

> **⚠️ Avoid HDDs, SD Cards, and Cheap USB Sticks:** High random-seek latency and write stalls on mechanical or low-end flash media can make caching slower than reading directly over LAN.

---

## 4. One-Minute Setup

1. Open **`Tools → SSD Block Cache...`** from the VeloMount Dashboard *(or right-click the system tray icon → **`SSD Block Cache...`**)*.
2. Toggle **`Enable Persistent SSD Block Cache`** ON.
3. Click **`Browse`** next to **`Cache Folder`** and pick a folder on your internal NVMe *(e.g. `D:\VeloCache`)* or external Thunderbolt SSD *(e.g. `E:\VeloCache`)*.
4. Choose **`Max Pool Size`** *(quick chips `16 – 256 GiB` or type any size up to `1024 GiB`)* and **`Keep Disk Free`** *(default `5 GiB` + 10% volume free-space guard)*.
5. Pick your **`Cache Mode`** and optional **`Encrypt Cache Blocks`**, then click **`Save`**.
6. If drives are already mounted, **Disconnect → Connect** once so they attach to the updated SSD cache pool.

> **Excluding a specific drive from SSD caching**  
> All remote drives share the global pool automatically (`Local Folder` is skipped automatically). To keep a specific drive memory-only, open that drive's **`Edit → Advanced Options`** and turn off **`SSD Block Cache`**.

---

## 5. Choosing a Cache Mode & Real Benchmark Numbers

All three modes serve cached L2 hits at **identical full SSD speed**. The difference is **how quickly blocks warm up** versus **how much SSD write endurance (TBW) you save**:

| Mode | Behavior | Best For | Measured Hit Rate *(Mixed Trace)* | Post-Scan Hot Survival | SSD Wear (TBW) Saved |
| --- | --- | --- | ---: | ---: | ---: |
| **⚡ Performance** | Writes blocks to SSD immediately via `S3-FIFO` *(no rate throttle)* | **Thunderbolt / dedicated cache SSDs**, 4K video editing | **`33.3%`** *(vs Naive LRU `26.7%`)* | **`100.0%`** | `8.7%` saved |
| **⚖️ Balanced (Rec.)** | `S3-FIFO` + smooth write-rate pacing (`150 MiB/s` budget; repeat blocks bypass) | **Internal NVMe spare space** | **`27.2%`** | **`100.0%`** | **`28–35%` saved** |
| **🛡️ Endurance (2-Hit)** | **1st read writes 0 B to SSD** (records 16 B Ghost key only); **admits on 2nd read** | Small or wear-sensitive **OS drives (C:)** | `20.0%` *(repeat hot files match Performance)* | **`100.0%`** | **`81.7%` saved** |

### Honest Cold SSD Throughput & Encryption Overhead (`FILE_FLAG_NO_BUFFERING` Direct I/O)

Rather than reporting inflated numbers boosted by Windows Standby RAM, the primary figures below use **`FILE_FLAG_NO_BUFFERING` + `WRITE_THROUGH`** and reopen the cache cold before reads to measure **true physical SSD speed** *(CPU AES-NI: YES, zero-copy `VMCBLK02` trailer, 2-thread parallel L2 writers)*:

#### ① Internal NVMe SSD (`Direct I/O` Cold Physical vs `Buffered` OS Page Cache)
| I/O Mode / Cipher | 4 MiB Write | 1T 4 MiB Read | 4T Parallel Read | 256 KiB Random p50 |
| --- | ---: | ---: | ---: | ---: |
| **Direct I/O (Cold SSD)** · Off (Plaintext) | `1,990.3 MiB/s` | `2,027.4 MiB/s` | `3,841.1 MiB/s` | `0.162 ms` |
| **Direct I/O (Cold SSD)** · **AES-256-GCM (HW)** | `2,142.5 MiB/s` | `1,912.6 MiB/s` | **`3,681.0 MiB/s`** *(**4.2%** diff)* | **`0.170 ms`** *(+8 µs)* |
| **Direct I/O (Cold SSD)** · ChaCha20 (Fallback) | `2,175.6 MiB/s` | `1,289.8 MiB/s` | `3,761.8 MiB/s` | `0.231 ms` |
| *(Ref.)* Buffered (OS RAM cached) · AES-256-GCM | `2,140.0 MiB/s` | `2,662.9 MiB/s` | `5,323.1 MiB/s` | `0.051 ms` |

#### ② External Thunderbolt NVMe SSD (Crucial T500 1TB, `Direct I/O` Cold Physical)
| I/O Mode / Cipher | 4 MiB Write | 1T 4 MiB Read | 4T Parallel Read | 256 KiB Random p50 |
| --- | ---: | ---: | ---: | ---: |
| **Direct I/O (Cold SSD)** · Off (Plaintext) | `570.6 MiB/s` | `1,505.8 MiB/s` | `2,400.1 MiB/s` | `0.212 ms` |
| **Direct I/O (Cold SSD)** · **AES-256-GCM (HW)** | `462.4 MiB/s` | `1,369.7 MiB/s` | **`2,378.5 MiB/s`** *(**0.9%** diff)* | **`0.229 ms`** *(+17 µs)* |

- **Parallel L2 Writer Scaling (`AES-256-GCM` Direct I/O Write):** `1 thread 1,450.8 MiB/s` → **`2 threads (default) 3,137.4 MiB/s` (+116%)** (on Thunderbolt external T500: `1T 415.1 → 2T 583.0 MiB/s`). Even when an external SSD enters pSLC folding, asynchronous `Drop-on-Full` writes ensure **foreground Explorer/media reads never stall**.
- **L1 RAM `S3-FIFO` Scan Resistance:** After a 3× RAM sequential scan, legacy Naive LRU retained only `50%` of hot blocks (`8` remote misses) while VeloMount's byte-bounded L1 `S3-FIFO` achieved **`100%` hits (`0` remote misses)**.

---

## 6. Troubleshooting & FAQ

<a id="zero-hit-rate"></a>
### ① I opened the same file several times, but SSD Hit Rate still shows `0.0%` — is something broken?

**That is completely normal!** VeloMount always checks **`L1 RAM Cache (default 256 MiB) → L2 SSD Cache → Remote Server`** in order.
- If you reopen a file you just viewed, **L1 RAM serves it immediately** without ever needing to touch the SSD, so L2 hit counters stay at `0`. *(Check **`Written to SSD (TBW)`** and **`Slots`** — if those increased, your blocks are safely persisted on SSD!)*
- **When L2 SSD hits actually climb:**
  1. After you **Disconnect → Connect** the drive or **reboot Windows** (emptying L1 RAM) and reopen the file.
  2. When working across files totaling more than `256 MiB`, pushing older blocks out of L1 RAM.
  3. In **`Endurance (2-Hit)`** mode: pass 1 records only a Ghost key (`0 B` written), pass 2 writes to SSD, and **pass 3+** hits L2 SSD.
- *(Reminder)* Right after enabling SSD Cache for the first time, **Disconnect → Connect** any already-mounted drive once to attach it to the new pool.

---

<a id="upgrade-safety"></a>
### ② Will upgrading VeloMount wipe my SSD cache?

**No.** Only the volatile L1 RAM cache resets on restart or upgrade. Your on-disk SSD slabs (`*.vcache`) and index (`index.vmeta`) are independent of the app version and stay warm across updates.

The cache only resets automatically if you change **Max Pool Size**, toggle **Encryption ON/OFF**, or if a future major release changes the on-disk slab format — and your remote files are never touched.

---

<a id="external-ssd"></a>
### ③ I see `Drive Unplugged (RAM Fallback)` (External / Thunderbolt SSDs)

- If you unplug a portable/Thunderbolt cache SSD while drives are mounted, VeloMount **never drops your mounted drives** — it immediately degrades to L1 RAM fallback and notifies you once.
- Plug the SSD back in and VeloMount automatically reattaches within **~10 seconds** (or click **`Reconnect`** in `SSD Block Cache` settings immediately).
- Any half-written slot interrupted during unplugging is caught by slot checksum / AEAD authentication tags and cleanly discarded.

---

<a id="low-space"></a>
### ④ Status says `Paused (Low Free Space)`

- To prevent filling up your Windows drive, VeloMount automatically pauses new slab allocations and **reclaims trailing `256 MiB` slab files back to Windows** whenever physical free space drops below **10% of the volume** or your **`Keep Disk Free`** threshold (default `5 GiB`).
- Free up disk space, lower **`Max Pool Size`**, or move the cache folder to another SSD with more headroom.

---

<a id="freshness"></a>
### ⑤ What if a file changes on the remote server — could I read stale SSD data?

- Every cached block is keyed by a 128-bit `SHA-256` content fingerprint of **`drive namespace + path + file size + modification time + remote ETag/cTag`**.
- Any remote edit changes the fingerprint so old SSD blocks are automatically bypassed. To force an immediate metadata/cache refresh for a drive, right-click the tray icon → **`Refresh Cache`**.

---

<a id="files"></a>
### ⑥ What are `full_*.vcache`, `sub_*.vcache`, and `index.vmeta`? Is clearing them safe?

- `full_0000.vcache` … : Up to `256 MiB` slab containers holding aligned `4 MiB` sequential/media blocks *(avoids Windows Defender per-file scan storms and NTFS fragmentation, shrinks cleanly in `256 MiB` increments on low free space or profile cache refresh, and stays compatible with exFAT)*.
- `sub_0000.vcache` … : Dedicated containers for `256 KiB` thumbnail and random-seek blocks.
- `index.vmeta` : Compact binary S3-FIFO index loaded in milliseconds on startup *(only `~1.5 MiB` RAM per `100 GiB` of SSD cache)*.
- All of these are purely local read-acceleration copies. Clicking **`Clear Cache`** deletes only local cache slabs and **never modifies remote files**.

---

<a id="benchmark"></a>
### ⑦ Benchmark your own internal or Thunderbolt SSD

If you build from source, you can reproduce the 3-tier preset and encryption benchmarks directly on your own drive:

```powershell
# Benchmark default temp directory (internal SSD)
cargo run --release --locked -p velomount-core --example disk_cache_bench

# Benchmark a specific external / Thunderbolt SSD folder
cargo run --release --locked -p velomount-core --example disk_cache_bench -- --cache-dir E:\VeloBench
```
