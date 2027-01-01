// Copyright 2026 VeloMount Contributors
// SPDX-License-Identifier: Apache-2.0

//! Persistent Level-2 (L2) SSD block cache built strictly under `#![forbid(unsafe_code)]`.
//!
//! Architectural highlights synthesized from production flash/storage caches
//! (Meta CacheLib Navy, S3-FIFO, JuiceFS, PrimoCache, Mountpoint for S3):
//! - **Dual-Zone 4 KiB-Aligned Fixed-Slot Slabs (`<= 1 GiB` per file):**
//!   Isolates small random-seek / thumbnail blocks (`256 KiB` Sub Zone) from large sequential
//!   streaming blocks (`4 MiB` Full Zone) inside bounded `<= 1 GiB` slab containers (eliminates
//!   Windows Defender per-file scan storms, NTFS sparse fragmentation, and exFAT 4 GiB limits).
//! - **Lock-Free Concurrent Positional Reads (`FileExt::seek_read`):**
//!   Read hits take only a shared `RwLock::read` for index lookup + an atomic 2-bit frequency
//!   bump, then execute `seek_read(&self, ...)` across all WinFsp threads with zero write locks.
//! - **S3-FIFO Eviction (Small / Main / Ghost):**
//!   Provides scan resistance against giant 1-shot copies/playback, linear ring-buffer slot reuse
//!   (minimizing SSD Write Amplification), and compact RAM indexes (`~1.5 MiB` per `100 GiB`).
//! - **3-Tier SSD Admission Presets:**
//!   `Performance` (Immediate S3-FIFO), `Balanced` (S3-FIFO + write-rate budget, Ghost bypass),
//!   and `Endurance` (2-Hit / Reject-First via Ghost queue cutting TBW by 60-80% on mixed scans).
//! - **Zero-Stall Async Writer (`Drop-on-Full`) & Host Free-Space Guard:**
//!   Foreground reads never wait on slow SSD writes; pauses allocation when physical volume free
//!   space drops below `min_free_space_ratio` (default 10%) or `min_free_space_bytes` (default 5 GiB).
//! - **Optional AEAD Block Encryption (`ring` AES-256-GCM / ChaCha20-Poly1305):**
//!   Auto-detects CPU AES-NI + PCLMULQDQ at runtime, binds the 64-byte slot header as AAD with
//!   strictly monotonic 96-bit `(nonce_epoch, write_seq)` nonces, and doubles as cryptographic
//!   torn-write detection.
//! - **External / Thunderbolt SSD Hot-Unplug Resilience (`Healthy` <-> `Degraded`):**
//!   Gracefully degrades to L1 RAM fallback when a removable cache volume disappears mid-session
//!   and automatically reattaches once the drive returns.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Read, Write};
use std::os::windows::fs::{FileExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM, CHACHA20_POLY1305};
use sha2::{Digest, Sha256};
use winfsp_dl::{disk_space_for_path, now_filetime};
use zeroize::{Zeroize, ZeroizeOnDrop};

const SLOT_MAGIC: &[u8; 8] = b"VMCBLK02";
const MANIFEST_MAGIC: &[u8; 8] = b"VMCIDX04";
const MAX_DAILY_BUCKETS: usize = 14;
const SLOT_TRAILER_LEN: usize = 64;
const AEAD_TAG_LEN: usize = 16;
const PAGE_ALIGN: usize = 4096;

const FILE_FLAG_RANDOM_ACCESS: u32 = 0x1000_0000;
const FILE_FLAG_NO_BUFFERING: u32 = 0x2000_0000;
const FILE_FLAG_WRITE_THROUGH: u32 = 0x8000_0000;

const CIPHER_ID_PLAIN: u32 = 0;
const CIPHER_ID_AES_256_GCM: u32 = 1;
const CIPHER_ID_CHACHA20_POLY1305: u32 = 2;

const MANIFEST_FILE_NAME: &str = "index.vmeta";
const MANIFEST_TMP_NAME: &str = "index.vmeta.tmp";

/// Empirically measured sweet spot (`1T: 1.45 GiB/s`, `2T: 3.14 GiB/s`, `4T: 2.99 GiB/s` Direct I/O
/// AES-256-GCM): 2 parallel writer threads saturate PCIe NVMe + P-core AES-NI while minimizing
/// NTFS slab-extension lock contention and hybrid E-core spillover.
fn default_writer_threads() -> usize {
    2
}

/// Callback fired on L2 SSD cache health transitions (`(is_healthy, detail_message)`).
pub type DiskCacheHealthHook = Arc<dyn Fn(bool, &str) + Send + Sync>;

/// Optional override for probing `(free_bytes, total_bytes)` of the cache directory volume
/// (defaults to `winfsp_dl::disk_space_for_path`).
pub type FreeSpaceProbe = Arc<dyn Fn(&Path) -> Option<(u64, u64)> + Send + Sync>;

/// 3-tier admission preset balancing warm-up speed vs SSD write endurance (TBW).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum DiskCachePreset {
    /// Immediate S3-FIFO admission with no write-rate throttle (best for dedicated/Thunderbolt SSDs).
    Performance,
    /// S3-FIFO with a smooth write-rate budget (`150 MiB/s` default; Ghost hits bypass throttle).
    #[default]
    Balanced,
    /// 2-Hit / Reject-First admission via Ghost queue: 1st read writes 0 bytes to SSD; 2nd read
    /// admits directly to Main queue (cuts SSD TBW by 60-80% on 1-shot scan workloads).
    Endurance,
}

/// Optional on-disk AEAD block encryption mode.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum DiskCacheCipherMode {
    /// Plaintext slabs protected by a fast 64-bit block checksum.
    #[default]
    Off,
    /// Automatically selects `AES-256-GCM` when CPU AES-NI + PCLMULQDQ are available,
    /// falling back to `ChaCha20-Poly1305` on legacy CPUs without hardware AES.
    Auto,
    /// Forces `AES-256-GCM` (hardware-accelerated on modern x64 CPUs).
    Aes256Gcm,
    /// Forces `ChaCha20-Poly1305` (fast ARX software cipher).
    ChaCha20Poly1305,
}

/// Returns `true` if the current CPU supports hardware AES-NI + PCLMULQDQ acceleration.
pub fn cpu_supports_aes_ni() -> bool {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
        std::is_x86_feature_detected!("aes") && std::is_x86_feature_detected!("pclmulqdq")
    }
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64")))]
    {
        false
    }
}

/// Resolves the concrete cipher wire ID (`0 = Plain`, `1 = AES-256-GCM`, `2 = ChaCha20-Poly1305`).
pub fn resolve_cipher_id(mode: DiskCacheCipherMode) -> u32 {
    match mode {
        DiskCacheCipherMode::Off => CIPHER_ID_PLAIN,
        DiskCacheCipherMode::Auto => {
            if cpu_supports_aes_ni() {
                CIPHER_ID_AES_256_GCM
            } else {
                CIPHER_ID_CHACHA20_POLY1305
            }
        }
        DiskCacheCipherMode::Aes256Gcm => CIPHER_ID_AES_256_GCM,
        DiskCacheCipherMode::ChaCha20Poly1305 => CIPHER_ID_CHACHA20_POLY1305,
    }
}

/// Human-readable cipher label for diagnostics and UI telemetry.
pub fn cipher_display_name(cipher_id: u32) -> &'static str {
    match cipher_id {
        CIPHER_ID_AES_256_GCM => {
            if cpu_supports_aes_ni() {
                "AES-256-GCM (HW)"
            } else {
                "AES-256-GCM (SW)"
            }
        }
        CIPHER_ID_CHACHA20_POLY1305 => "ChaCha20-Poly1305",
        _ => "Off",
    }
}

/// 256-bit local master encryption key scrubbed automatically from memory on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct DiskCacheMasterKey {
    bytes: [u8; 32],
}

impl fmt::Debug for DiskCacheMasterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DiskCacheMasterKey(***)")
    }
}

impl DiskCacheMasterKey {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self { bytes }
    }

    pub fn generate_random() -> io::Result<Self> {
        let mut bytes = [0u8; 32];
        getrandom::fill(&mut bytes)
            .map_err(|e| io::Error::other(format!("OS CSPRNG failed: {e}")))?;
        Ok(Self { bytes })
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.bytes
    }

    /// Stable non-secret 64-bit identifier derived from `SHA-256` to detect rotated keys cleanly.
    pub fn key_id(&self) -> u64 {
        let mut hasher = Sha256::new();
        hasher.update(b"velomount-disk-cache-key-id-v1");
        hasher.update(self.bytes);
        let digest = hasher.finalize();
        u64::from_le_bytes(digest[..8].try_into().unwrap_or([0u8; 8]))
    }
}

/// Configuration for [`DiskBlockCache`].
#[derive(Clone)]
pub struct DiskCacheConfig {
    /// Directory where slab files (`full_*.vcache`, `sub_*.vcache`) and `index.vmeta` are stored.
    pub cache_dir: PathBuf,
    /// Hard upper bound on total L2 SSD cache size across both zones (default: `16 GiB`).
    pub max_bytes: u64,
    /// Full-chunk block size matching L1 `ChunkCache` (default: `4 MiB`).
    pub full_block_size: usize,
    /// Sub-chunk block size matching L1 `ChunkCache` (default: `256 KiB`).
    pub sub_block_size: usize,
    /// Percentage of `max_bytes` reserved for the `256 KiB` Sub Zone (default: `15`, clamped `0..=50`).
    pub sub_zone_percent: u8,
    /// 3-tier admission preset (`Performance`, `Balanced`, `Endurance`).
    pub preset: DiskCachePreset,
    /// Sustained write-rate budget in `MiB/s` applied in `DiskCachePreset::Balanced` (default: `150`).
    pub balanced_write_limit_mib_per_sec: u64,
    /// Optional on-disk AEAD block encryption mode.
    pub cipher_mode: DiskCacheCipherMode,
    /// 256-bit key used when `cipher_mode != Off`.
    pub master_key: Option<DiskCacheMasterKey>,
    /// Minimum free-space ratio on the host cache volume before pausing new allocations (default: `0.10`).
    pub min_free_space_ratio: f64,
    /// Minimum absolute free bytes on the host cache volume before pausing new allocations (default: `5 GiB`).
    pub min_free_space_bytes: u64,
    /// Bounded async writer queue length (`Drop-on-Full`, default: `32` blocks).
    pub writer_queue_capacity: usize,
    /// Number of parallel background L2 writer threads (`1..=8`, default: `2..=4` by CPU count).
    pub writer_threads: usize,
    /// Maximum size of each individual slab file (default: `256 MiB`, exFAT-safe & fast physical shrink).
    pub slab_max_bytes: u64,
    /// Opens slab files with `FILE_FLAG_NO_BUFFERING` to bypass Windows OS page-cache RAM
    /// completely (useful for honest Cold SSD benchmarks or eliminating RAM double-buffering).
    pub direct_io: bool,
    /// Adds `FILE_FLAG_WRITE_THROUGH` so writes flush directly past OS write-back cache.
    pub write_through: bool,
    /// Interval between automatic reconnect probes while in `Degraded` state (default: `10s`).
    pub health_probe_interval: Duration,
    /// Optional callback invoked when cache transitions `Healthy <-> Degraded`.
    pub on_health_change: Option<DiskCacheHealthHook>,
    /// Optional custom free-space probe (primarily for deterministic unit testing).
    pub free_space_probe: Option<FreeSpaceProbe>,
}

impl fmt::Debug for DiskCacheConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DiskCacheConfig")
            .field("cache_dir", &self.cache_dir)
            .field("max_bytes", &self.max_bytes)
            .field("full_block_size", &self.full_block_size)
            .field("sub_block_size", &self.sub_block_size)
            .field("sub_zone_percent", &self.sub_zone_percent)
            .field("preset", &self.preset)
            .field("cipher_mode", &self.cipher_mode)
            .field("has_master_key", &self.master_key.is_some())
            .field("writer_threads", &self.writer_threads)
            .field("direct_io", &self.direct_io)
            .field("write_through", &self.write_through)
            .field("min_free_space_ratio", &self.min_free_space_ratio)
            .field("min_free_space_bytes", &self.min_free_space_bytes)
            .finish()
    }
}

impl Default for DiskCacheConfig {
    fn default() -> Self {
        Self {
            cache_dir: std::env::temp_dir().join("VeloMountCache"),
            max_bytes: 16 * 1024 * 1024 * 1024, // 16 GiB
            full_block_size: 4 * 1024 * 1024,   // 4 MiB
            sub_block_size: 256 * 1024,         // 256 KiB
            sub_zone_percent: 15,
            preset: DiskCachePreset::Balanced,
            balanced_write_limit_mib_per_sec: 150,
            cipher_mode: DiskCacheCipherMode::Off,
            master_key: None,
            min_free_space_ratio: 0.10,
            min_free_space_bytes: 5 * 1024 * 1024 * 1024, // 5 GiB
            writer_queue_capacity: 32,
            writer_threads: default_writer_threads(),
            slab_max_bytes: 256 * 1024 * 1024, // 256 MiB (exFAT safe & granular physical shrink)
            direct_io: false,
            write_through: false,
            health_probe_interval: Duration::from_secs(10),
            on_health_change: None,
            free_space_probe: None,
        }
    }
}

/// Plain-language effectiveness verdict computed from cumulative L1/L2/Remote telemetry.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum DiskCacheVerdict {
    /// Cache is disabled or external SSD volume is currently detached.
    #[default]
    Inactive,
    /// Not enough L2 traffic yet to draw a fair conclusion (avoids false alarms right after setup).
    WarmingUp,
    /// Strong ROI: high L2 hit rate (`>= 40%`) or SSD reads exceed `1.5x` SSD writes.
    HighlyEffective,
    /// Solid moderate benefit (`>= 15%` L2 hit rate or `>= 0.4x` read/write ratio).
    ModerateBenefit,
    /// Heavy one-shot writes (`>= 512 MiB` written and writes > `3x` reads) under Performance/Balanced;
    /// switching to `Endurance (2-Hit)` will sharply cut SSD wear.
    SuggestEndurance,
    /// Large volume observed (`>= 1 GiB` & `>= 64` L2 lookups) yet very low reuse (`< 10%` hits,
    /// `< 0.25x` read/write ratio); RAM-only cache may suit this workload better.
    LowFit,
}

/// Persisted per-day L1/L2/Remote cache activity summary (14-day rolling history).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DiskCacheDailyBucket {
    /// Days since Unix epoch (`1970-01-01` UTC).
    pub epoch_day: u32,
    pub l1_ram_bytes: u64,
    pub l2_ssd_read_bytes: u64,
    pub remote_read_bytes: u64,
    pub ssd_written_bytes: u64,
    pub l2_hits: u64,
    pub l2_misses: u64,
}

impl DiskCacheDailyBucket {
    pub fn l2_hit_rate_percent(&self) -> f64 {
        let total = self.l2_hits.saturating_add(self.l2_misses);
        if total == 0 {
            0.0
        } else {
            (self.l2_hits as f64) * 100.0 / (total as f64)
        }
    }
}

/// Returns current UTC day index since `1970-01-01`.
#[inline]
pub fn current_epoch_day() -> u32 {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    (secs / 86_400) as u32
}

/// Converts a Unix `epoch_day` into civil `(month, day)` (Howard Hinnant's algorithm, zero deps).
pub fn epoch_day_to_month_day(epoch_day: u32) -> (u32, u32) {
    let z = i64::from(epoch_day) + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (m as u32, d as u32)
}

/// Real-time and persisted cumulative telemetry snapshot of [`DiskBlockCache`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DiskCacheStats {
    pub healthy: bool,
    pub degraded_reason: Option<String>,
    pub preset: DiskCachePreset,
    pub cipher_name: &'static str,
    pub hits: u64,
    pub misses: u64,
    pub ghost_hits: u64,
    pub admitted_writes: u64,
    pub rejected_writes: u64,
    pub rejected_write_bytes: u64,
    pub dropped_writes: u64,
    pub corrupt_reads: u64,
    pub l1_ram_read_bytes: u64,
    pub bytes_read_from_ssd: u64,
    pub remote_read_bytes: u64,
    pub bytes_written_to_ssd: u64,
    pub ssd_read_us: u64,
    pub remote_read_us: u64,
    pub used_bytes: u64,
    pub max_bytes: u64,
    pub full_slots_used: usize,
    pub full_slots_cap: usize,
    pub sub_slots_used: usize,
    pub sub_slots_cap: usize,
    pub free_space_paused: bool,
    /// Rolling 14-day daily activity buckets (oldest -> today).
    pub daily_history: Vec<DiskCacheDailyBucket>,
}

impl DiskCacheStats {
    /// Returns L2 hit percentage `0.0..=100.0` (or `0.0` if no L2 lookups yet).
    pub fn hit_rate_percent(&self) -> f64 {
        let total = self.hits.saturating_add(self.misses);
        if total == 0 {
            0.0
        } else {
            (self.hits as f64) * 100.0 / (total as f64)
        }
    }

    /// Total bytes served locally (L1 RAM + L2 SSD) as a percentage of all reads (`0.0..=100.0`).
    pub fn local_offload_percent(&self) -> f64 {
        let local = self.l1_ram_read_bytes.saturating_add(self.bytes_read_from_ssd);
        let total = local.saturating_add(self.remote_read_bytes);
        if total == 0 {
            0.0
        } else {
            (local as f64) * 100.0 / (total as f64)
        }
    }

    /// Ratio of bytes served from SSD divided by bytes written to SSD (`>= 1.0` means net positive ROI).
    pub fn read_to_write_ratio(&self) -> f64 {
        if self.bytes_written_to_ssd == 0 {
            if self.bytes_read_from_ssd > 0 {
                99.9
            } else {
                0.0
            }
        } else {
            (self.bytes_read_from_ssd as f64) / (self.bytes_written_to_ssd as f64)
        }
    }

    /// Estimated wall-clock seconds saved by serving `bytes_read_from_ssd` from SSD instead of remote.
    pub fn estimated_time_saved_secs(&self) -> f64 {
        if self.bytes_read_from_ssd == 0 {
            return 0.0;
        }
        let remote_us_per_byte = if self.remote_read_bytes >= 1024 * 1024 && self.remote_read_us > 0
        {
            (self.remote_read_us as f64) / (self.remote_read_bytes as f64)
        } else {
            // Conservative fallback (~40 MiB/s remote baseline) when session started 100% warm
            1_000_000.0 / (40.0 * 1024.0 * 1024.0)
        };
        let est_remote_us = (self.bytes_read_from_ssd as f64) * remote_us_per_byte;
        let saved_us = (est_remote_us - (self.ssd_read_us as f64)).max(0.0);
        saved_us / 1_000_000.0
    }

    /// Computes a concise, beginner-friendly effectiveness verdict from cumulative metrics.
    pub fn verdict(&self) -> DiskCacheVerdict {
        if !self.healthy {
            return DiskCacheVerdict::Inactive;
        }
        let l2_lookups = self.hits.saturating_add(self.misses);
        let l2_plus_remote = self
            .bytes_read_from_ssd
            .saturating_add(self.remote_read_bytes);
        let hit_pct = self.hit_rate_percent();
        let rw_ratio = self.read_to_write_ratio();

        // Require sufficient L2 activity before diagnosing low fit so brand-new setups never alarm users.
        if l2_lookups < 16 || l2_plus_remote < 64 * 1024 * 1024 {
            return DiskCacheVerdict::WarmingUp;
        }
        if hit_pct >= 40.0 || (self.hits >= 16 && rw_ratio >= 1.5) {
            return DiskCacheVerdict::HighlyEffective;
        }
        if hit_pct >= 15.0 || (self.hits >= 8 && rw_ratio >= 0.4) {
            return DiskCacheVerdict::ModerateBenefit;
        }
        if self.preset != DiskCachePreset::Endurance
            && self.bytes_written_to_ssd >= 512 * 1024 * 1024
            && self.bytes_written_to_ssd > self.bytes_read_from_ssd.saturating_mul(3)
        {
            return DiskCacheVerdict::SuggestEndurance;
        }
        if l2_lookups >= 64 && l2_plus_remote >= 512 * 1024 * 1024 && hit_pct < 10.0 && rw_ratio < 0.25 {
            return DiskCacheVerdict::LowFit;
        }
        DiskCacheVerdict::WarmingUp
    }
}

/// Content fingerprint used to compute collision-free 128-bit content-addressed block keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ContentFingerprint<'a> {
    pub file_size: u64,
    pub last_write_time: u64,
    pub etag: Option<&'a str>,
}

impl<'a> ContentFingerprint<'a> {
    pub const fn new(file_size: u64, last_write_time: u64, etag: Option<&'a str>) -> Self {
        Self {
            file_size,
            last_write_time,
            etag,
        }
    }
}

fn normalize_etag_for_l2_key(raw: &str) -> &str {
    let t = raw.trim();
    t.strip_prefix("W/")
        .or_else(|| t.strip_prefix("w/"))
        .unwrap_or(t)
        .trim()
}

/// Computes a deterministic 128-bit content-addressed block key (`SHA-256` truncated to 16 bytes).
///
/// Any change in remote file size, modification timestamp, ETag/cTag, or namespace epoch
/// produces a completely distinct key — guaranteeing zero stale reads after remote edits.
/// Weak ETag prefixes (`W/`) are normalized away so servers like Apache `mod_dav` that promote
/// a same-second `W/"..."` to strong `"..."` after 1 second preserve L2 SSD cache hits.
#[allow(clippy::too_many_arguments)]
pub fn compute_block_key(
    namespace: &str,
    namespace_epoch: u64,
    canonical_path: &str,
    file_size: u64,
    last_write_time: u64,
    etag: Option<&str>,
    start_offset: u64,
    is_full: bool,
) -> [u8; 16] {
    let mut h = Sha256::new();
    h.update(b"VMCKEY01");
    h.update((namespace.len() as u32).to_le_bytes());
    h.update(namespace.as_bytes());
    h.update(namespace_epoch.to_le_bytes());
    h.update((canonical_path.len() as u32).to_le_bytes());
    h.update(canonical_path.as_bytes());
    h.update(file_size.to_le_bytes());
    h.update(last_write_time.to_le_bytes());
    match etag {
        Some(tag) => {
            let norm = normalize_etag_for_l2_key(tag);
            h.update((norm.len() as u32).to_le_bytes());
            h.update(norm.as_bytes());
        }
        None => {
            h.update(0u32.to_le_bytes());
        }
    }
    h.update(start_offset.to_le_bytes());
    h.update([u8::from(is_full)]);
    let digest = h.finalize();
    let mut key = [0u8; 16];
    key.copy_from_slice(&digest[..16]);
    key
}

/// Fast pure-Rust 4-lane 64-bit integrity checksum for plaintext blocks (no unsafe, >6 GB/s).
#[inline]
pub fn fast_checksum64(header_prefix: &[u8], payload: &[u8]) -> u64 {
    const P1: u64 = 0x9E37_79B1_85EB_CA87;
    const P2: u64 = 0xC2B2_AE3D_27D4_EB4F;
    const P3: u64 = 0x1656_67B1_9E37_79F9;
    const P4: u64 = 0x85EB_CA77_C2B2_AE63;
    const P5: u64 = 0x27D4_EB2F_1656_67C5;

    let mut s0 = P1.wrapping_add(P2);
    let mut s1 = P2;
    let mut s2 = 0u64;
    let mut s3 = 0u64.wrapping_sub(P1);

    let mut feed_bytes = |data: &[u8]| {
        let (chunks, rem) = data.as_chunks::<32>();
        for c in chunks {
            let v0 = u64::from_le_bytes([c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7]]);
            let v1 = u64::from_le_bytes([c[8], c[9], c[10], c[11], c[12], c[13], c[14], c[15]]);
            let v2 = u64::from_le_bytes([c[16], c[17], c[18], c[19], c[20], c[21], c[22], c[23]]);
            let v3 = u64::from_le_bytes([c[24], c[25], c[26], c[27], c[28], c[29], c[30], c[31]]);
            s0 = s0.wrapping_add(v0.wrapping_mul(P2)).rotate_left(31).wrapping_mul(P1);
            s1 = s1.wrapping_add(v1.wrapping_mul(P2)).rotate_left(31).wrapping_mul(P1);
            s2 = s2.wrapping_add(v2.wrapping_mul(P2)).rotate_left(31).wrapping_mul(P1);
            s3 = s3.wrapping_add(v3.wrapping_mul(P2)).rotate_left(31).wrapping_mul(P1);
        }
        let (words, tail) = rem.as_chunks::<8>();
        for w in words {
            let v = u64::from_le_bytes(*w);
            s0 ^= v.wrapping_mul(P2).rotate_left(31).wrapping_mul(P1);
            s0 = s0.rotate_left(27).wrapping_mul(P1).wrapping_add(P4);
        }
        for &b in tail {
            s1 ^= u64::from(b).wrapping_mul(P5);
            s1 = s1.rotate_left(11).wrapping_mul(P1);
        }
    };

    feed_bytes(header_prefix);
    feed_bytes(payload);

    let mut h = s0
        .rotate_left(1)
        .wrapping_add(s1.rotate_left(7))
        .wrapping_add(s2.rotate_left(12))
        .wrapping_add(s3.rotate_left(18));
    h ^= (header_prefix.len() as u64).wrapping_add(payload.len() as u64);
    h ^= h >> 33;
    h = h.wrapping_mul(P2);
    h ^= h >> 29;
    h = h.wrapping_mul(P3);
    h ^ (h >> 32)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ZoneKind {
    Full,
    Sub,
}

impl ZoneKind {
    const fn prefix(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::Sub => "sub",
        }
    }

    const fn is_full(self) -> bool {
        matches!(self, Self::Full)
    }
}

#[derive(Clone, Copy, Debug)]
struct SlotMeta {
    slot_id: u32,
    payload_len: u32,
    cipher_id: u32,
    namespace_id: u16,
    write_seq: u64,
}

struct ZoneLayout {
    kind: ZoneKind,
    payload_cap: usize,
    slot_stride: usize,
    slots_per_slab: u32,
    max_slots: u32,
    small_cap: usize,
    main_cap: usize,
    ghost_cap: usize,
}

impl ZoneLayout {
    fn new(kind: ZoneKind, payload_cap: usize, zone_budget_bytes: u64, slab_max_bytes: u64) -> Self {
        let raw_stride = payload_cap + AEAD_TAG_LEN + SLOT_TRAILER_LEN;
        let slot_stride = raw_stride.next_multiple_of(PAGE_ALIGN);
        let eff_slab = slab_max_bytes.max(slot_stride as u64);
        let slots_per_slab = (eff_slab / slot_stride as u64).clamp(1, u32::MAX as u64) as u32;
        let max_slots = (zone_budget_bytes / slot_stride as u64).min(u32::MAX as u64) as u32;
        let total = max_slots as usize;
        let (small_cap, main_cap) = if total == 0 {
            (0, 0)
        } else if total < 4 {
            (total, 0)
        } else {
            let s = (total * 15 / 100).max(1).min(total - 1);
            (s, total - s)
        };
        let ghost_cap = total.max(64);
        Self {
            kind,
            payload_cap,
            slot_stride,
            slots_per_slab,
            max_slots,
            small_cap,
            main_cap,
            ghost_cap,
        }
    }

    #[inline]
    fn slot_location(&self, slot_id: u32) -> (usize, u64) {
        let slab_idx = (slot_id / self.slots_per_slab) as usize;
        let in_slab = (slot_id % self.slots_per_slab) as u64;
        (slab_idx, in_slab * (self.slot_stride as u64))
    }

    fn slab_file_path(&self, dir: &Path, slab_idx: usize) -> PathBuf {
        dir.join(format!("{}_{slab_idx:04}.vcache", self.kind.prefix()))
    }
}

struct ZoneIndex {
    key_to_slot: HashMap<[u8; 16], SlotMeta>,
    slot_to_key: Vec<Option<[u8; 16]>>,
    small_queue: VecDeque<u32>,
    main_queue: VecDeque<u32>,
    ghost_queue: VecDeque<[u8; 16]>,
    ghost_set: HashSet<[u8; 16]>,
    free_slots: Vec<u32>,
    /// Keys currently being encrypted & written by parallel L2 writer workers (prevents duplicate slots).
    in_flight_keys: HashSet<[u8; 16]>,
    /// Physical slots currently reserved by in-flight parallel writers (prevents tail-slab truncation races).
    in_flight_slots: HashSet<u32>,
    next_alloc_slot: u32,
    used_bytes: u64,
}

impl ZoneIndex {
    fn new(max_slots: u32) -> Self {
        Self {
            key_to_slot: HashMap::new(),
            slot_to_key: vec![None; max_slots as usize],
            small_queue: VecDeque::new(),
            main_queue: VecDeque::new(),
            ghost_queue: VecDeque::new(),
            ghost_set: HashSet::new(),
            free_slots: Vec::new(),
            in_flight_keys: HashSet::new(),
            in_flight_slots: HashSet::new(),
            next_alloc_slot: 0,
            used_bytes: 0,
        }
    }

    fn clear(&mut self) {
        self.key_to_slot.clear();
        self.slot_to_key.fill(None);
        self.small_queue.clear();
        self.main_queue.clear();
        self.ghost_queue.clear();
        self.ghost_set.clear();
        self.free_slots.clear();
        self.in_flight_keys.clear();
        self.in_flight_slots.clear();
        self.next_alloc_slot = 0;
        self.used_bytes = 0;
    }

    fn push_ghost(&mut self, key: [u8; 16], ghost_cap: usize) {
        if ghost_cap == 0 || self.ghost_set.contains(&key) {
            return;
        }
        while self.ghost_queue.len() >= ghost_cap {
            if let Some(old) = self.ghost_queue.pop_front() {
                self.ghost_set.remove(&old);
            } else {
                break;
            }
        }
        self.ghost_queue.push_back(key);
        self.ghost_set.insert(key);
    }

    fn take_from_ghost(&mut self, key: &[u8; 16]) -> bool {
        if self.ghost_set.remove(key) {
            // Lazy removal from ghost_queue: skipped when popped if not in ghost_set
            true
        } else {
            false
        }
    }

    fn remove_slot_mapping(&mut self, slot_id: u32) -> Option<[u8; 16]> {
        let idx = slot_id as usize;
        if idx >= self.slot_to_key.len() {
            return None;
        }
        let old_key = self.slot_to_key[idx].take()?;
        if let Some(meta) = self.key_to_slot.remove(&old_key) {
            self.used_bytes = self.used_bytes.saturating_sub(u64::from(meta.payload_len));
        }
        Some(old_key)
    }

    /// Evicts one slot from `main_queue` using S3-FIFO's 2-bit second-chance clock.
    fn evict_from_main(&mut self, freqs: &[AtomicU8]) -> Option<u32> {
        let max_iters = self.main_queue.len().saturating_mul(4).max(1);
        for _ in 0..max_iters {
            let sid = self.main_queue.pop_front()?;
            let f = freqs[sid as usize].load(Ordering::Acquire);
            if f > 0 {
                freqs[sid as usize].store(f.saturating_sub(1), Ordering::Release);
                self.main_queue.push_back(sid);
            } else {
                let _ = self.remove_slot_mapping(sid);
                return Some(sid);
            }
        }
        // Fallback guarantee (should never be hit since freq <= 3)
        let sid = self.main_queue.pop_front()?;
        freqs[sid as usize].store(0, Ordering::Release);
        let _ = self.remove_slot_mapping(sid);
        Some(sid)
    }

    /// Exact SOSP '23 S3-FIFO eviction step: called only when the zone is full (or disk growth
    /// is paused). Drains `small_queue` whenever `small.len() >= small_cap`, promoting hot entries
    /// (`freq > 0`) into `main_queue` and moving cold 1-hit entries into `ghost`, otherwise runs
    /// second-chance clock eviction on `main_queue`.
    fn evict_one_slot(&mut self, layout: &ZoneLayout, freqs: &[AtomicU8]) -> Option<u32> {
        loop {
            if self.small_queue.len() >= layout.small_cap && !self.small_queue.is_empty() {
                let sid = self.small_queue.pop_front()?;
                let f = freqs[sid as usize].swap(0, Ordering::AcqRel);
                if f > 0 && layout.main_cap > 0 {
                    self.main_queue.push_back(sid);
                    if self.main_queue.len() > layout.main_cap {
                        return self.evict_from_main(freqs);
                    }
                } else {
                    if let Some(old_key) = self.remove_slot_mapping(sid) {
                        self.push_ghost(old_key, layout.ghost_cap);
                    }
                    return Some(sid);
                }
            } else if !self.main_queue.is_empty() {
                return self.evict_from_main(freqs);
            } else {
                let sid = self.small_queue.pop_front()?;
                freqs[sid as usize].store(0, Ordering::Release);
                if let Some(old_key) = self.remove_slot_mapping(sid) {
                    self.push_ghost(old_key, layout.ghost_cap);
                }
                return Some(sid);
            }
        }
    }

    /// Reserves a physical slot for a new insertion targeting either `Small` or `Main`.
    /// During cold fill (`live_slots < max_slots`), utilizes free capacity without premature
    /// eviction; once full (or free-space paused), runs exact S3-FIFO eviction.
    fn reserve_slot(
        &mut self,
        layout: &ZoneLayout,
        freqs: &[AtomicU8],
        target_main: bool,
        allow_grow: bool,
    ) -> Option<(u32, bool)> {
        if layout.max_slots == 0 {
            return None;
        }
        let go_main = target_main && layout.main_cap > 0;
        let live_slots =
            self.small_queue.len() + self.main_queue.len() + self.in_flight_slots.len();

        // If zone still has unused capacity, never evict prematurely!
        if live_slots < layout.max_slots as usize {
            if let Some(sid) = self.free_slots.pop() {
                freqs[sid as usize].store(0, Ordering::Release);
                return Some((sid, go_main));
            }
            if allow_grow && self.next_alloc_slot < layout.max_slots {
                let sid = self.next_alloc_slot;
                self.next_alloc_slot += 1;
                freqs[sid as usize].store(0, Ordering::Release);
                return Some((sid, go_main));
            }
        }

        // Zone is at hard capacity (or host free-space guard paused growth): evict via S3-FIFO
        let recycled = self.evict_one_slot(layout, freqs)?;
        freqs[recycled as usize].store(0, Ordering::Release);
        Some((recycled, go_main))
    }
}

struct ZoneRuntime {
    layout: ZoneLayout,
    index: RwLock<ZoneIndex>,
    /// Lock-free 2-bit (`0..=3`) per-slot access counter bumped on every read hit.
    freqs: Vec<AtomicU8>,
    /// Open slab file handles (`Arc<File>`) allowing lock-free concurrent `seek_read` & `seek_write`.
    slabs: RwLock<Vec<Option<Arc<File>>>>,
    direct_io: bool,
    write_through: bool,
}

impl ZoneRuntime {
    fn new(layout: ZoneLayout, direct_io: bool, write_through: bool) -> Self {
        let max_slots = layout.max_slots;
        let mut freqs = Vec::with_capacity(max_slots as usize);
        for _ in 0..max_slots {
            freqs.push(AtomicU8::new(0));
        }
        Self {
            index: RwLock::new(ZoneIndex::new(max_slots)),
            freqs,
            slabs: RwLock::new(Vec::new()),
            layout,
            direct_io,
            write_through,
        }
    }

    #[inline]
    fn open_flags(&self) -> u32 {
        match (self.direct_io, self.write_through) {
            (true, true) => FILE_FLAG_NO_BUFFERING | FILE_FLAG_WRITE_THROUGH,
            (true, false) => FILE_FLAG_NO_BUFFERING,
            (false, true) => FILE_FLAG_WRITE_THROUGH | FILE_FLAG_RANDOM_ACCESS,
            (false, false) => FILE_FLAG_RANDOM_ACCESS,
        }
    }

    #[inline]
    fn bump_freq(&self, slot_id: u32) {
        let Some(atom) = self.freqs.get(slot_id as usize) else {
            return;
        };
        let mut cur = atom.load(Ordering::Relaxed);
        while cur < 3 {
            match atom.compare_exchange_weak(cur, cur + 1, Ordering::Relaxed, Ordering::Relaxed) {
                Ok(_) => break,
                Err(actual) => cur = actual,
            }
        }
    }

    fn get_or_open_slab(&self, dir: &Path, slab_idx: usize, create: bool) -> io::Result<Arc<File>> {
        {
            let guard = self.slabs.read().unwrap_or_else(|e| e.into_inner());
            if let Some(Some(f)) = guard.get(slab_idx) {
                return Ok(f.clone());
            }
        }
        let path = self.layout.slab_file_path(dir, slab_idx);
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(create)
            .custom_flags(self.open_flags())
            .open(&path)?;
        let arc = Arc::new(file);
        let mut guard = self.slabs.write().unwrap_or_else(|e| e.into_inner());
        if guard.len() <= slab_idx {
            guard.resize_with(slab_idx + 1, || None);
        }
        if let Some(existing) = &guard[slab_idx] {
            return Ok(existing.clone());
        }
        guard[slab_idx] = Some(arc.clone());
        Ok(arc)
    }

    fn close_slab(&self, slab_idx: usize) {
        let mut guard = self.slabs.write().unwrap_or_else(|e| e.into_inner());
        if let Some(slot) = guard.get_mut(slab_idx) {
            *slot = None;
        }
    }

    fn close_all_slabs(&self) {
        let mut guard = self.slabs.write().unwrap_or_else(|e| e.into_inner());
        guard.clear();
    }
}

struct WriteBudget {
    bytes_per_sec: f64,
    tokens: f64,
    burst_cap: f64,
    last_refill: Instant,
}

impl WriteBudget {
    fn new(mib_per_sec: u64) -> Self {
        let bps = (mib_per_sec.max(1) as f64) * 1024.0 * 1024.0;
        let burst = bps.max(16.0 * 1024.0 * 1024.0);
        Self {
            bytes_per_sec: bps,
            tokens: burst,
            burst_cap: burst,
            last_refill: Instant::now(),
        }
    }

    fn try_consume(&mut self, bytes: usize) -> bool {
        let now = Instant::now();
        let elapsed = now.duration_since(self.last_refill).as_secs_f64();
        self.last_refill = now;
        self.tokens = (self.tokens + elapsed * self.bytes_per_sec).min(self.burst_cap);
        let cost = bytes as f64;
        if self.tokens >= cost {
            self.tokens -= cost;
            true
        } else {
            false
        }
    }
}

struct WriteJob {
    key: [u8; 16],
    namespace_id: u16,
    is_full: bool,
    bytes: Arc<Vec<u8>>,
}

struct WriterPoolState {
    queue: VecDeque<WriteJob>,
    max_queue: usize,
    active_workers: usize,
    paused_for_clear: bool,
    shutdown: bool,
}

struct WriterCoordinator {
    state: Mutex<WriterPoolState>,
    not_empty: Condvar,
    not_full: Condvar,
    idle: Condvar,
}

impl WriterCoordinator {
    fn new(max_queue: usize) -> Self {
        Self {
            state: Mutex::new(WriterPoolState {
                queue: VecDeque::with_capacity(max_queue),
                max_queue,
                active_workers: 0,
                paused_for_clear: false,
                shutdown: false,
            }),
            not_empty: Condvar::new(),
            not_full: Condvar::new(),
            idle: Condvar::new(),
        }
    }

    fn try_enqueue(&self, job: WriteJob) -> bool {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.shutdown || st.paused_for_clear || st.queue.len() >= st.max_queue {
            return false;
        }
        st.queue.push_back(job);
        self.not_empty.notify_one();
        true
    }

    fn enqueue_blocking(&self, job: WriteJob) -> bool {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        while !st.shutdown && (st.paused_for_clear || st.queue.len() >= st.max_queue) {
            st = self.not_full.wait(st).unwrap_or_else(|e| e.into_inner());
        }
        if st.shutdown {
            return false;
        }
        st.queue.push_back(job);
        self.not_empty.notify_one();
        true
    }

    fn wait_idle(&self) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        while !st.queue.is_empty() || st.active_workers > 0 {
            st = self.idle.wait(st).unwrap_or_else(|e| e.into_inner());
        }
    }
}

struct CryptoRuntime {
    cipher_id: u32,
    key_id: u64,
    aead_aes: Option<LessSafeKey>,
    aead_chacha: Option<LessSafeKey>,
}

impl CryptoRuntime {
    fn new(mode: DiskCacheCipherMode, master_key: Option<&DiskCacheMasterKey>) -> io::Result<Self> {
        let cipher_id = resolve_cipher_id(mode);
        if cipher_id == CIPHER_ID_PLAIN {
            return Ok(Self {
                cipher_id: CIPHER_ID_PLAIN,
                key_id: 0,
                aead_aes: None,
                aead_chacha: None,
            });
        }
        let mk = master_key.ok_or_else(|| {
            io::Error::new(
                ErrorKind::InvalidInput,
                "DiskCacheConfig::master_key is required when encryption is enabled",
            )
        })?;
        // Build BOTH keys so existing blocks encrypted under either AES-GCM or ChaCha20
        // (e.g. if an external SSD moves between a modern desktop and an older laptop) decrypt seamlessly!
        let aes_unbound = UnboundKey::new(&AES_256_GCM, mk.as_bytes())
            .map_err(|_| io::Error::other("failed initializing AES-256-GCM key"))?;
        let chacha_unbound = UnboundKey::new(&CHACHA20_POLY1305, mk.as_bytes())
            .map_err(|_| io::Error::other("failed initializing ChaCha20-Poly1305 key"))?;
        Ok(Self {
            cipher_id,
            key_id: mk.key_id(),
            aead_aes: Some(LessSafeKey::new(aes_unbound)),
            aead_chacha: Some(LessSafeKey::new(chacha_unbound)),
        })
    }

    fn key_for_cipher(&self, cipher_id: u32) -> Option<&LessSafeKey> {
        match cipher_id {
            CIPHER_ID_AES_256_GCM => self.aead_aes.as_ref(),
            CIPHER_ID_CHACHA20_POLY1305 => self.aead_chacha.as_ref(),
            _ => None,
        }
    }
}

fn make_nonce(nonce_epoch: u32, write_seq: u64) -> Nonce {
    let mut raw = [0u8; 12];
    raw[..4].copy_from_slice(&nonce_epoch.to_le_bytes());
    raw[4..12].copy_from_slice(&write_seq.to_le_bytes());
    Nonce::assume_unique_for_key(raw)
}

#[allow(clippy::too_many_arguments)]
fn encode_slot_trailer(
    key: &[u8; 16],
    payload_len: u32,
    cipher_id: u32,
    nonce_epoch: u32,
    write_seq: u64,
    key_id: u64,
    checksum: u64,
    is_full: bool,
) -> [u8; SLOT_TRAILER_LEN] {
    let mut tr = [0u8; SLOT_TRAILER_LEN];
    tr[0..8].copy_from_slice(SLOT_MAGIC);
    tr[8..24].copy_from_slice(key);
    tr[24..28].copy_from_slice(&payload_len.to_le_bytes());
    tr[28..32].copy_from_slice(&cipher_id.to_le_bytes());
    tr[32..36].copy_from_slice(&nonce_epoch.to_le_bytes());
    tr[36..44].copy_from_slice(&write_seq.to_le_bytes());
    tr[44..52].copy_from_slice(&key_id.to_le_bytes());
    tr[52..60].copy_from_slice(&checksum.to_le_bytes());
    tr[60..64].copy_from_slice(&u32::from(is_full).to_le_bytes());
    tr
}

struct ParsedSlotTrailer {
    key: [u8; 16],
    payload_len: u32,
    cipher_id: u32,
    nonce_epoch: u32,
    write_seq: u64,
    key_id: u64,
    checksum: u64,
    is_full: bool,
}

fn decode_slot_trailer(raw: &[u8]) -> Option<ParsedSlotTrailer> {
    if raw.len() < SLOT_TRAILER_LEN || &raw[0..8] != SLOT_MAGIC {
        return None;
    }
    let mut key = [0u8; 16];
    key.copy_from_slice(&raw[8..24]);
    let payload_len = u32::from_le_bytes(raw[24..28].try_into().ok()?);
    let cipher_id = u32::from_le_bytes(raw[28..32].try_into().ok()?);
    let nonce_epoch = u32::from_le_bytes(raw[32..36].try_into().ok()?);
    let write_seq = u64::from_le_bytes(raw[36..44].try_into().ok()?);
    let key_id = u64::from_le_bytes(raw[44..52].try_into().ok()?);
    let checksum = u64::from_le_bytes(raw[52..60].try_into().ok()?);
    let flags = u32::from_le_bytes(raw[60..64].try_into().ok()?);
    Some(ParsedSlotTrailer {
        key,
        payload_len,
        cipher_id,
        nonce_epoch,
        write_seq,
        key_id,
        checksum,
        is_full: (flags & 1) != 0,
    })
}

/// Computes the byte padding needed inside a heap buffer to align the slice pointer to `PAGE_ALIGN`
/// (required by Windows `FILE_FLAG_NO_BUFFERING`, 100% safe Rust under `#![forbid(unsafe_code)]`).
#[inline]
fn page_align_offset(buf: &[u8]) -> usize {
    let rem = (buf.as_ptr() as usize) % PAGE_ALIGN;
    if rem == 0 {
        0
    } else {
        PAGE_ALIGN - rem
    }
}

/// Detects OS I/O errors caused by an unplugged, missing, or unmounted external SSD/volume.
fn is_device_unavailable_error(err: &io::Error) -> bool {
    if matches!(
        err.kind(),
        ErrorKind::NotFound | ErrorKind::PermissionDenied | ErrorKind::BrokenPipe
    ) {
        return true;
    }
    matches!(
        err.raw_os_error(),
        Some(2 | 3 | 15 | 21 | 23 | 55 | 67 | 1112 | 1117 | 1167)
    )
}

fn seek_read_exact(file: &File, mut buf: &mut [u8], mut offset: u64) -> io::Result<()> {
    while !buf.is_empty() {
        let n = file.seek_read(buf, offset)?;
        if n == 0 {
            return Err(io::Error::new(
                ErrorKind::UnexpectedEof,
                "truncated slab slot read",
            ));
        }
        buf = &mut buf[n..];
        offset = offset.saturating_add(n as u64);
    }
    Ok(())
}

fn seek_write_all(file: &File, mut buf: &[u8], mut offset: u64) -> io::Result<()> {
    while !buf.is_empty() {
        let n = file.seek_write(buf, offset)?;
        if n == 0 {
            return Err(io::Error::new(
                ErrorKind::WriteZero,
                "zero-byte slab slot write",
            ));
        }
        buf = &buf[n..];
        offset = offset.saturating_add(n as u64);
    }
    Ok(())
}

/// Lock-free today accumulators + compact 13-day past ring buffer (total RAM `< 1 KiB`).
struct DailyAnalytics {
    today_day: AtomicU64,
    today_l1_bytes: AtomicU64,
    today_l2_bytes: AtomicU64,
    today_remote_bytes: AtomicU64,
    today_ssd_written: AtomicU64,
    today_l2_hits: AtomicU64,
    today_l2_misses: AtomicU64,
    past_days: Mutex<VecDeque<DiskCacheDailyBucket>>,
}

impl DailyAnalytics {
    fn new() -> Self {
        Self {
            today_day: AtomicU64::new(u64::from(current_epoch_day())),
            today_l1_bytes: AtomicU64::new(0),
            today_l2_bytes: AtomicU64::new(0),
            today_remote_bytes: AtomicU64::new(0),
            today_ssd_written: AtomicU64::new(0),
            today_l2_hits: AtomicU64::new(0),
            today_l2_misses: AtomicU64::new(0),
            past_days: Mutex::new(VecDeque::with_capacity(MAX_DAILY_BUCKETS)),
        }
    }

    #[inline]
    fn ensure_today(&self) {
        let now_day = u64::from(current_epoch_day());
        if self.today_day.load(Ordering::Relaxed) == now_day {
            return;
        }
        let mut past = self.past_days.lock().unwrap_or_else(|e| e.into_inner());
        let prev_day = self.today_day.load(Ordering::Acquire);
        if prev_day == now_day {
            return;
        }
        let bucket = DiskCacheDailyBucket {
            epoch_day: prev_day as u32,
            l1_ram_bytes: self.today_l1_bytes.swap(0, Ordering::AcqRel),
            l2_ssd_read_bytes: self.today_l2_bytes.swap(0, Ordering::AcqRel),
            remote_read_bytes: self.today_remote_bytes.swap(0, Ordering::AcqRel),
            ssd_written_bytes: self.today_ssd_written.swap(0, Ordering::AcqRel),
            l2_hits: self.today_l2_hits.swap(0, Ordering::AcqRel),
            l2_misses: self.today_l2_misses.swap(0, Ordering::AcqRel),
        };
        if bucket.l1_ram_bytes > 0
            || bucket.l2_ssd_read_bytes > 0
            || bucket.remote_read_bytes > 0
            || bucket.ssd_written_bytes > 0
            || bucket.l2_hits > 0
            || bucket.l2_misses > 0
        {
            if let Some(last) = past.back_mut() {
                if last.epoch_day == bucket.epoch_day {
                    last.l1_ram_bytes = last.l1_ram_bytes.saturating_add(bucket.l1_ram_bytes);
                    last.l2_ssd_read_bytes =
                        last.l2_ssd_read_bytes.saturating_add(bucket.l2_ssd_read_bytes);
                    last.remote_read_bytes =
                        last.remote_read_bytes.saturating_add(bucket.remote_read_bytes);
                    last.ssd_written_bytes =
                        last.ssd_written_bytes.saturating_add(bucket.ssd_written_bytes);
                    last.l2_hits = last.l2_hits.saturating_add(bucket.l2_hits);
                    last.l2_misses = last.l2_misses.saturating_add(bucket.l2_misses);
                } else {
                    past.push_back(bucket);
                }
            } else {
                past.push_back(bucket);
            }
            while past.len() >= MAX_DAILY_BUCKETS {
                past.pop_front();
            }
        }
        self.today_day.store(now_day, Ordering::Release);
    }

    fn clear(&self) {
        let mut past = self.past_days.lock().unwrap_or_else(|e| e.into_inner());
        past.clear();
        self.today_day
            .store(u64::from(current_epoch_day()), Ordering::Release);
        self.today_l1_bytes.store(0, Ordering::Relaxed);
        self.today_l2_bytes.store(0, Ordering::Relaxed);
        self.today_remote_bytes.store(0, Ordering::Relaxed);
        self.today_ssd_written.store(0, Ordering::Relaxed);
        self.today_l2_hits.store(0, Ordering::Relaxed);
        self.today_l2_misses.store(0, Ordering::Relaxed);
    }

    fn load_buckets(&self, buckets: Vec<DiskCacheDailyBucket>) {
        let today = current_epoch_day();
        let mut past = self.past_days.lock().unwrap_or_else(|e| e.into_inner());
        past.clear();
        self.today_day.store(u64::from(today), Ordering::Release);
        self.today_l1_bytes.store(0, Ordering::Relaxed);
        self.today_l2_bytes.store(0, Ordering::Relaxed);
        self.today_remote_bytes.store(0, Ordering::Relaxed);
        self.today_ssd_written.store(0, Ordering::Relaxed);
        self.today_l2_hits.store(0, Ordering::Relaxed);
        self.today_l2_misses.store(0, Ordering::Relaxed);

        let cutoff = today.saturating_sub((MAX_DAILY_BUCKETS - 1) as u32);
        for b in buckets {
            if b.epoch_day < cutoff {
                continue;
            }
            if b.epoch_day == today {
                self.today_l1_bytes
                    .fetch_add(b.l1_ram_bytes, Ordering::Relaxed);
                self.today_l2_bytes
                    .fetch_add(b.l2_ssd_read_bytes, Ordering::Relaxed);
                self.today_remote_bytes
                    .fetch_add(b.remote_read_bytes, Ordering::Relaxed);
                self.today_ssd_written
                    .fetch_add(b.ssd_written_bytes, Ordering::Relaxed);
                self.today_l2_hits.fetch_add(b.l2_hits, Ordering::Relaxed);
                self.today_l2_misses
                    .fetch_add(b.l2_misses, Ordering::Relaxed);
            } else {
                past.push_back(b);
            }
        }
        while past.len() >= MAX_DAILY_BUCKETS {
            past.pop_front();
        }
    }

    /// Returns a contiguous 14-day slice ending on `today` (oldest -> newest).
    fn snapshot_14_days(&self) -> Vec<DiskCacheDailyBucket> {
        self.ensure_today();
        let today = self.today_day.load(Ordering::Acquire) as u32;
        let mut by_day: HashMap<u32, DiskCacheDailyBucket> = HashMap::new();
        {
            let past = self.past_days.lock().unwrap_or_else(|e| e.into_inner());
            for &b in past.iter() {
                by_day.insert(b.epoch_day, b);
            }
        }
        by_day.insert(
            today,
            DiskCacheDailyBucket {
                epoch_day: today,
                l1_ram_bytes: self.today_l1_bytes.load(Ordering::Relaxed),
                l2_ssd_read_bytes: self.today_l2_bytes.load(Ordering::Relaxed),
                remote_read_bytes: self.today_remote_bytes.load(Ordering::Relaxed),
                ssd_written_bytes: self.today_ssd_written.load(Ordering::Relaxed),
                l2_hits: self.today_l2_hits.load(Ordering::Relaxed),
                l2_misses: self.today_l2_misses.load(Ordering::Relaxed),
            },
        );

        let start = today.saturating_sub((MAX_DAILY_BUCKETS - 1) as u32);
        let mut out = Vec::with_capacity(MAX_DAILY_BUCKETS);
        for d in start..=today {
            out.push(
                by_day
                    .get(&d)
                    .copied()
                    .unwrap_or(DiskCacheDailyBucket {
                        epoch_day: d,
                        ..DiskCacheDailyBucket::default()
                    }),
            );
        }
        out
    }

    /// Returns only non-empty buckets for compact manifest serialization.
    fn persisted_buckets(&self) -> Vec<DiskCacheDailyBucket> {
        self.snapshot_14_days()
            .into_iter()
            .filter(|b| {
                b.l1_ram_bytes > 0
                    || b.l2_ssd_read_bytes > 0
                    || b.remote_read_bytes > 0
                    || b.ssd_written_bytes > 0
                    || b.l2_hits > 0
                    || b.l2_misses > 0
            })
            .collect()
    }
}

type TrackedPathKeys = HashMap<(String, String), Vec<(bool, [u8; 16])>>;

struct DiskCacheCore {
    config: DiskCacheConfig,
    crypto: CryptoRuntime,
    full_zone: ZoneRuntime,
    sub_zone: ZoneRuntime,
    namespace_epochs: RwLock<HashMap<String, u64>>,
    namespace_ids: RwLock<HashMap<String, u16>>,
    next_namespace_id: AtomicU64,
    /// Per-path invalidation epochs keyed by `(namespace, canonical_path_lowercase)` so same-second
    /// same-size overwrites on 1s-mtime backends (SFTP/FTP/NFS) can never read stale L2 blocks.
    path_epochs: RwLock<HashMap<(String, String), u64>>,
    /// Tracks L2 block keys written per `(namespace, canonical_path_lowercase)` for surgical slot removal.
    path_keys: RwLock<TrackedPathKeys>,
    write_budget: Mutex<WriteBudget>,
    manifest_lock: Mutex<()>,
    nonce_epoch: AtomicU64,
    next_write_seq: AtomicU64,
    healthy: AtomicBool,
    degraded_reason: Mutex<Option<String>>,
    last_health_probe: Mutex<Instant>,
    free_space_paused: AtomicBool,
    last_free_space_check: Mutex<Option<Instant>>,
    last_reclaim_attempt: Mutex<Option<Instant>>,
    dirty_since_save: AtomicBool,
    last_manifest_save: Mutex<Instant>,
    hits: AtomicU64,
    misses: AtomicU64,
    ghost_hits: AtomicU64,
    admitted_writes: AtomicU64,
    rejected_writes: AtomicU64,
    rejected_write_bytes: AtomicU64,
    dropped_writes: AtomicU64,
    corrupt_reads: AtomicU64,
    l1_ram_read_bytes: AtomicU64,
    bytes_read_from_ssd: AtomicU64,
    remote_read_bytes: AtomicU64,
    bytes_written_to_ssd: AtomicU64,
    ssd_read_us: AtomicU64,
    remote_read_us: AtomicU64,
    daily: DailyAnalytics,
    active_mounts: AtomicUsize,
}

impl DiskCacheCore {
    fn probe_disk_space(&self) -> Option<(u64, u64)> {
        if let Some(ref custom) = self.config.free_space_probe {
            custom(&self.config.cache_dir)
        } else {
            disk_space_for_path(&self.config.cache_dir)
        }
    }

    fn mark_degraded(&self, reason: String) {
        let was_healthy = self.healthy.swap(false, Ordering::AcqRel);
        *self
            .degraded_reason
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(reason.clone());
        self.full_zone.close_all_slabs();
        self.sub_zone.close_all_slabs();
        if was_healthy {
            if let Some(ref hook) = self.config.on_health_change {
                hook(false, &reason);
            }
        }
    }

    /// Periodically probes whether a previously detached external SSD cache directory has returned.
    fn maybe_recover_from_degraded(&self) -> bool {
        if self.healthy.load(Ordering::Acquire) {
            return true;
        }
        {
            let mut last = self
                .last_health_probe
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if last.elapsed() < self.config.health_probe_interval {
                return false;
            }
            *last = Instant::now();
        }
        self.try_recover_now()
    }

    fn try_recover_now(&self) -> bool {
        if self.healthy.load(Ordering::Acquire) {
            return true;
        }
        if !self.config.cache_dir.is_dir() && fs::create_dir_all(&self.config.cache_dir).is_err() {
            return false;
        }
        if self.probe_disk_space().is_none() {
            return false;
        }

        // Reload manifest from reattached volume (or cleanly reset if slabs were removed/altered)
        let _ = self.reload_or_reset_on_disk();
        *self
            .degraded_reason
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = None;
        self.healthy.store(true, Ordering::Release);
        if let Some(ref hook) = self.config.on_health_change {
            hook(
                true,
                &format!("SSD cache ready: {}", self.config.cache_dir.display()),
            );
        }
        true
    }

    /// Checks whether the host volume has safe free space to allocate new slab bytes.
    fn check_free_space_allows_growth(&self) -> bool {
        let should_check = {
            let mut last = self
                .last_free_space_check
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            match *last {
                Some(t) if t.elapsed() < Duration::from_secs(2) => false,
                _ => {
                    *last = Some(Instant::now());
                    true
                }
            }
        };
        if !should_check {
            return !self.free_space_paused.load(Ordering::Relaxed);
        }
        let Some((free_bytes, total_bytes)) = self.probe_disk_space() else {
            self.mark_degraded(format!(
                "Cache drive unavailable: {}",
                self.config.cache_dir.display()
            ));
            return false;
        };
        let ratio_ok = if self.config.min_free_space_ratio > 0.0 && total_bytes > 0 {
            (free_bytes as f64) / (total_bytes as f64) >= self.config.min_free_space_ratio
        } else {
            true
        };
        let abs_ok = free_bytes >= self.config.min_free_space_bytes;
        let ok = ratio_ok && abs_ok;
        self.free_space_paused.store(!ok, Ordering::Relaxed);
        if !ok {
            self.reclaim_under_free_space_pressure();
        }
        ok
    }

    /// Reclaims physical SSD disk space when the host volume drops below `min_free_space_*`
    /// by dropping the highest trailing slab file from `full_zone` (or `sub_zone`) immediately.
    fn reclaim_under_free_space_pressure(&self) -> u64 {
        {
            let mut last = self
                .last_reclaim_attempt
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(t) = *last {
                if t.elapsed() < Duration::from_secs(5) {
                    return 0;
                }
            }
            *last = Some(Instant::now());
        }
        self.reclaim_tail_slab_now()
    }

    fn reclaim_tail_slab_now(&self) -> u64 {
        for zone in [&self.full_zone, &self.sub_zone] {
            let reclaimed = self.evict_highest_slab(zone);
            if reclaimed > 0 {
                return reclaimed;
            }
        }
        0
    }

    /// Evicts all non-in-flight slots inside the highest allocated slab of `zone` and deletes the
    /// empty physical slab file on disk, returning bytes reclaimed.
    fn evict_highest_slab(&self, zone: &ZoneRuntime) -> u64 {
        let target_slab: Option<(usize, u32)> = {
            let mut idx = zone.index.write().unwrap_or_else(|e| e.into_inner());
            if idx.next_alloc_slot == 0 {
                return 0;
            }
            let tail_slab = ((idx.next_alloc_slot - 1) / zone.layout.slots_per_slab) as usize;
            let start_sid = (tail_slab as u32) * zone.layout.slots_per_slab;
            let end_sid = idx.next_alloc_slot;

            // Never truncate a slab that currently has an in-flight parallel writer!
            if idx
                .in_flight_slots
                .iter()
                .any(|&sid| sid >= start_sid && sid < end_sid)
            {
                return 0;
            }

            for sid in start_sid..end_sid {
                let _ = idx.remove_slot_mapping(sid);
                zone.freqs[sid as usize].store(0, Ordering::Release);
            }
            idx.small_queue.retain(|&sid| sid < start_sid);
            idx.main_queue.retain(|&sid| sid < start_sid);
            idx.free_slots.retain(|&sid| sid < start_sid);
            idx.next_alloc_slot = start_sid;
            Some((tail_slab, start_sid))
        };

        let Some((tail_slab, _)) = target_slab else {
            return 0;
        };
        zone.close_slab(tail_slab);
        let path = zone.layout.slab_file_path(&self.config.cache_dir, tail_slab);
        let disk_len = fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        if fs::remove_file(&path).is_ok() {
            self.dirty_since_save.store(true, Ordering::Release);
            disk_len.max(1)
        } else {
            0
        }
    }

    /// Shrinks trailing empty slots and removes completely empty tail slab files from `zone`.
    fn try_shrink_trailing_slabs(&self, zone: &ZoneRuntime) -> u64 {
        let (first_dead_slab, old_max_slab, tail_trunc) = {
            let mut idx = zone.index.write().unwrap_or_else(|e| e.into_inner());
            if idx.next_alloc_slot == 0 {
                return 0;
            }
            let old_next = idx.next_alloc_slot;
            let mut new_next = old_next;
            while new_next > 0 {
                let probe = new_next - 1;
                if idx.slot_to_key[probe as usize].is_none()
                    && !idx.in_flight_slots.contains(&probe)
                {
                    new_next -= 1;
                } else {
                    break;
                }
            }
            if new_next == old_next {
                return 0;
            }
            idx.next_alloc_slot = new_next;
            idx.free_slots.retain(|&sid| sid < new_next);

            let old_max = ((old_next - 1) / zone.layout.slots_per_slab) as usize;
            let first_dead = if new_next == 0 {
                0
            } else {
                ((new_next - 1) / zone.layout.slots_per_slab) as usize + 1
            };

            let tail_trunc = if new_next > 0 {
                let tail_slab = ((new_next - 1) / zone.layout.slots_per_slab) as usize;
                let slots_in_tail = ((new_next - 1) % zone.layout.slots_per_slab) + 1;
                let target_bytes = u64::from(slots_in_tail) * (zone.layout.slot_stride as u64);
                // Perform fast local truncation while still holding `idx` write lock so no parallel
                // writer can grow `tail_slab` concurrently during `set_len`.
                let mut truncated_bytes = 0u64;
                let path = zone.layout.slab_file_path(&self.config.cache_dir, tail_slab);
                if let Ok(md) = fs::metadata(&path) {
                    if md.len() > target_bytes {
                        if let Ok(f) = zone.get_or_open_slab(&self.config.cache_dir, tail_slab, false) {
                            if f.set_len(target_bytes).is_ok() {
                                truncated_bytes = md.len() - target_bytes;
                            }
                        }
                    }
                }
                truncated_bytes
            } else {
                0
            };

            (first_dead, old_max, tail_trunc)
        };

        let mut reclaimed = tail_trunc;
        for s in first_dead_slab..=old_max_slab {
            zone.close_slab(s);
            let path = zone.layout.slab_file_path(&self.config.cache_dir, s);
            let disk_len = fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
            if fs::remove_file(&path).is_ok() {
                reclaimed = reclaimed.saturating_add(disk_len);
            }
        }
        if reclaimed > 0 {
            self.dirty_since_save.store(true, Ordering::Release);
        }
        reclaimed
    }

    fn namespace_epoch(&self, namespace: &str) -> u64 {
        self.namespace_epochs
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(namespace)
            .copied()
            .unwrap_or(0)
    }

    fn effective_epoch(&self, namespace: &str, canonical_path: &str) -> u64 {
        let base = self.namespace_epoch(namespace);
        let path_ep = {
            let map = self.path_epochs.read().unwrap_or_else(|e| e.into_inner());
            if map.is_empty() {
                0
            } else {
                map.get(&(namespace.to_string(), canonical_path.to_lowercase()))
                    .copied()
                    .unwrap_or(0)
            }
        };
        if path_ep == 0 {
            base
        } else {
            base ^ path_ep.wrapping_mul(0x9E37_79B9_7F4A_7C15)
        }
    }

    fn record_path_key(&self, namespace: &str, canonical_path: &str, is_full: bool, key: [u8; 16]) {
        if namespace.is_empty() || canonical_path.is_empty() {
            return;
        }
        let mut map = self.path_keys.write().unwrap_or_else(|e| e.into_inner());
        if map.len() > 16_384 {
            map.clear();
        }
        let entry = map
            .entry((namespace.to_string(), canonical_path.to_lowercase()))
            .or_default();
        if entry.len() < 256 && !entry.contains(&(is_full, key)) {
            entry.push((is_full, key));
        }
    }

    fn evict_tracked_keys(&self, keys: Vec<(bool, [u8; 16])>) {
        if keys.is_empty() {
            return;
        }
        let mut full_keys = Vec::new();
        let mut sub_keys = Vec::new();
        for (is_full, k) in keys {
            if is_full {
                full_keys.push(k);
            } else {
                sub_keys.push(k);
            }
        }
        for (zone, target_keys) in [(&self.full_zone, full_keys), (&self.sub_zone, sub_keys)] {
            if target_keys.is_empty() {
                continue;
            }
            let mut idx = zone.index.write().unwrap_or_else(|e| e.into_inner());
            let mut evicted_sids = HashSet::new();
            for k in target_keys {
                if let Some(meta) = idx.key_to_slot.get(&k).copied() {
                    let sid = meta.slot_id;
                    if !idx.in_flight_slots.contains(&sid) {
                        let _ = idx.remove_slot_mapping(sid);
                        zone.freqs[sid as usize].store(0, Ordering::Release);
                        idx.free_slots.push(sid);
                        evicted_sids.insert(sid);
                    }
                }
            }
            if !evicted_sids.is_empty() {
                idx.small_queue.retain(|sid| !evicted_sids.contains(sid));
                idx.main_queue.retain(|sid| !evicted_sids.contains(sid));
                self.dirty_since_save.store(true, Ordering::Release);
            }
        }
    }

    fn invalidate_path(&self, namespace: &str, canonical_path: &str, include_prefix: bool) {
        if namespace.is_empty() || canonical_path.is_empty() {
            return;
        }
        let lower = canonical_path.to_lowercase();
        let prefix = if lower == "/" {
            String::from("/")
        } else {
            format!("{lower}/")
        };

        // 1. Bump per-path epoch so any in-flight async writes for the prior content can never
        //    match future lookups even within the same 1-second server mtime window.
        {
            let mut eps = self.path_epochs.write().unwrap_or_else(|e| e.into_inner());
            if eps.len() > 16_384 {
                eps.clear();
            }
            let ent = eps.entry((namespace.to_string(), lower.clone())).or_insert(0);
            *ent = ent.saturating_add(1);
            if include_prefix {
                for ((ns, p), ep) in eps.iter_mut() {
                    if ns == namespace && (lower == "/" || p.starts_with(&prefix)) {
                        *ep = ep.saturating_add(1);
                    }
                }
            }
        }

        // 2. Surgically remove tracked slots from zone indexes so stale blocks are also purged
        //    from persisted `index.vmeta` across full app restarts.
        let tracked: Vec<(bool, [u8; 16])> = {
            let mut pk = self.path_keys.write().unwrap_or_else(|e| e.into_inner());
            if include_prefix {
                let matching: Vec<(String, String)> = pk
                    .keys()
                    .filter(|(ns, p)| {
                        ns == namespace && (*p == lower || lower == "/" || p.starts_with(&prefix))
                    })
                    .cloned()
                    .collect();
                let mut out = Vec::new();
                for k in matching {
                    if let Some(v) = pk.remove(&k) {
                        out.extend(v);
                    }
                }
                out
            } else {
                pk.remove(&(namespace.to_string(), lower)).unwrap_or_default()
            }
        };
        self.evict_tracked_keys(tracked);
    }

    fn namespace_id(&self, namespace: &str) -> u16 {
        if namespace.is_empty() {
            return 0;
        }
        {
            let map = self.namespace_ids.read().unwrap_or_else(|e| e.into_inner());
            if let Some(&id) = map.get(namespace) {
                return id;
            }
        }
        let mut map = self.namespace_ids.write().unwrap_or_else(|e| e.into_inner());
        if let Some(&id) = map.get(namespace) {
            return id;
        }
        let raw = self.next_namespace_id.fetch_add(1, Ordering::Relaxed);
        let id = ((raw % u64::from(u16::MAX - 1)) + 1) as u16;
        map.insert(namespace.to_string(), id);
        self.dirty_since_save.store(true, Ordering::Release);
        id
    }

    fn clear_namespace(&self, namespace: &str) -> u64 {
        let new_epoch = {
            let mut map = self
                .namespace_epochs
                .write()
                .unwrap_or_else(|e| e.into_inner());
            let entry = map.entry(namespace.to_string()).or_insert(0);
            *entry = entry.saturating_add(1);
            *entry
        };

        let ns_id = self
            .namespace_ids
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(namespace)
            .copied();

        if let Some(target_ns) = ns_id.filter(|&id| id != 0) {
            for zone in [&self.full_zone, &self.sub_zone] {
                let mut removed_any = false;
                {
                    let mut idx = zone.index.write().unwrap_or_else(|e| e.into_inner());
                    let matching_sids: Vec<u32> = idx
                        .key_to_slot
                        .values()
                        .filter(|m| m.namespace_id == target_ns)
                        .map(|m| m.slot_id)
                        .collect();
                    if !matching_sids.is_empty() {
                        removed_any = true;
                        let sid_set: HashSet<u32> = matching_sids.iter().copied().collect();
                        for sid in matching_sids {
                            let _ = idx.remove_slot_mapping(sid);
                            zone.freqs[sid as usize].store(0, Ordering::Release);
                            idx.free_slots.push(sid);
                        }
                        idx.small_queue.retain(|sid| !sid_set.contains(sid));
                        idx.main_queue.retain(|sid| !sid_set.contains(sid));
                    }
                }
                if removed_any {
                    let _ = self.try_shrink_trailing_slabs(zone);
                }
            }
        }

        self.dirty_since_save.store(true, Ordering::Release);
        self.path_epochs
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|(ns, _), _| ns != namespace);
        self.path_keys
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|(ns, _), _| ns != namespace);
        new_epoch
    }

    fn zone(&self, is_full: bool) -> &ZoneRuntime {
        if is_full || self.sub_zone.layout.max_slots == 0 {
            &self.full_zone
        } else {
            &self.sub_zone
        }
    }

    fn read_block(&self, key: &[u8; 16], is_full: bool) -> Option<Arc<Vec<u8>>> {
        if !self.maybe_recover_from_degraded() {
            return None;
        }
        let zone = self.zone(is_full);
        if zone.layout.max_slots == 0 {
            return None;
        }

        let t_start = Instant::now();
        let meta = {
            let idx = zone.index.read().unwrap_or_else(|e| e.into_inner());
            let Some(&meta) = idx.key_to_slot.get(key) else {
                self.misses.fetch_add(1, Ordering::Relaxed);
                self.daily.ensure_today();
                self.daily.today_l2_misses.fetch_add(1, Ordering::Relaxed);
                return None;
            };
            // Lock-free 2-bit S3-FIFO frequency bump while holding only shared RwLock::read
            zone.bump_freq(meta.slot_id);
            meta
        };

        let (slab_idx, byte_offset) = zone.layout.slot_location(meta.slot_id);
        let file = match zone.get_or_open_slab(&self.config.cache_dir, slab_idx, false) {
            Ok(f) => f,
            Err(e) => {
                // Only flag degradation if this slot wasn't legitimately evicted/cleared mid-read.
                if is_device_unavailable_error(&e)
                    && self.slot_still_matches(zone, key, meta.slot_id, meta.write_seq)
                {
                    self.mark_degraded(format!("Cache slab unreachable: {e}"));
                }
                self.misses.fetch_add(1, Ordering::Relaxed);
                return None;
            }
        };

        let payload_len = meta.payload_len as usize;
        let is_encrypted = meta.cipher_id != CIPHER_ID_PLAIN;
        let ct_tag_len = payload_len + if is_encrypted { AEAD_TAG_LEN } else { 0 };
        let frame_len = ct_tag_len + SLOT_TRAILER_LEN;
        let io_len = if self.config.direct_io {
            frame_len.next_multiple_of(PAGE_ALIGN)
        } else {
            frame_len
        };
        if io_len > zone.layout.slot_stride {
            self.corrupt_reads.fetch_add(1, Ordering::Relaxed);
            self.invalidate_corrupt_slot(zone, key, meta.slot_id, meta.write_seq);
            self.misses.fetch_add(1, Ordering::Relaxed);
            return None;
        }

        // Zero-copy read buffer: for normal buffered I/O, reads directly at offset 0 and decrypts
        // or verifies in-place with ZERO secondary 4 MiB allocation/memcpy. For `direct_io`
        // (`FILE_FLAG_NO_BUFFERING`), aligns the slice pointer to 4 KiB safely under `#![forbid(unsafe_code)]`.
        let mut raw = if self.config.direct_io {
            vec![0u8; io_len + PAGE_ALIGN]
        } else {
            vec![0u8; io_len]
        };
        let pad = if self.config.direct_io {
            page_align_offset(&raw)
        } else {
            0
        };

        if let Err(e) = seek_read_exact(&file, &mut raw[pad..pad + io_len], byte_offset) {
            // Re-verify slot ownership so concurrent cache clear / trailing slab shrink
            // returns a clean L2 miss instead of falsely degrading a healthy SSD.
            if self.slot_still_matches(zone, key, meta.slot_id, meta.write_seq) {
                if is_device_unavailable_error(&e) {
                    self.mark_degraded(format!("Cache drive read failed: {e}"));
                } else {
                    self.corrupt_reads.fetch_add(1, Ordering::Relaxed);
                    self.invalidate_corrupt_slot(zone, key, meta.slot_id, meta.write_seq);
                }
            }
            self.misses.fetch_add(1, Ordering::Relaxed);
            return None;
        }

        let mut trailer_bytes = [0u8; SLOT_TRAILER_LEN];
        trailer_bytes.copy_from_slice(&raw[pad + ct_tag_len..pad + frame_len]);
        let Some(hdr) = decode_slot_trailer(&trailer_bytes) else {
            // Could be a torn write or concurrent slot reuse race; check if slot was recycled.
            if self.slot_still_matches(zone, key, meta.slot_id, meta.write_seq) {
                self.corrupt_reads.fetch_add(1, Ordering::Relaxed);
                self.invalidate_corrupt_slot(zone, key, meta.slot_id, meta.write_seq);
            }
            self.misses.fetch_add(1, Ordering::Relaxed);
            return None;
        };

        // If slot was concurrently evicted & overwritten by a background writer while we read,
        // treat cleanly as an L2 miss (not corruption!).
        if hdr.key != *key
            || hdr.write_seq != meta.write_seq
            || hdr.payload_len != meta.payload_len
            || hdr.is_full != zone.layout.kind.is_full()
        {
            self.misses.fetch_add(1, Ordering::Relaxed);
            return None;
        }

        if hdr.cipher_id == CIPHER_ID_PLAIN {
            let computed = fast_checksum64(&trailer_bytes[0..52], &raw[pad..pad + payload_len]);
            if computed != hdr.checksum {
                self.corrupt_reads.fetch_add(1, Ordering::Relaxed);
                self.invalidate_corrupt_slot(zone, key, meta.slot_id, meta.write_seq);
                self.misses.fetch_add(1, Ordering::Relaxed);
                return None;
            }
        } else {
            if hdr.key_id != self.crypto.key_id {
                self.invalidate_corrupt_slot(zone, key, meta.slot_id, meta.write_seq);
                self.misses.fetch_add(1, Ordering::Relaxed);
                return None;
            }
            let Some(aead_key) = self.crypto.key_for_cipher(hdr.cipher_id) else {
                self.invalidate_corrupt_slot(zone, key, meta.slot_id, meta.write_seq);
                self.misses.fetch_add(1, Ordering::Relaxed);
                return None;
            };
            let nonce = make_nonce(hdr.nonce_epoch, hdr.write_seq);
            let aad = Aad::from(&trailer_bytes);
            if aead_key
                .open_in_place(nonce, aad, &mut raw[pad..pad + ct_tag_len])
                .is_err()
            {
                if self.slot_still_matches(zone, key, meta.slot_id, meta.write_seq) {
                    self.corrupt_reads.fetch_add(1, Ordering::Relaxed);
                    self.invalidate_corrupt_slot(zone, key, meta.slot_id, meta.write_seq);
                }
                self.misses.fetch_add(1, Ordering::Relaxed);
                return None;
            }
        }

        if pad > 0 {
            raw.copy_within(pad..pad + payload_len, 0);
        }
        raw.truncate(payload_len);
        let payload_out = raw;

        let elapsed_us = t_start.elapsed().as_micros().min(u64::MAX as u128) as u64;
        let read_len_u64 = payload_out.len() as u64;
        self.hits.fetch_add(1, Ordering::Relaxed);
        self.bytes_read_from_ssd
            .fetch_add(read_len_u64, Ordering::Relaxed);
        self.ssd_read_us.fetch_add(elapsed_us, Ordering::Relaxed);
        self.daily.ensure_today();
        self.daily.today_l2_hits.fetch_add(1, Ordering::Relaxed);
        self.daily
            .today_l2_bytes
            .fetch_add(read_len_u64, Ordering::Relaxed);
        self.dirty_since_save.store(true, Ordering::Release);
        Some(Arc::new(payload_out))
    }

    fn slot_still_matches(
        &self,
        zone: &ZoneRuntime,
        key: &[u8; 16],
        slot_id: u32,
        write_seq: u64,
    ) -> bool {
        let idx = zone.index.read().unwrap_or_else(|e| e.into_inner());
        idx.key_to_slot
            .get(key)
            .is_some_and(|m| m.slot_id == slot_id && m.write_seq == write_seq)
    }

    fn invalidate_corrupt_slot(
        &self,
        zone: &ZoneRuntime,
        key: &[u8; 16],
        slot_id: u32,
        write_seq: u64,
    ) {
        let mut idx = zone.index.write().unwrap_or_else(|e| e.into_inner());
        let matches = idx
            .key_to_slot
            .get(key)
            .is_some_and(|m| m.slot_id == slot_id && m.write_seq == write_seq);
        if matches {
            let _ = idx.remove_slot_mapping(slot_id);
            self.dirty_since_save.store(true, Ordering::Release);
        }
    }

    fn process_write_job(&self, job: WriteJob) {
        let WriteJob {
            key,
            namespace_id,
            is_full,
            bytes,
        } = job;
        if bytes.is_empty() || !self.maybe_recover_from_degraded() {
            return;
        }
        let zone = self.zone(is_full);
        if zone.layout.max_slots == 0 || bytes.len() > zone.layout.payload_cap {
            return;
        }

        // Check host free space BEFORE locking zone index so reclaim never deadlocks on `idx.write()`.
        let allow_grow = self.check_free_space_allows_growth();

        // Phase 1: Check duplicate / in-flight / Ghost / 3-tier Admission Policy and reserve physical slot
        let (slot_id, target_main) = {
            let mut idx = zone.index.write().unwrap_or_else(|e| e.into_inner());
            if idx.key_to_slot.contains_key(&key) || idx.in_flight_keys.contains(&key) {
                return;
            }
            let was_in_ghost = idx.take_from_ghost(&key);
            if was_in_ghost {
                self.ghost_hits.fetch_add(1, Ordering::Relaxed);
            } else {
                match self.config.preset {
                    DiskCachePreset::Performance => {}
                    DiskCachePreset::Balanced => {
                        let allowed = self
                            .write_budget
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .try_consume(bytes.len());
                        if !allowed {
                            idx.push_ghost(key, zone.layout.ghost_cap);
                            self.rejected_writes.fetch_add(1, Ordering::Relaxed);
                            self.rejected_write_bytes
                                .fetch_add(bytes.len() as u64, Ordering::Relaxed);
                            return;
                        }
                    }
                    DiskCachePreset::Endurance => {
                        // 2-Hit / Reject-First: 1st encounter records 16B Ghost key only (0B SSD wear!)
                        idx.push_ghost(key, zone.layout.ghost_cap);
                        self.rejected_writes.fetch_add(1, Ordering::Relaxed);
                        self.rejected_write_bytes
                            .fetch_add(bytes.len() as u64, Ordering::Relaxed);
                        return;
                    }
                }
            }

            // When disk free space is paused AND no slots exist yet, skip allocating any slab
            if !allow_grow && idx.next_alloc_slot == 0 {
                self.rejected_writes.fetch_add(1, Ordering::Relaxed);
                return;
            }
            let Some((sid, go_main)) =
                idx.reserve_slot(&zone.layout, &zone.freqs, was_in_ghost, allow_grow)
            else {
                self.rejected_writes.fetch_add(1, Ordering::Relaxed);
                return;
            };
            idx.in_flight_keys.insert(key);
            idx.in_flight_slots.insert(sid);
            (sid, go_main)
        };

        // RAII guard ensures failed or aborted parallel writes NEVER leak `slot_id` or `in_flight_keys`
        struct WriteReservationGuard<'a> {
            zone: &'a ZoneRuntime,
            key: [u8; 16],
            slot_id: u32,
            committed: bool,
        }
        impl Drop for WriteReservationGuard<'_> {
            fn drop(&mut self) {
                if !self.committed {
                    let mut idx = self.zone.index.write().unwrap_or_else(|e| e.into_inner());
                    idx.in_flight_keys.remove(&self.key);
                    idx.in_flight_slots.remove(&self.slot_id);
                    if self.slot_id < idx.next_alloc_slot {
                        idx.free_slots.push(self.slot_id);
                    }
                }
            }
        }
        let mut res_guard = WriteReservationGuard {
            zone,
            key,
            slot_id,
            committed: false,
        };

        // Phase 2: Encrypt/checksum and write page-aligned trailer frame OUTSIDE index lock
        // (scales linearly across multiple writer threads via lock-free positional `seek_write`!)
        let write_seq = self.next_write_seq.fetch_add(1, Ordering::AcqRel);
        let nonce_epoch = (self.nonce_epoch.load(Ordering::Acquire) & 0xFFFF_FFFF) as u32;
        let payload_len = bytes.len() as u32;
        let cipher_id = self.crypto.cipher_id;
        let is_encrypted = cipher_id != CIPHER_ID_PLAIN;
        let ct_tag_len = bytes.len() + if is_encrypted { AEAD_TAG_LEN } else { 0 };
        let frame_len = ct_tag_len + SLOT_TRAILER_LEN;
        // Always pad writes to 4 KiB page boundaries so Buffered & Direct I/O slabs are 100% compatible
        // and SSD NAND pages avoid tail read-modify-write amplification.
        let aligned_len = frame_len.next_multiple_of(PAGE_ALIGN);

        let mut frame_buf = if self.config.direct_io {
            vec![0u8; aligned_len + PAGE_ALIGN]
        } else {
            vec![0u8; aligned_len]
        };
        let pad = if self.config.direct_io {
            page_align_offset(&frame_buf)
        } else {
            0
        };
        let frame = &mut frame_buf[pad..pad + aligned_len];
        frame[0..bytes.len()].copy_from_slice(bytes.as_slice());

        if !is_encrypted {
            let mut tr = encode_slot_trailer(
                &key,
                payload_len,
                CIPHER_ID_PLAIN,
                nonce_epoch,
                write_seq,
                0,
                0,
                zone.layout.kind.is_full(),
            );
            let csum = fast_checksum64(&tr[0..52], &frame[0..bytes.len()]);
            tr[52..60].copy_from_slice(&csum.to_le_bytes());
            frame[bytes.len()..bytes.len() + SLOT_TRAILER_LEN].copy_from_slice(&tr);
        } else {
            let tr = encode_slot_trailer(
                &key,
                payload_len,
                cipher_id,
                nonce_epoch,
                write_seq,
                self.crypto.key_id,
                0,
                zone.layout.kind.is_full(),
            );
            let Some(aead_key) = self.crypto.key_for_cipher(cipher_id) else {
                return;
            };
            let nonce = make_nonce(nonce_epoch, write_seq);
            let aad = Aad::from(&tr);
            let Ok(tag) =
                aead_key.seal_in_place_separate_tag(nonce, aad, &mut frame[0..bytes.len()])
            else {
                return;
            };
            frame[bytes.len()..bytes.len() + AEAD_TAG_LEN].copy_from_slice(tag.as_ref());
            frame[ct_tag_len..frame_len].copy_from_slice(&tr);
        }

        let (slab_idx, byte_offset) = zone.layout.slot_location(slot_id);
        let write_res = (|| -> io::Result<()> {
            let file = zone.get_or_open_slab(&self.config.cache_dir, slab_idx, true)?;
            seek_write_all(&file, frame, byte_offset)
        })();

        if let Err(e) = write_res {
            if is_device_unavailable_error(&e) {
                self.mark_degraded(format!("Cache drive write failed: {e}"));
            }
            return;
        }

        // Phase 3: Publish committed slot into S3-FIFO index
        {
            let mut idx = zone.index.write().unwrap_or_else(|e| e.into_inner());
            idx.in_flight_keys.remove(&key);
            idx.in_flight_slots.remove(&slot_id);
            let meta = SlotMeta {
                slot_id,
                payload_len,
                cipher_id,
                namespace_id,
                write_seq,
            };
            idx.key_to_slot.insert(key, meta);
            idx.slot_to_key[slot_id as usize] = Some(key);
            idx.used_bytes = idx.used_bytes.saturating_add(u64::from(payload_len));
            if target_main {
                idx.main_queue.push_back(slot_id);
            } else {
                idx.small_queue.push_back(slot_id);
            }
            res_guard.committed = true;
        }

        self.admitted_writes.fetch_add(1, Ordering::Relaxed);
        let written_u64 = aligned_len as u64;
        self.bytes_written_to_ssd
            .fetch_add(written_u64, Ordering::Relaxed);
        self.daily.ensure_today();
        self.daily
            .today_ssd_written
            .fetch_add(written_u64, Ordering::Relaxed);
        self.dirty_since_save.store(true, Ordering::Release);

        // Periodic background manifest checkpoint (~60s) without stalling sibling writers.
        // Hold `_manifest_guard` across `save_manifest_unlocked()` and re-check elapsed time
        // inside the lock so concurrent writers never race on `index.vmeta.tmp`.
        let should_save = {
            let last = self
                .last_manifest_save
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            last.elapsed() >= Duration::from_secs(60)
        };
        if should_save {
            if let Ok(_manifest_guard) = self.manifest_lock.try_lock() {
                let still_due = self
                    .last_manifest_save
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .elapsed()
                    >= Duration::from_secs(60);
                if still_due {
                    let _ = self.save_manifest_unlocked();
                }
            }
        }
    }

    fn wipe_all_on_disk(&self) {
        self.full_zone.close_all_slabs();
        self.sub_zone.close_all_slabs();
        self.full_zone
            .index
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        self.sub_zone
            .index
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        for atom in &self.full_zone.freqs {
            atom.store(0, Ordering::Relaxed);
        }
        for atom in &self.sub_zone.freqs {
            atom.store(0, Ordering::Relaxed);
        }
        self.namespace_epochs
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        self.namespace_ids
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        self.path_epochs
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        self.path_keys
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        self.next_namespace_id.store(1, Ordering::Relaxed);
        self.hits.store(0, Ordering::Relaxed);
        self.misses.store(0, Ordering::Relaxed);
        self.ghost_hits.store(0, Ordering::Relaxed);
        self.admitted_writes.store(0, Ordering::Relaxed);
        self.rejected_writes.store(0, Ordering::Relaxed);
        self.rejected_write_bytes.store(0, Ordering::Relaxed);
        self.dropped_writes.store(0, Ordering::Relaxed);
        self.corrupt_reads.store(0, Ordering::Relaxed);
        self.l1_ram_read_bytes.store(0, Ordering::Relaxed);
        self.bytes_read_from_ssd.store(0, Ordering::Relaxed);
        self.remote_read_bytes.store(0, Ordering::Relaxed);
        self.bytes_written_to_ssd.store(0, Ordering::Relaxed);
        self.ssd_read_us.store(0, Ordering::Relaxed);
        self.remote_read_us.store(0, Ordering::Relaxed);
        self.daily.clear();

        if let Ok(entries) = fs::read_dir(&self.config.cache_dir) {
            for ent in entries.flatten() {
                let name = ent.file_name();
                let s = name.to_string_lossy();
                if s.ends_with(".vcache") || s == MANIFEST_FILE_NAME || s == MANIFEST_TMP_NAME {
                    let _ = fs::remove_file(ent.path());
                }
            }
        }
        self.nonce_epoch.fetch_add(1, Ordering::AcqRel);
        self.dirty_since_save.store(false, Ordering::Release);
    }

    fn reload_or_reset_on_disk(&self) -> io::Result<()> {
        match self.load_manifest() {
            Ok(true) => Ok(()),
            _ => {
                // Missing, incompatible geometry/key, or corrupted manifest -> clean start
                self.wipe_all_on_disk();
                // Mix wall-clock bits into nonce_epoch so reset epochs never collide with prior ones
                let fresh_epoch = ((now_filetime() >> 16) as u32).max(1);
                self.nonce_epoch.store(u64::from(fresh_epoch), Ordering::Release);
                self.save_manifest()
            }
        }
    }

    fn save_manifest(&self) -> io::Result<()> {
        let _guard = self.manifest_lock.lock().unwrap_or_else(|e| e.into_inner());
        self.save_manifest_unlocked()
    }

    fn save_manifest_unlocked(&self) -> io::Result<()> {
        if !self.healthy.load(Ordering::Acquire) {
            return Ok(());
        }
        if !self.config.cache_dir.is_dir() {
            fs::create_dir_all(&self.config.cache_dir)?;
        }

        let mut buf = Vec::with_capacity(4096);
        buf.extend_from_slice(MANIFEST_MAGIC);
        buf.extend_from_slice(&(self.config.full_block_size as u32).to_le_bytes());
        buf.extend_from_slice(&(self.config.sub_block_size as u32).to_le_bytes());
        buf.extend_from_slice(&self.config.slab_max_bytes.to_le_bytes());
        buf.extend_from_slice(&self.full_zone.layout.max_slots.to_le_bytes());
        buf.extend_from_slice(&self.sub_zone.layout.max_slots.to_le_bytes());
        let epoch = (self.nonce_epoch.load(Ordering::Acquire) & 0xFFFF_FFFF) as u32;
        buf.extend_from_slice(&epoch.to_le_bytes());
        buf.extend_from_slice(&self.next_write_seq.load(Ordering::Acquire).to_le_bytes());
        buf.extend_from_slice(&self.crypto.key_id.to_le_bytes());

        // Namespace epochs & namespace IDs
        {
            let ns_ep = self
                .namespace_epochs
                .read()
                .unwrap_or_else(|e| e.into_inner());
            let ns_ids = self.namespace_ids.read().unwrap_or_else(|e| e.into_inner());
            let mut merged: HashSet<&String> = ns_ep.keys().collect();
            merged.extend(ns_ids.keys());
            buf.extend_from_slice(&(merged.len() as u32).to_le_bytes());
            for k in merged {
                let kb = k.as_bytes();
                let len = kb.len().min(u16::MAX as usize) as u16;
                buf.extend_from_slice(&len.to_le_bytes());
                buf.extend_from_slice(&kb[..len as usize]);
                buf.extend_from_slice(&ns_ep.get(k).copied().unwrap_or(0).to_le_bytes());
                buf.extend_from_slice(&ns_ids.get(k).copied().unwrap_or(0).to_le_bytes());
            }
        }

        // Write both zones' S3-FIFO state
        for zone in [&self.full_zone, &self.sub_zone] {
            let idx = zone.index.read().unwrap_or_else(|e| e.into_inner());
            buf.extend_from_slice(&idx.next_alloc_slot.to_le_bytes());

            let write_queue = |out: &mut Vec<u8>, q: &VecDeque<u32>| {
                let mut valid = Vec::with_capacity(q.len());
                for &sid in q {
                    if let Some(key) = idx.slot_to_key.get(sid as usize).and_then(|o| *o) {
                        if let Some(meta) = idx.key_to_slot.get(&key) {
                            let f = zone.freqs[sid as usize].load(Ordering::Relaxed);
                            valid.push((key, *meta, f));
                        }
                    }
                }
                out.extend_from_slice(&(valid.len() as u32).to_le_bytes());
                for (key, meta, f) in valid {
                    out.extend_from_slice(&key);
                    out.extend_from_slice(&meta.slot_id.to_le_bytes());
                    out.extend_from_slice(&meta.payload_len.to_le_bytes());
                    out.extend_from_slice(&meta.cipher_id.to_le_bytes());
                    out.extend_from_slice(&meta.namespace_id.to_le_bytes());
                    out.extend_from_slice(&meta.write_seq.to_le_bytes());
                    out.push(f);
                }
            };

            write_queue(&mut buf, &idx.small_queue);
            write_queue(&mut buf, &idx.main_queue);

            // Live ghost keys in FIFO order
            let ghost_live: Vec<[u8; 16]> = idx
                .ghost_queue
                .iter()
                .copied()
                .filter(|k| idx.ghost_set.contains(k))
                .collect();
            buf.extend_from_slice(&(ghost_live.len() as u32).to_le_bytes());
            for gk in ghost_live {
                buf.extend_from_slice(&gk);
            }
        }

        // VMCIDX03 persisted cumulative analytics + 14-day daily buckets (~300 bytes)
        buf.extend_from_slice(&self.hits.load(Ordering::Relaxed).to_le_bytes());
        buf.extend_from_slice(&self.misses.load(Ordering::Relaxed).to_le_bytes());
        buf.extend_from_slice(&self.ghost_hits.load(Ordering::Relaxed).to_le_bytes());
        buf.extend_from_slice(&self.admitted_writes.load(Ordering::Relaxed).to_le_bytes());
        buf.extend_from_slice(&self.rejected_writes.load(Ordering::Relaxed).to_le_bytes());
        buf.extend_from_slice(&self.rejected_write_bytes.load(Ordering::Relaxed).to_le_bytes());
        buf.extend_from_slice(&self.dropped_writes.load(Ordering::Relaxed).to_le_bytes());
        buf.extend_from_slice(&self.corrupt_reads.load(Ordering::Relaxed).to_le_bytes());
        buf.extend_from_slice(&self.l1_ram_read_bytes.load(Ordering::Relaxed).to_le_bytes());
        buf.extend_from_slice(&self.bytes_read_from_ssd.load(Ordering::Relaxed).to_le_bytes());
        buf.extend_from_slice(&self.remote_read_bytes.load(Ordering::Relaxed).to_le_bytes());
        buf.extend_from_slice(&self.bytes_written_to_ssd.load(Ordering::Relaxed).to_le_bytes());
        buf.extend_from_slice(&self.ssd_read_us.load(Ordering::Relaxed).to_le_bytes());
        buf.extend_from_slice(&self.remote_read_us.load(Ordering::Relaxed).to_le_bytes());

        let daily_buckets = self.daily.persisted_buckets();
        buf.extend_from_slice(&(daily_buckets.len() as u16).to_le_bytes());
        for b in daily_buckets {
            buf.extend_from_slice(&b.epoch_day.to_le_bytes());
            buf.extend_from_slice(&b.l1_ram_bytes.to_le_bytes());
            buf.extend_from_slice(&b.l2_ssd_read_bytes.to_le_bytes());
            buf.extend_from_slice(&b.remote_read_bytes.to_le_bytes());
            buf.extend_from_slice(&b.ssd_written_bytes.to_le_bytes());
            buf.extend_from_slice(&b.l2_hits.to_le_bytes());
            buf.extend_from_slice(&b.l2_misses.to_le_bytes());
        }

        let digest = Sha256::digest(&buf);
        buf.extend_from_slice(&digest);

        let tmp_path = self.config.cache_dir.join(MANIFEST_TMP_NAME);
        let final_path = self.config.cache_dir.join(MANIFEST_FILE_NAME);
        let mut f = File::create(&tmp_path)?;
        f.write_all(&buf)?;
        f.sync_all()?;
        drop(f);
        // Atomic replacement on Windows (`MoveFileExW` with `MOVEFILE_REPLACE_EXISTING`) —
        // never delete `final_path` before rename so a crash cannot leave the manifest missing.
        fs::rename(&tmp_path, &final_path)?;

        self.dirty_since_save.store(false, Ordering::Release);
        *self
            .last_manifest_save
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Instant::now();
        Ok(())
    }

    fn load_manifest(&self) -> io::Result<bool> {
        let path = self.config.cache_dir.join(MANIFEST_FILE_NAME);
        if !path.is_file() {
            return Ok(false);
        }
        let mut raw = Vec::new();
        File::open(&path)?.read_to_end(&mut raw)?;
        if raw.len() < 8 + 32 {
            return Ok(false);
        }
        if &raw[0..8] != MANIFEST_MAGIC {
            return Ok(false);
        }
        let body_len = raw.len() - 32;
        let expected_hash = Sha256::digest(&raw[..body_len]);
        if expected_hash.as_slice() != &raw[body_len..] {
            return Ok(false);
        }

        let mut cur = 8usize;
        let read_u16 = |c: &mut usize| -> Option<u16> {
            let s = raw.get(*c..*c + 2)?;
            *c += 2;
            Some(u16::from_le_bytes([s[0], s[1]]))
        };
        let read_u32 = |c: &mut usize| -> Option<u32> {
            let s = raw.get(*c..*c + 4)?;
            *c += 4;
            Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
        };
        let read_u64 = |c: &mut usize| -> Option<u64> {
            let s = raw.get(*c..*c + 8)?;
            *c += 8;
            Some(u64::from_le_bytes(s.try_into().ok()?))
        };

        let Some(full_bs) = read_u32(&mut cur) else { return Ok(false) };
        let Some(sub_bs) = read_u32(&mut cur) else { return Ok(false) };
        let Some(slab_max) = read_u64(&mut cur) else { return Ok(false) };
        let Some(max_full) = read_u32(&mut cur) else { return Ok(false) };
        let Some(max_sub) = read_u32(&mut cur) else { return Ok(false) };
        let Some(prev_epoch) = read_u32(&mut cur) else { return Ok(false) };
        let Some(prev_seq) = read_u64(&mut cur) else { return Ok(false) };
        let Some(prev_key_id) = read_u64(&mut cur) else { return Ok(false) };

        if full_bs as usize != self.config.full_block_size
            || sub_bs as usize != self.config.sub_block_size
            || slab_max != self.config.slab_max_bytes
            || max_full != self.full_zone.layout.max_slots
            || max_sub != self.sub_zone.layout.max_slots
        {
            return Ok(false);
        }
        // If encryption mode or key changed, invalidate stale blocks cleanly
        if prev_key_id != self.crypto.key_id {
            return Ok(false);
        }

        let Some(ns_count) = read_u32(&mut cur) else { return Ok(false) };
        let mut loaded_ns_ep = HashMap::with_capacity(ns_count as usize);
        let mut loaded_ns_ids = HashMap::with_capacity(ns_count as usize);
        let mut max_ns_id = 0u16;
        for _ in 0..ns_count {
            let Some(klen) = read_u16(&mut cur) else { return Ok(false) };
            let Some(kslice) = raw.get(cur..cur + klen as usize) else { return Ok(false) };
            cur += klen as usize;
            let Ok(kstr) = std::str::from_utf8(kslice) else { return Ok(false) };
            let Some(ep) = read_u64(&mut cur) else { return Ok(false) };
            let Some(ns_id) = read_u16(&mut cur) else { return Ok(false) };
            if ep > 0 {
                loaded_ns_ep.insert(kstr.to_string(), ep);
            }
            if ns_id > 0 {
                loaded_ns_ids.insert(kstr.to_string(), ns_id);
                max_ns_id = max_ns_id.max(ns_id);
            }
        }

        let mut parse_zone = |zone: &ZoneRuntime| -> Option<ZoneIndex> {
            let next_alloc = read_u32(&mut cur)?;
            if next_alloc > zone.layout.max_slots {
                return None;
            }
            let mut idx = ZoneIndex::new(zone.layout.max_slots);
            idx.next_alloc_slot = next_alloc;
            let mut occupied = vec![false; next_alloc as usize];

            for is_main in [false, true] {
                let count = read_u32(&mut cur)?;
                for _ in 0..count {
                    let kslice = raw.get(cur..cur + 16)?;
                    cur += 16;
                    let mut key = [0u8; 16];
                    key.copy_from_slice(kslice);
                    let slot_id = read_u32(&mut cur)?;
                    let payload_len = read_u32(&mut cur)?;
                    let cipher_id = read_u32(&mut cur)?;
                    let namespace_id = read_u16(&mut cur)?;
                    let write_seq = read_u64(&mut cur)?;
                    let freq = *raw.get(cur)?;
                    cur += 1;
                    if slot_id >= next_alloc || occupied[slot_id as usize] {
                        return None;
                    }
                    occupied[slot_id as usize] = true;
                    idx.key_to_slot.insert(
                        key,
                        SlotMeta {
                            slot_id,
                            payload_len,
                            cipher_id,
                            namespace_id,
                            write_seq,
                        },
                    );
                    idx.slot_to_key[slot_id as usize] = Some(key);
                    idx.used_bytes = idx.used_bytes.saturating_add(u64::from(payload_len));
                    zone.freqs[slot_id as usize].store(freq.min(3), Ordering::Relaxed);
                    if is_main {
                        idx.main_queue.push_back(slot_id);
                    } else {
                        idx.small_queue.push_back(slot_id);
                    }
                }
            }

            for (sid, &used) in occupied.iter().enumerate() {
                if !used {
                    idx.free_slots.push(sid as u32);
                }
            }

            let ghost_count = read_u32(&mut cur)?;
            for _ in 0..ghost_count {
                let kslice = raw.get(cur..cur + 16)?;
                cur += 16;
                let mut gk = [0u8; 16];
                gk.copy_from_slice(kslice);
                idx.push_ghost(gk, zone.layout.ghost_cap);
            }
            Some(idx)
        };

        let Some(full_idx) = parse_zone(&self.full_zone) else { return Ok(false) };
        let Some(sub_idx) = parse_zone(&self.sub_zone) else { return Ok(false) };

        let mut m = [0u64; 14];
        for slot in &mut m {
            let Some(v) = read_u64(&mut cur) else { return Ok(false) };
            *slot = v;
        }
        let Some(bucket_cnt) = read_u16(&mut cur) else { return Ok(false) };
        let mut buckets = Vec::with_capacity((bucket_cnt as usize).min(MAX_DAILY_BUCKETS));
        for _ in 0..bucket_cnt {
            let Some(epoch_day) = read_u32(&mut cur) else { return Ok(false) };
            let Some(l1_ram_bytes) = read_u64(&mut cur) else { return Ok(false) };
            let Some(l2_ssd_read_bytes) = read_u64(&mut cur) else { return Ok(false) };
            let Some(remote_read_bytes) = read_u64(&mut cur) else { return Ok(false) };
            let Some(ssd_written_bytes) = read_u64(&mut cur) else { return Ok(false) };
            let Some(l2_hits) = read_u64(&mut cur) else { return Ok(false) };
            let Some(l2_misses) = read_u64(&mut cur) else { return Ok(false) };
            buckets.push(DiskCacheDailyBucket {
                epoch_day,
                l1_ram_bytes,
                l2_ssd_read_bytes,
                remote_read_bytes,
                ssd_written_bytes,
                l2_hits,
                l2_misses,
            });
        }
        let loaded_metrics = Some((m, buckets));

        if cur != body_len {
            return Ok(false);
        }

        // Verify that every referenced slab file actually exists on disk
        for (zone, idx) in [(&self.full_zone, &full_idx), (&self.sub_zone, &sub_idx)] {
            if idx.next_alloc_slot > 0 {
                let max_slab = ((idx.next_alloc_slot - 1) / zone.layout.slots_per_slab) as usize;
                for s in 0..=max_slab {
                    if !zone.layout.slab_file_path(&self.config.cache_dir, s).is_file() {
                        return Ok(false);
                    }
                }
            }
        }

        *self
            .full_zone
            .index
            .write()
            .unwrap_or_else(|e| e.into_inner()) = full_idx;
        *self
            .sub_zone
            .index
            .write()
            .unwrap_or_else(|e| e.into_inner()) = sub_idx;
        *self
            .namespace_epochs
            .write()
            .unwrap_or_else(|e| e.into_inner()) = loaded_ns_ep;
        *self
            .namespace_ids
            .write()
            .unwrap_or_else(|e| e.into_inner()) = loaded_ns_ids;
        self.next_namespace_id
            .store(u64::from(max_ns_id) + 1, Ordering::Relaxed);

        // Strictly advance nonce_epoch on every reopen so AEAD nonces can NEVER repeat!
        self.nonce_epoch
            .store(u64::from(prev_epoch.wrapping_add(1).max(1)), Ordering::Release);
        self.next_write_seq
            .store(prev_seq.saturating_add(1), Ordering::Release);
        if let Some((m, buckets)) = loaded_metrics {
            self.hits.store(m[0], Ordering::Relaxed);
            self.misses.store(m[1], Ordering::Relaxed);
            self.ghost_hits.store(m[2], Ordering::Relaxed);
            self.admitted_writes.store(m[3], Ordering::Relaxed);
            self.rejected_writes.store(m[4], Ordering::Relaxed);
            self.rejected_write_bytes.store(m[5], Ordering::Relaxed);
            self.dropped_writes.store(m[6], Ordering::Relaxed);
            self.corrupt_reads.store(m[7], Ordering::Relaxed);
            self.l1_ram_read_bytes.store(m[8], Ordering::Relaxed);
            self.bytes_read_from_ssd.store(m[9], Ordering::Relaxed);
            self.remote_read_bytes.store(m[10], Ordering::Relaxed);
            self.bytes_written_to_ssd.store(m[11], Ordering::Relaxed);
            self.ssd_read_us.store(m[12], Ordering::Relaxed);
            self.remote_read_us.store(m[13], Ordering::Relaxed);
            self.daily.load_buckets(buckets);
        }
        Ok(true)
    }
}

/// Shared persistent Level-2 SSD block cache (`Send + Sync`, `#![forbid(unsafe_code)]`).
pub struct DiskBlockCache {
    core: Arc<DiskCacheCore>,
    coordinator: Arc<WriterCoordinator>,
    writer_handles: Mutex<Vec<JoinHandle<()>>>,
}

impl fmt::Debug for DiskBlockCache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DiskBlockCache")
            .field("cache_dir", &self.core.config.cache_dir)
            .field("max_bytes", &self.core.config.max_bytes)
            .field("preset", &self.core.config.preset)
            .field("writer_threads", &self.core.config.writer_threads)
            .field("direct_io", &self.core.config.direct_io)
            .field("healthy", &self.core.healthy.load(Ordering::Relaxed))
            .finish()
    }
}

impl DiskBlockCache {
    /// Opens or initializes an L2 SSD block cache.
    ///
    /// If the configured cache directory resides on a currently unplugged removable/Thunderbolt
    /// volume, `open_resilient` starts gracefully in `Degraded` (L1 RAM fallback) state instead
    /// of failing, and automatically activates as soon as the drive is reconnected!
    pub fn open_resilient(mut config: DiskCacheConfig) -> io::Result<Arc<Self>> {
        config.full_block_size = config.full_block_size.max(4096);
        if config.sub_block_size == 0 || config.sub_block_size >= config.full_block_size {
            config.sub_block_size = 0;
        } else {
            config.sub_block_size = config.sub_block_size.max(4096);
        }
        config.sub_zone_percent = config.sub_zone_percent.min(50);
        config.max_bytes = config.max_bytes.max(16 * 1024 * 1024); // >= 16 MiB floor
        config.writer_queue_capacity = config.writer_queue_capacity.clamp(2, 256);
        config.writer_threads = config.writer_threads.clamp(1, 8);
        config.slab_max_bytes = config.slab_max_bytes.max(4 * 1024 * 1024);

        let crypto = CryptoRuntime::new(config.cipher_mode, config.master_key.as_ref())?;

        let (sub_budget, full_budget) = if config.sub_block_size > 0 && config.sub_zone_percent > 0 {
            let sub_b = config.max_bytes.saturating_mul(u64::from(config.sub_zone_percent)) / 100;
            (sub_b, config.max_bytes.saturating_sub(sub_b))
        } else {
            (0, config.max_bytes)
        };

        let full_layout = ZoneLayout::new(
            ZoneKind::Full,
            config.full_block_size,
            full_budget,
            config.slab_max_bytes,
        );
        let sub_layout = if sub_budget > 0 && config.sub_block_size > 0 {
            ZoneLayout::new(
                ZoneKind::Sub,
                config.sub_block_size,
                sub_budget,
                config.slab_max_bytes,
            )
        } else {
            ZoneLayout::new(ZoneKind::Sub, 256 * 1024, 0, config.slab_max_bytes)
        };

        let initial_epoch = ((now_filetime() >> 16) as u32).max(1);
        let write_limit = config.balanced_write_limit_mib_per_sec;
        let core = Arc::new(DiskCacheCore {
            config: config.clone(),
            crypto,
            full_zone: ZoneRuntime::new(full_layout, config.direct_io, config.write_through),
            sub_zone: ZoneRuntime::new(sub_layout, config.direct_io, config.write_through),
            namespace_epochs: RwLock::new(HashMap::new()),
            namespace_ids: RwLock::new(HashMap::new()),
            next_namespace_id: AtomicU64::new(1),
            path_epochs: RwLock::new(HashMap::new()),
            path_keys: RwLock::new(HashMap::new()),
            write_budget: Mutex::new(WriteBudget::new(write_limit)),
            manifest_lock: Mutex::new(()),
            nonce_epoch: AtomicU64::new(u64::from(initial_epoch)),
            next_write_seq: AtomicU64::new(1),
            healthy: AtomicBool::new(false),
            degraded_reason: Mutex::new(None),
            last_health_probe: Mutex::new(Instant::now()),
            free_space_paused: AtomicBool::new(false),
            last_free_space_check: Mutex::new(None),
            last_reclaim_attempt: Mutex::new(None),
            dirty_since_save: AtomicBool::new(false),
            last_manifest_save: Mutex::new(Instant::now()),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            ghost_hits: AtomicU64::new(0),
            admitted_writes: AtomicU64::new(0),
            rejected_writes: AtomicU64::new(0),
            rejected_write_bytes: AtomicU64::new(0),
            dropped_writes: AtomicU64::new(0),
            corrupt_reads: AtomicU64::new(0),
            l1_ram_read_bytes: AtomicU64::new(0),
            bytes_read_from_ssd: AtomicU64::new(0),
            remote_read_bytes: AtomicU64::new(0),
            bytes_written_to_ssd: AtomicU64::new(0),
            ssd_read_us: AtomicU64::new(0),
            remote_read_us: AtomicU64::new(0),
            daily: DailyAnalytics::new(),
            active_mounts: AtomicUsize::new(0),
        });

        // Attempt initial directory creation & manifest load; degrade cleanly if volume is absent
        match fs::create_dir_all(&config.cache_dir) {
            Ok(()) if core.probe_disk_space().is_some() => {
                core.healthy.store(true, Ordering::Release);
                if let Err(e) = core.reload_or_reset_on_disk() {
                    if is_device_unavailable_error(&e) {
                        core.mark_degraded(format!("Cache drive unavailable: {e}"));
                    } else {
                        return Err(e);
                    }
                }
            }
            Ok(()) => {
                core.mark_degraded(format!(
                    "Cache drive unavailable: {}",
                    config.cache_dir.display()
                ));
            }
            Err(e) if is_device_unavailable_error(&e) => {
                core.mark_degraded(format!("Cache drive unavailable: {e}"));
            }
            Err(e) => return Err(e),
        }

        let coordinator = Arc::new(WriterCoordinator::new(config.writer_queue_capacity));
        let mut handles = Vec::with_capacity(config.writer_threads);
        for wid in 0..config.writer_threads {
            let worker_core = core.clone();
            let worker_coord = coordinator.clone();
            let handle = std::thread::Builder::new()
                .name(format!("velomount-l2-writer-{wid}"))
                .spawn(move || loop {
                    let job = {
                        let mut st = worker_coord
                            .state
                            .lock()
                            .unwrap_or_else(|e| e.into_inner());
                        loop {
                            if st.paused_for_clear {
                                st = worker_coord
                                    .not_empty
                                    .wait(st)
                                    .unwrap_or_else(|e| e.into_inner());
                                continue;
                            }
                            if let Some(job) = st.queue.pop_front() {
                                st.active_workers += 1;
                                worker_coord.not_full.notify_one();
                                break Some(job);
                            }
                            if st.shutdown {
                                break None;
                            }
                            st = worker_coord
                                .not_empty
                                .wait(st)
                                .unwrap_or_else(|e| e.into_inner());
                        }
                    };
                    let Some(job) = job else {
                        break;
                    };

                    worker_core.process_write_job(job);

                    let mut st = worker_coord
                        .state
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    st.active_workers = st.active_workers.saturating_sub(1);
                    if st.active_workers == 0 && (st.queue.is_empty() || st.paused_for_clear) {
                        worker_coord.idle.notify_all();
                    }
                })
                .map_err(|e| io::Error::other(format!("failed spawning L2 writer thread: {e}")))?;
            handles.push(handle);
        }

        Ok(Arc::new(Self {
            core,
            coordinator,
            writer_handles: Mutex::new(handles),
        }))
    }

    pub fn config(&self) -> &DiskCacheConfig {
        &self.core.config
    }

    pub fn is_healthy(&self) -> bool {
        self.core.healthy.load(Ordering::Acquire)
    }

    /// Forces an immediate reconnect check if the cache is currently `Degraded`.
    pub fn try_recover_now(&self) -> bool {
        self.core.try_recover_now()
    }

    /// Computes the content-addressed 128-bit key using the namespace's current epoch.
    pub fn block_key(
        &self,
        namespace: &str,
        canonical_path: &str,
        fp: ContentFingerprint<'_>,
        start_offset: u64,
        is_full: bool,
    ) -> [u8; 16] {
        let ep = self.core.effective_epoch(namespace, canonical_path);
        compute_block_key(
            namespace,
            ep,
            canonical_path,
            fp.file_size,
            fp.last_write_time,
            fp.etag,
            start_offset,
            is_full,
        )
    }

    /// Non-blocking async submission tagged with both `namespace` and `canonical_path` so
    /// surgical per-file invalidation (`invalidate_path`) can evict prior slots on overwrite.
    pub fn put_async_for_path(
        &self,
        namespace: &str,
        canonical_path: &str,
        key: [u8; 16],
        is_full: bool,
        bytes: Arc<Vec<u8>>,
    ) {
        self.core.record_path_key(namespace, canonical_path, is_full, key);
        self.put_async_for_namespace(namespace, key, is_full, bytes);
    }

    /// Surgically invalidates L2 cached blocks for `canonical_path` (and optionally all
    /// descendants when `include_prefix` is true) without disturbing any other cached files.
    pub fn invalidate_path(&self, namespace: &str, canonical_path: &str, include_prefix: bool) {
        self.core.invalidate_path(namespace, canonical_path, include_prefix);
    }

    /// Lock-free concurrent positional read from the L2 SSD slab store.
    pub fn get_by_key(&self, key: &[u8; 16], is_full: bool) -> Option<Arc<Vec<u8>>> {
        self.core.read_block(key, is_full)
    }

    /// Non-blocking (`Drop-on-Full`) async submission to the parallel L2 SSD writer pool.
    ///
    /// Foreground reads NEVER stall even if an external SSD's write buffer is saturated.
    pub fn put_async_by_key(&self, key: [u8; 16], is_full: bool, bytes: Arc<Vec<u8>>) {
        self.put_async_for_namespace("", key, is_full, bytes);
    }

    /// Non-blocking (`Drop-on-Full`) async submission tagged with `namespace` so `clear_namespace`
    /// can immediately reclaim this profile's slots and shrink empty slabs.
    pub fn put_async_for_namespace(
        &self,
        namespace: &str,
        key: [u8; 16],
        is_full: bool,
        bytes: Arc<Vec<u8>>,
    ) {
        if bytes.is_empty() || !self.core.healthy.load(Ordering::Acquire) {
            return;
        }
        let namespace_id = self.core.namespace_id(namespace);
        if !self.coordinator.try_enqueue(WriteJob {
            key,
            namespace_id,
            is_full,
            bytes,
        }) {
            self.core.dropped_writes.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Enqueues a write with backpressure (blocks only if the writer queue is full, allowing all
    /// parallel writer threads to process batches concurrently without per-block manifest flushes).
    pub fn put_backpressure_by_key(&self, key: [u8; 16], is_full: bool, bytes: Arc<Vec<u8>>) {
        self.put_backpressure_for_namespace("", key, is_full, bytes);
    }

    /// Backpressure-controlled namespace-tagged write for parallel batch ingest & benchmarks.
    pub fn put_backpressure_for_namespace(
        &self,
        namespace: &str,
        key: [u8; 16],
        is_full: bool,
        bytes: Arc<Vec<u8>>,
    ) {
        if bytes.is_empty() {
            return;
        }
        let namespace_id = self.core.namespace_id(namespace);
        let _ = self.coordinator.enqueue_blocking(WriteJob {
            key,
            namespace_id,
            is_full,
            bytes,
        });
    }

    /// Synchronously processes a write and drains the writer pool until committed
    /// (useful for deterministic unit tests expecting immediate visibility).
    pub fn put_blocking_by_key(&self, key: [u8; 16], is_full: bool, bytes: Arc<Vec<u8>>) {
        self.put_blocking_for_namespace("", key, is_full, bytes);
    }

    /// Synchronously processes a namespace-tagged write and waits until committed.
    pub fn put_blocking_for_namespace(
        &self,
        namespace: &str,
        key: [u8; 16],
        is_full: bool,
        bytes: Arc<Vec<u8>>,
    ) {
        if bytes.is_empty() {
            return;
        }
        let namespace_id = self.core.namespace_id(namespace);
        if self.coordinator.enqueue_blocking(WriteJob {
            key,
            namespace_id,
            is_full,
            bytes,
        }) {
            self.coordinator.wait_idle();
        }
    }

    /// Invalidates all cached entries for a single drive profile, reclaims its physical slots,
    /// and shrinks completely empty trailing slab files without disturbing other profiles.
    pub fn clear_namespace(&self, namespace: &str) -> u64 {
        self.coordinator.wait_idle();
        self.core.clear_namespace(namespace)
    }

    /// Waits for all queued and in-flight background L2 writes to finish and persists `index.vmeta`.
    pub fn flush_blocking(&self) {
        self.coordinator.wait_idle();
        if self.core.dirty_since_save.load(Ordering::Acquire) {
            let _ = self.core.save_manifest();
        }
    }

    /// Wipes all cached slabs and manifest entries from disk and resets the S3-FIFO index.
    pub fn clear_all_blocking(&self) {
        {
            let mut st = self
                .coordinator
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            st.paused_for_clear = true;
            st.queue.clear();
            while st.active_workers > 0 {
                st = self
                    .coordinator
                    .idle
                    .wait(st)
                    .unwrap_or_else(|e| e.into_inner());
            }
        }

        self.core.wipe_all_on_disk();
        let _ = self.core.save_manifest();

        {
            let mut st = self
                .coordinator
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            st.paused_for_clear = false;
            self.coordinator.not_empty.notify_all();
            self.coordinator.not_full.notify_all();
        }
    }

    /// Lock-free recording of bytes served directly from L1 RAM (for 3-tier L1/L2/Remote breakdown).
    #[inline]
    pub fn record_l1_ram_hit(&self, bytes: u64) {
        if bytes == 0 {
            return;
        }
        self.core
            .l1_ram_read_bytes
            .fetch_add(bytes, Ordering::Relaxed);
        self.core.daily.ensure_today();
        self.core
            .daily
            .today_l1_bytes
            .fetch_add(bytes, Ordering::Relaxed);
        self.core.dirty_since_save.store(true, Ordering::Release);
    }

    /// Lock-free recording of bytes and wall-clock microseconds spent fetching remotely on cache miss.
    #[inline]
    pub fn record_remote_read(&self, bytes: u64, elapsed_us: u64) {
        if bytes == 0 {
            return;
        }
        self.core
            .remote_read_bytes
            .fetch_add(bytes, Ordering::Relaxed);
        self.core
            .remote_read_us
            .fetch_add(elapsed_us, Ordering::Relaxed);
        self.core.daily.ensure_today();
        self.core
            .daily
            .today_remote_bytes
            .fetch_add(bytes, Ordering::Relaxed);
        self.core.dirty_since_save.store(true, Ordering::Release);
    }

    /// Returns a point-in-time telemetry snapshot (hit rate, TBW written, slot usage, health, 14-day history).
    pub fn stats(&self) -> DiskCacheStats {
        let (full_used, full_bytes) = {
            let g = self
                .core
                .full_zone
                .index
                .read()
                .unwrap_or_else(|e| e.into_inner());
            (g.key_to_slot.len(), g.used_bytes)
        };
        let (sub_used, sub_bytes) = {
            let g = self
                .core
                .sub_zone
                .index
                .read()
                .unwrap_or_else(|e| e.into_inner());
            (g.key_to_slot.len(), g.used_bytes)
        };
        let degraded_reason = self
            .core
            .degraded_reason
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();

        DiskCacheStats {
            healthy: self.core.healthy.load(Ordering::Acquire),
            degraded_reason,
            preset: self.core.config.preset,
            cipher_name: cipher_display_name(self.core.crypto.cipher_id),
            hits: self.core.hits.load(Ordering::Relaxed),
            misses: self.core.misses.load(Ordering::Relaxed),
            ghost_hits: self.core.ghost_hits.load(Ordering::Relaxed),
            admitted_writes: self.core.admitted_writes.load(Ordering::Relaxed),
            rejected_writes: self.core.rejected_writes.load(Ordering::Relaxed),
            rejected_write_bytes: self.core.rejected_write_bytes.load(Ordering::Relaxed),
            dropped_writes: self.core.dropped_writes.load(Ordering::Relaxed),
            corrupt_reads: self.core.corrupt_reads.load(Ordering::Relaxed),
            l1_ram_read_bytes: self.core.l1_ram_read_bytes.load(Ordering::Relaxed),
            bytes_read_from_ssd: self.core.bytes_read_from_ssd.load(Ordering::Relaxed),
            remote_read_bytes: self.core.remote_read_bytes.load(Ordering::Relaxed),
            bytes_written_to_ssd: self.core.bytes_written_to_ssd.load(Ordering::Relaxed),
            ssd_read_us: self.core.ssd_read_us.load(Ordering::Relaxed),
            remote_read_us: self.core.remote_read_us.load(Ordering::Relaxed),
            used_bytes: full_bytes.saturating_add(sub_bytes),
            max_bytes: self.core.config.max_bytes,
            full_slots_used: full_used,
            full_slots_cap: self.core.full_zone.layout.max_slots as usize,
            sub_slots_used: sub_used,
            sub_slots_cap: self.core.sub_zone.layout.max_slots as usize,
            free_space_paused: self.core.free_space_paused.load(Ordering::Relaxed),
            daily_history: self.core.daily.snapshot_14_days(),
        }
    }

    pub fn track_mount_attached(&self) {
        self.core.active_mounts.fetch_add(1, Ordering::Relaxed);
    }

    pub fn track_mount_detached(&self) {
        let prev = self.core.active_mounts.fetch_sub(1, Ordering::AcqRel);
        if prev <= 1 && self.core.dirty_since_save.load(Ordering::Acquire) {
            self.flush_blocking();
        }
    }

    /// Cleanly drains queued writes, persists `index.vmeta`, and closes all slab file handles.
    pub fn shutdown(&self) {
        {
            let mut st = self
                .coordinator
                .state
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            st.shutdown = true;
            self.coordinator.not_empty.notify_all();
            self.coordinator.not_full.notify_all();
        }
        let handles: Vec<JoinHandle<()>> = {
            let mut guard = self
                .writer_handles
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            std::mem::take(&mut *guard)
        };
        for h in handles {
            let _ = h.join();
        }
        if self.core.dirty_since_save.load(Ordering::Acquire) {
            let _ = self.core.save_manifest();
        }
        self.core.full_zone.close_all_slabs();
        self.core.sub_zone.close_all_slabs();
    }
}

impl Drop for DiskBlockCache {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    fn unique_tmp_dir(tag: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "velomount_l2_test_{tag}_{}_{}",
            std::process::id(),
            now_filetime()
        ))
    }

    fn base_test_config(dir: PathBuf) -> DiskCacheConfig {
        DiskCacheConfig {
            cache_dir: dir,
            max_bytes: 32 * 1024 * 1024, // 32 MiB
            full_block_size: 256 * 1024, // smaller blocks for fast deterministic unit tests
            sub_block_size: 64 * 1024,
            sub_zone_percent: 20,
            preset: DiskCachePreset::Performance,
            min_free_space_ratio: 0.0,
            min_free_space_bytes: 0,
            slab_max_bytes: 16 * 1024 * 1024,
            health_probe_interval: Duration::from_millis(20),
            ..DiskCacheConfig::default()
        }
    }

    #[test]
    fn persistence_survives_reopen_and_rejects_stale_fingerprints() {
        let dir = unique_tmp_dir("persist");
        let cfg = base_test_config(dir.clone());
        let fp_v1 = ContentFingerprint::new(256 * 1024, 1000, Some("\"etag-v1\""));
        let fp_v2 = ContentFingerprint::new(256 * 1024, 2000, Some("\"etag-v2\""));
        let payload = Arc::new(vec![0xABu8; 256 * 1024]);

        {
            let cache = DiskBlockCache::open_resilient(cfg.clone()).unwrap();
            let k1 = cache.block_key("nas-a", "/Movies/clip.mp4", fp_v1, 0, true);
            cache.put_blocking_by_key(k1, true, payload.clone());
            assert_eq!(cache.get_by_key(&k1, true).unwrap().as_slice(), payload.as_slice());
            cache.shutdown();
        }

        // Reopen fresh instance from disk — cold read MUST hit L2 with 0 misses!
        {
            let cache2 = DiskBlockCache::open_resilient(cfg.clone()).unwrap();
            let k1 = cache2.block_key("nas-a", "/Movies/clip.mp4", fp_v1, 0, true);
            let k2 = cache2.block_key("nas-a", "/Movies/clip.mp4", fp_v2, 0, true);
            let hit = cache2.get_by_key(&k1, true).expect("must persist across reopen");
            assert_eq!(hit.as_slice(), payload.as_slice());
            assert!(cache2.get_by_key(&k2, true).is_none(), "modified mtime/etag must miss");

            // Namespace isolation: clearing "nas-a" leaves "nas-b" intact
            let kb = cache2.block_key("nas-b", "/Movies/clip.mp4", fp_v1, 0, true);
            cache2.put_blocking_by_key(kb, true, payload.clone());
            cache2.clear_namespace("nas-a");
            let k1_after = cache2.block_key("nas-a", "/Movies/clip.mp4", fp_v1, 0, true);
            assert!(cache2.get_by_key(&k1_after, true).is_none());
            assert!(cache2.get_by_key(&kb, true).is_some());
            cache2.shutdown();
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn s3_fifo_scan_resistance_preserves_hot_working_set_against_giant_scan() {
        let dir = unique_tmp_dir("s3fifo_scan");
        let mut cfg = base_test_config(dir.clone());
        cfg.sub_zone_percent = 0;
        cfg.full_block_size = 64 * 1024;
        // Fit ~20 full slots (~1.4 MiB) -> Small ~3 slots, Main ~17 slots
        cfg.max_bytes = 16 * 1024 * 1024;
        // Override block size to 512 KiB so 16 MiB fits ~30 slots cleanly (Small=4, Main=26)
        cfg.full_block_size = 512 * 1024;
        let cache = DiskBlockCache::open_resilient(cfg).unwrap();
        let st_init = cache.stats();
        assert!(st_init.full_slots_cap >= 25 && st_init.full_slots_cap <= 35);

        let fp = ContentFingerprint::new(512 * 1024, 555, None);
        // 1. Warm up 10 hot blocks (read twice so freq > 0 promotes them into Main!)
        let mut hot_keys = Vec::new();
        for i in 0..10u64 {
            let k = cache.block_key("prof", &format!("/hot/{i}.bin"), fp, 0, true);
            let data = Arc::new(vec![(i as u8).wrapping_add(1); 512 * 1024]);
            cache.put_blocking_by_key(k, true, data);
            assert!(cache.get_by_key(&k, true).is_some());
            assert!(cache.get_by_key(&k, true).is_some());
            hot_keys.push(k);
        }

        // 2. Blast a 1-shot sequential scan of 80 unique blocks (>2.5x total cache capacity!)
        for i in 0..80u64 {
            let k = cache.block_key("prof", &format!("/scan/{i}.bin"), fp, 0, true);
            let data = Arc::new(vec![0xEE; 512 * 1024]);
            cache.put_blocking_by_key(k, true, data);
        }

        // 3. Under naive LRU, ALL 10 hot blocks would be 0/10 evicted; under S3-FIFO they survive!
        let survived = hot_keys
            .iter()
            .filter(|k| cache.get_by_key(k, true).is_some())
            .count();
        assert!(
            survived >= 9,
            "S3-FIFO must protect hot Main blocks from 1-shot scan (survived={survived}/10)"
        );

        cache.shutdown();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn endurance_preset_rejects_first_hit_and_admits_on_second_hit() {
        let dir = unique_tmp_dir("endurance");
        let mut cfg = base_test_config(dir.clone());
        cfg.preset = DiskCachePreset::Endurance;
        let cache = DiskBlockCache::open_resilient(cfg).unwrap();

        let fp = ContentFingerprint::new(256 * 1024, 777, None);
        let k = cache.block_key("prof", "/doc.pdf", fp, 0, true);
        let data = Arc::new(vec![0x55; 256 * 1024]);

        // 1st encounter: 0 bytes written to SSD (recorded in Ghost only)
        cache.put_blocking_by_key(k, true, data.clone());
        let s1 = cache.stats();
        assert_eq!(s1.bytes_written_to_ssd, 0);
        assert_eq!(s1.rejected_writes, 1);
        assert!(cache.get_by_key(&k, true).is_none());

        // 2nd encounter: Ghost hit -> admitted directly to Main and written to SSD!
        cache.put_blocking_by_key(k, true, data.clone());
        let s2 = cache.stats();
        assert!(s2.bytes_written_to_ssd >= 256 * 1024);
        assert_eq!(s2.ghost_hits, 1);
        assert_eq!(cache.get_by_key(&k, true).unwrap().as_slice(), data.as_slice());

        cache.shutdown();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn aead_encryption_aes_and_chacha_detect_corruption_and_wrong_key() {
        for mode in [
            DiskCacheCipherMode::Aes256Gcm,
            DiskCacheCipherMode::ChaCha20Poly1305,
        ] {
            let dir = unique_tmp_dir(&format!("aead_{mode:?}"));
            let key = DiskCacheMasterKey::generate_random().unwrap();
            let mut cfg = base_test_config(dir.clone());
            cfg.cipher_mode = mode;
            cfg.master_key = Some(key.clone());

            let fp = ContentFingerprint::new(256 * 1024, 999, Some("v1"));
            let secret_text = b"TOP_SECRET_VELOMOUNT_BLOCK_PAYLOAD_2026";
            let mut payload = vec![0x33u8; 256 * 1024];
            payload[..secret_text.len()].copy_from_slice(secret_text);
            let payload_arc = Arc::new(payload);

            let block_key = {
                let cache = DiskBlockCache::open_resilient(cfg.clone()).unwrap();
                let k = cache.block_key("sec", "/vault.bin", fp, 0, true);
                cache.put_blocking_by_key(k, true, payload_arc.clone());
                assert_eq!(
                    cache.get_by_key(&k, true).unwrap().as_slice(),
                    payload_arc.as_slice()
                );
                cache.shutdown();
                k
            };

            // Verify raw slab file NEVER contains plaintext bytes!
            let slab_path = dir.join("full_0000.vcache");
            let raw_slab = fs::read(&slab_path).unwrap();
            assert!(
                !raw_slab.windows(secret_text.len()).any(|w| w == secret_text),
                "encrypted slab leaked plaintext bytes!"
            );

            // Corrupt 1 byte inside ciphertext (simulating torn write / bit-rot) -> must fail auth cleanly!
            let mut corrupted = raw_slab.clone();
            corrupted[10] ^= 0xFF;
            fs::write(&slab_path, &corrupted).unwrap();
            {
                let cache = DiskBlockCache::open_resilient(cfg.clone()).unwrap();
                assert!(
                    cache.get_by_key(&block_key, true).is_none(),
                    "corrupted AEAD ciphertext must be rejected"
                );
                assert_eq!(cache.stats().corrupt_reads, 1);
                cache.shutdown();
            }

            // Corrupt 1 byte inside trailer AAD -> must also be rejected!
            let mut trailer_corrupt = raw_slab.clone();
            let tr_off = 256 * 1024 + AEAD_TAG_LEN + 60; // flags byte in trailer
            trailer_corrupt[tr_off] ^= 0x02;
            fs::write(&slab_path, &trailer_corrupt).unwrap();
            {
                let cache = DiskBlockCache::open_resilient(cfg.clone()).unwrap();
                assert!(
                    cache.get_by_key(&block_key, true).is_none(),
                    "corrupted AEAD trailer AAD must be rejected"
                );
                assert_eq!(cache.stats().corrupt_reads, 1);
                cache.shutdown();
            }

            // Restore valid slab, open with a DIFFERENT key -> cleanly resets without panicking
            fs::write(&slab_path, &raw_slab).unwrap();
            let mut wrong_cfg = cfg.clone();
            wrong_cfg.master_key = Some(DiskCacheMasterKey::generate_random().unwrap());
            {
                let cache = DiskBlockCache::open_resilient(wrong_cfg).unwrap();
                assert!(cache.get_by_key(&block_key, true).is_none());
                cache.shutdown();
            }

            let _ = fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn min_free_space_guard_pauses_slab_growth_when_volume_is_tight() {
        let dir = unique_tmp_dir("freespace");
        let mut cfg = base_test_config(dir.clone());
        // Simulate volume with only 2% free space (< 10% guard)
        cfg.min_free_space_ratio = 0.10;
        cfg.free_space_probe = Some(Arc::new(|_| Some((200 * 1024 * 1024, 10 * 1024 * 1024 * 1024))));

        let cache = DiskBlockCache::open_resilient(cfg).unwrap();
        let fp = ContentFingerprint::new(256 * 1024, 1, None);
        let k = cache.block_key("p", "/a.bin", fp, 0, true);
        cache.put_blocking_by_key(k, true, Arc::new(vec![1u8; 256 * 1024]));

        let st = cache.stats();
        assert!(st.free_space_paused);
        assert_eq!(st.bytes_written_to_ssd, 0);
        cache.shutdown();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn external_ssd_hot_unplug_degrades_cleanly_and_recovers_on_reattach() {
        let dir = unique_tmp_dir("hotunplug");
        let health_events = Arc::new(AtomicUsize::new(0));
        let hook_cnt = health_events.clone();
        let drive_present = Arc::new(AtomicBool::new(true));
        let probe_flag = drive_present.clone();

        let mut cfg = base_test_config(dir.clone());
        cfg.free_space_probe = Some(Arc::new(move |_| {
            if probe_flag.load(Ordering::Acquire) {
                Some((50 * 1024 * 1024 * 1024, 100 * 1024 * 1024 * 1024))
            } else {
                None
            }
        }));
        cfg.on_health_change = Some(Arc::new(move |_healthy, _msg| {
            hook_cnt.fetch_add(1, Ordering::SeqCst);
        }));

        let cache = DiskBlockCache::open_resilient(cfg).unwrap();
        assert!(cache.is_healthy());

        let fp = ContentFingerprint::new(256 * 1024, 42, None);
        let k = cache.block_key("ext", "/video.mp4", fp, 0, true);
        let data = Arc::new(vec![0x77; 256 * 1024]);
        cache.put_blocking_by_key(k, true, data.clone());
        assert!(cache.get_by_key(&k, true).is_some());

        // Simulate Thunderbolt external SSD suddenly unplugged
        drive_present.store(false, Ordering::Release);
        cache.core.mark_degraded(String::from("Simulated Thunderbolt unplug"));
        assert!(!cache.is_healthy());
        assert!(cache.get_by_key(&k, true).is_none()); // Graceful L1 fallback, zero crash!

        // Simulate Thunderbolt external SSD plugged back in -> auto recovery!
        drive_present.store(true, Ordering::Release);
        std::thread::sleep(Duration::from_millis(30));
        assert!(cache.try_recover_now());
        assert!(cache.is_healthy());
        assert!(health_events.load(Ordering::SeqCst) >= 2);

        cache.shutdown();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn analytics_persist_across_reopen_and_classify_all_verdicts() {
        let dir = unique_tmp_dir("analytics");
        let cfg = base_test_config(dir.clone());
        let fp = ContentFingerprint::new(256 * 1024, 100, None);
        let payload = Arc::new(vec![0x42u8; 256 * 1024]);

        {
            let cache = DiskBlockCache::open_resilient(cfg.clone()).unwrap();
            let k = cache.block_key("p", "/a.bin", fp, 0, true);
            cache.record_l1_ram_hit(512 * 1024);
            cache.record_remote_read(2 * 1024 * 1024, 200_000); // ~10 MiB/s measured remote
            cache.put_blocking_by_key(k, true, payload.clone());
            assert!(cache.get_by_key(&k, true).is_some());
            cache.shutdown();
        }

        {
            let cache2 = DiskBlockCache::open_resilient(cfg).unwrap();
            let st = cache2.stats();
            assert_eq!(st.l1_ram_read_bytes, 512 * 1024);
            assert_eq!(st.remote_read_bytes, 2 * 1024 * 1024);
            assert_eq!(st.hits, 1);
            assert_eq!(st.bytes_read_from_ssd, 256 * 1024);
            assert_eq!(st.daily_history.len(), MAX_DAILY_BUCKETS);
            let today_b = st.daily_history.last().unwrap();
            assert_eq!(today_b.l1_ram_bytes, 512 * 1024);
            assert_eq!(today_b.l2_ssd_read_bytes, 256 * 1024);
            assert!(st.estimated_time_saved_secs() > 0.0);
            cache2.shutdown();
        }

        // Verify all 6 plain-language verdicts
        let inactive = DiskCacheStats {
            healthy: false,
            ..DiskCacheStats::default()
        };
        assert_eq!(inactive.verdict(), DiskCacheVerdict::Inactive);

        let warming = DiskCacheStats {
            healthy: true,
            hits: 2,
            misses: 4,
            remote_read_bytes: 16 * 1024 * 1024,
            ..DiskCacheStats::default()
        };
        assert_eq!(warming.verdict(), DiskCacheVerdict::WarmingUp);

        let high = DiskCacheStats {
            healthy: true,
            hits: 60,
            misses: 40,
            bytes_read_from_ssd: 240 * 1024 * 1024,
            bytes_written_to_ssd: 120 * 1024 * 1024,
            remote_read_bytes: 160 * 1024 * 1024,
            ..DiskCacheStats::default()
        };
        assert_eq!(high.verdict(), DiskCacheVerdict::HighlyEffective);

        let moderate = DiskCacheStats {
            healthy: true,
            hits: 25,
            misses: 75,
            bytes_read_from_ssd: 100 * 1024 * 1024,
            bytes_written_to_ssd: 200 * 1024 * 1024,
            remote_read_bytes: 300 * 1024 * 1024,
            ..DiskCacheStats::default()
        };
        assert_eq!(moderate.verdict(), DiskCacheVerdict::ModerateBenefit);

        let suggest_endur = DiskCacheStats {
            healthy: true,
            preset: DiskCachePreset::Performance,
            hits: 4,
            misses: 196,
            bytes_read_from_ssd: 16 * 1024 * 1024,
            bytes_written_to_ssd: 800 * 1024 * 1024,
            remote_read_bytes: 800 * 1024 * 1024,
            ..DiskCacheStats::default()
        };
        assert_eq!(suggest_endur.verdict(), DiskCacheVerdict::SuggestEndurance);

        let low_fit = DiskCacheStats {
            healthy: true,
            preset: DiskCachePreset::Endurance,
            hits: 3,
            misses: 197,
            bytes_read_from_ssd: 12 * 1024 * 1024,
            bytes_written_to_ssd: 100 * 1024 * 1024,
            remote_read_bytes: 900 * 1024 * 1024,
            ..DiskCacheStats::default()
        };
        assert_eq!(low_fit.verdict(), DiskCacheVerdict::LowFit);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn direct_io_no_buffering_and_parallel_writers_roundtrip_encrypted_and_plain() {
        let dir = unique_tmp_dir("direct_io_par");
        let master_key = DiskCacheMasterKey::generate_random().unwrap();

        for mode in [DiskCacheCipherMode::Off, DiskCacheCipherMode::Aes256Gcm] {
            let sub_dir = dir.join(format!("{mode:?}"));
            let mut cfg = base_test_config(sub_dir.clone());
            cfg.direct_io = true;
            cfg.write_through = true;
            cfg.writer_threads = 4;
            cfg.cipher_mode = mode;
            cfg.master_key = if mode == DiskCacheCipherMode::Off {
                None
            } else {
                Some(master_key.clone())
            };

            let fp = ContentFingerprint::new(256 * 1024, 2026, Some("\"dio\""));
            let mut expected = Vec::new();
            {
                let cache = DiskBlockCache::open_resilient(cfg.clone()).unwrap();
                // Submit 24 blocks concurrently across 4 parallel Direct I/O writer threads,
                // including intentional duplicate keys to verify in-flight deduplication!
                for i in 0..24u64 {
                    // Use non-4KiB-multiple payload on last block to verify tail alignment!
                    let len = if i == 23 { 123_457 } else { 256 * 1024 };
                    let data = Arc::new(
                        (0..len)
                            .map(|j: usize| ((j.wrapping_mul(17) + i as usize) & 0xFF) as u8)
                            .collect::<Vec<u8>>(),
                    );
                    let k = cache.block_key("dio-ns", &format!("/blk_{i}.bin"), fp, 0, true);
                    cache.put_backpressure_for_namespace("dio-ns", k, true, data.clone());
                    // Duplicate submission while in-flight must not create duplicate slots!
                    cache.put_backpressure_for_namespace("dio-ns", k, true, data.clone());
                    expected.push((k, data));
                }
                cache.flush_blocking();
                assert_eq!(cache.stats().full_slots_used, 24);
                cache.shutdown();
            }

            // Reopen fresh with Direct I/O and verify byte-exact reads across all 24 blocks!
            {
                let cache2 = DiskBlockCache::open_resilient(cfg).unwrap();
                for (k, data) in &expected {
                    let got = cache2
                        .get_by_key(k, true)
                        .expect("Direct I/O reopen must hit every block");
                    assert_eq!(got.as_slice(), data.as_slice());
                }
                assert_eq!(cache2.stats().corrupt_reads, 0);
                cache2.shutdown();
            }
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn clear_namespace_reclaims_slots_and_free_space_pressure_shrinks_physical_slabs() {
        let dir = unique_tmp_dir("shrink");
        let tight_disk = Arc::new(AtomicBool::new(false));
        let tight_flag = tight_disk.clone();

        let mut cfg = base_test_config(dir.clone());
        cfg.sub_zone_percent = 0;
        cfg.full_block_size = 256 * 1024;
        // 4 MiB slabs (~15 slots/slab) so 30 blocks span 2 distinct slab files!
        cfg.slab_max_bytes = 4 * 1024 * 1024;
        cfg.max_bytes = 32 * 1024 * 1024;
        cfg.min_free_space_ratio = 0.10;
        cfg.min_free_space_bytes = 1024 * 1024 * 1024;
        cfg.free_space_probe = Some(Arc::new(move |_| {
            if tight_flag.load(Ordering::Acquire) {
                Some((100 * 1024 * 1024, 10 * 1024 * 1024 * 1024)) // 1% free -> triggers shrink!
            } else {
                Some((80 * 1024 * 1024 * 1024, 100 * 1024 * 1024 * 1024))
            }
        }));

        let cache = DiskBlockCache::open_resilient(cfg).unwrap();
        let fp = ContentFingerprint::new(256 * 1024, 500, None);
        let payload = Arc::new(vec![0xCDu8; 256 * 1024]);

        // Write 16 blocks for "ns-keep" (slab 0 + start of slab 1) and 16 blocks for "ns-drop" (slab 1 + slab 2)
        for i in 0..16u64 {
            let k = cache.block_key("ns-keep", &format!("/k_{i}.bin"), fp, 0, true);
            cache.put_blocking_for_namespace("ns-keep", k, true, payload.clone());
        }
        for i in 0..16u64 {
            let k = cache.block_key("ns-drop", &format!("/d_{i}.bin"), fp, 0, true);
            cache.put_blocking_for_namespace("ns-drop", k, true, payload.clone());
        }
        assert_eq!(cache.stats().full_slots_used, 32);
        assert!(dir.join("full_0001.vcache").is_file());
        assert!(dir.join("full_0002.vcache").is_file());

        // 1. Clearing "ns-drop" must immediately reclaim its 16 slots AND delete empty tail slab 2!
        cache.clear_namespace("ns-drop");
        assert_eq!(cache.stats().full_slots_used, 16);
        assert!(
            !dir.join("full_0002.vcache").is_file(),
            "empty tail slab full_0002.vcache must be physically deleted"
        );
        // "ns-keep" blocks remain 100% intact!
        let k0 = cache.block_key("ns-keep", "/k_0.bin", fp, 0, true);
        assert!(cache.get_by_key(&k0, true).is_some());

        // 2. Simulate host volume running low on free space -> must physically drop highest tail slab!
        tight_disk.store(true, Ordering::Release);
        let reclaimed = cache.core.reclaim_tail_slab_now();
        assert!(reclaimed > 0, "tail slab shrink must reclaim bytes on disk");
        assert!(
            !dir.join("full_0001.vcache").is_file(),
            "pressured tail slab full_0001.vcache must be deleted"
        );
        assert!(cache.stats().full_slots_used < 16);

        cache.shutdown();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn weak_etag_normalization_and_surgical_path_invalidation() {
        let dir = unique_tmp_dir("weak_etag_inv");
        let cfg = base_test_config(dir.clone());
        let cache = DiskBlockCache::open_resilient(cfg).unwrap();

        let fp_weak = ContentFingerprint::new(256 * 1024, 1_700_000_000, Some("W/\"abc-123\""));
        let fp_strong = ContentFingerprint::new(256 * 1024, 1_700_000_000, Some("\"abc-123\""));

        // Weak ETag promoted to Strong ETag after 1s MUST map to the exact same L2 key!
        let k_weak = cache.block_key("dav1", "/a.bin", fp_weak, 0, true);
        let k_strong = cache.block_key("dav1", "/a.bin", fp_strong, 0, true);
        assert_eq!(k_weak, k_strong);

        let payload_a = Arc::new(vec![0x11u8; 256 * 1024]);
        let payload_b = Arc::new(vec![0x22u8; 256 * 1024]);
        cache.put_async_for_path("dav1", "/a.bin", k_weak, true, payload_a);
        let k_b = cache.block_key("dav1", "/b.bin", fp_strong, 0, true);
        cache.put_async_for_path("dav1", "/b.bin", k_b, true, payload_b);
        cache.flush_blocking();

        assert!(cache.get_by_key(&k_strong, true).is_some());
        assert!(cache.get_by_key(&k_b, true).is_some());

        // Surgically invalidate `/a.bin` only -> `/a.bin` misses (even with identical size+mtime+etag),
        // while sibling `/b.bin` remains hot in L2!
        cache.invalidate_path("dav1", "/a.bin", false);
        let k_a_after = cache.block_key("dav1", "/a.bin", fp_strong, 0, true);
        assert_ne!(k_a_after, k_strong);
        assert!(cache.get_by_key(&k_a_after, true).is_none());
        assert!(cache.get_by_key(&k_strong, true).is_none());
        assert!(cache.get_by_key(&k_b, true).is_some());

        cache.shutdown();
        let _ = fs::remove_dir_all(&dir);
    }
}
