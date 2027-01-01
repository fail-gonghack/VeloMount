// Copyright 2026 VeloMount Contributors
// SPDX-License-Identifier: Apache-2.0

//! Local disk write-staging manager and asynchronous background upload queue for
//! `WriteStrategy::StageAndUpload` backends (Cloud / WebDAV / OpenDAL).
//!
//! Guarantees linearizable Read-After-Write consistency by pinning staged files locally
//! until their latest `dirty_generation` finishes uploading to the remote backend.

use core::fmt;
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Sender};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use winfsp_dl::{disk_space_for_path, now_filetime};

use crate::backend::{BackendError, BackendResult, EntryKind, RemoteMetadata, StorageBackend};
use crate::chunk_cache::ChunkCache;
use crate::disk_cache::ContentFingerprint;
use crate::metadata_cache::{normalize_rel_path, split_parent_and_leaf, MetadataCache};

const HYDRATE_BUF_SIZE: usize = 1024 * 1024; // 1 MiB streaming buffer
const DEFAULT_MIN_FREE_DISK_BYTES: u64 = 4 * 1024 * 1024 * 1024; // 4 GiB OS headroom floor
const FREE_SPACE_CHECK_INTERVAL_NORMAL: u64 = 16 * 1024 * 1024; // 16 MiB bucket (~0% overhead)
const FREE_SPACE_CHECK_INTERVAL_NEAR: u64 = 1024 * 1024; // 1 MiB precision near safety floor
const FREE_SPACE_NEAR_MARGIN: u64 = 512 * 1024 * 1024; // Switch to 1 MiB precision within 512 MiB of floor

static INSTANCE_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Callback invoked when a background staged upload completes cleanly (`(remote_rel_path, size_bytes)`).
pub type UploadSuccessHook = Arc<dyn Fn(&str, u64) + Send + Sync>;

/// Callback invoked when a background staged upload fails (`(remote_rel_path, error)`).
pub type UploadErrorHook = Arc<dyn Fn(&str, &BackendError) + Send + Sync>;

/// Callback invoked when a remote conflict or lock prevents overwriting the original file
/// and VeloMount preserves the user's edits as a conflict backup copy:
/// `(original_remote_path, backup_remote_path, reason)`.
pub type UploadConflictHook = Arc<dyn Fn(&str, &str, &str) + Send + Sync>;

/// Callback returning the active protocol lock token owned by this client for `canonical_path`,
/// if any (e.g. RFC 4918 WebDAV `opaquelocktoken:...` for `If` headers).
pub type LockTokenLookupHook = Arc<dyn Fn(&str) -> Option<String> + Send + Sync>;

/// Callback invoked whenever a background upload settles (uploaded, conflict-backed-up, or failed)
/// so deferred file locks can be released promptly after upload completion.
pub type UploadFinishedHook = Arc<dyn Fn(&str) + Send + Sync>;

/// Callback invoked when interrupted / un-uploaded staging files from a prior crash or
/// failed unmount are safely quarantined into a `recovered-<timestamp>` directory:
/// `(recovery_dir, rescued_file_count)`.
pub type CrashRecoveryHook = Arc<dyn Fn(&Path, usize) + Send + Sync>;

/// Returns a filesystem-safe host label used when naming conflict backup copies.
pub fn default_conflict_host_tag() -> String {
    let raw = std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| String::from("PC"));
    sanitize_filename_tag(&raw)
}

fn sanitize_filename_tag(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(32));
    for ch in raw.trim().chars() {
        if out.len() >= 32 {
            break;
        }
        if ch.is_control()
            || matches!(ch, '/' | '\\' | ':' | '<' | '>' | '"' | '|' | '?' | '*')
        {
            out.push('-');
        } else {
            out.push(ch);
        }
    }
    let trimmed = out.trim_matches(|c: char| c == ' ' || c == '.' || c == '-');
    if trimmed.is_empty() {
        String::from("PC")
    } else {
        trimmed.to_string()
    }
}

fn is_strong_etag(raw: &str) -> bool {
    let t = raw.trim();
    !t.is_empty() && !t.starts_with("W/") && !t.starts_with("w/")
}

fn normalize_etag_weak(raw: &str) -> &str {
    let t = raw.trim();
    let stripped = t
        .strip_prefix("W/")
        .or_else(|| t.strip_prefix("w/"))
        .unwrap_or(t)
        .trim();
    stripped.trim_matches('"')
}

/// Formats a conflict backup path preserving parent directory and file extension, e.g.
/// `"/Docs/Report.xlsx"` -> `"/Docs/Report (conflict - OFFICE-PC - 20261226-143012).xlsx"`.
pub fn build_conflict_copy_path(remote_path: &str, host_tag: &str) -> String {
    let norm = normalize_rel_path(remote_path);
    let (parent, leaf) = split_parent_and_leaf(&norm).unwrap_or(("/", "file"));
    let host = sanitize_filename_tag(host_tag);
    let stamp = current_utc_stamp();

    let (stem, ext) = match leaf.rfind('.') {
        Some(idx) if idx > 0 => (&leaf[..idx], &leaf[idx..]),
        _ => (leaf, ""),
    };
    let backup_leaf = format!("{stem} (conflict - {host} - {stamp}){ext}");
    if parent == "/" {
        format!("/{backup_leaf}")
    } else {
        format!("{parent}/{backup_leaf}")
    }
}

fn current_utc_stamp() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    // Civil date conversion (Howard Hinnant's algorithm, zero external dependencies)
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };

    format!("{year:04}{m:02}{d:02}-{hour:02}{min:02}{sec:02}")
}

/// Configuration for `StagingManager`.
#[derive(Clone)]
pub struct StagingConfig {
    /// Directory for temporary staged write files (defaults to `%TEMP%\velomount-stage-*`).
    pub staging_dir: Option<PathBuf>,
    /// Number of background upload worker threads (default: 2).
    pub upload_workers: usize,
    /// Optional hard upper bound on total concurrent staged bytes on local disk.
    /// `0` (default) = dynamic, bounded only by `min_free_disk_bytes` OS headroom protection.
    pub max_staging_bytes: u64,
    /// Minimum free bytes that MUST remain available on the host volume containing `staging_dir`
    /// (default: 4 GiB) so large uploads can never exhaust `C:` / system drive space.
    /// Set to `0` to disable host-volume headroom checks (e.g. in constrained unit tests).
    pub min_free_disk_bytes: u64,
    /// When `true` (default), uploads verify remote ETag (`If-Match`) or pre-upload metadata
    /// and save conflicting edits as a sibling conflict backup copy instead of silently overwriting.
    pub conflict_protection: bool,
    /// Short host identifier embedded in conflict backup filenames.
    pub conflict_host_tag: String,
    /// Optional hook invoked whenever a background staged upload completes cleanly.
    pub on_upload_success: Option<UploadSuccessHook>,
    /// Optional hook invoked whenever a background staged upload fails (e.g. for tray notifications).
    pub on_upload_error: Option<UploadErrorHook>,
    /// Optional hook invoked whenever a conflict backup copy is saved instead of overwriting.
    pub on_upload_conflict: Option<UploadConflictHook>,
    /// Optional callback supplying owned protocol lock tokens for `put_staged_file_conditional`.
    pub lock_token_lookup: Option<LockTokenLookupHook>,
    /// Optional hook invoked when orphaned/un-uploaded files from a prior crash or failed unmount
    /// are safely quarantined into a `recovered-<timestamp>` directory instead of being deleted.
    pub on_crash_recovery: Option<CrashRecoveryHook>,
}

impl fmt::Debug for StagingConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StagingConfig")
            .field("staging_dir", &self.staging_dir)
            .field("upload_workers", &self.upload_workers)
            .field("max_staging_bytes", &self.max_staging_bytes)
            .field("min_free_disk_bytes", &self.min_free_disk_bytes)
            .field("conflict_protection", &self.conflict_protection)
            .field("conflict_host_tag", &self.conflict_host_tag)
            .field("has_upload_success_hook", &self.on_upload_success.is_some())
            .field("has_upload_error_hook", &self.on_upload_error.is_some())
            .field("has_upload_conflict_hook", &self.on_upload_conflict.is_some())
            .field("has_lock_token_lookup", &self.lock_token_lookup.is_some())
            .field("has_crash_recovery_hook", &self.on_crash_recovery.is_some())
            .finish()
    }
}

impl Default for StagingConfig {
    fn default() -> Self {
        Self {
            staging_dir: None,
            upload_workers: 2,
            max_staging_bytes: 0, // Dynamic (bounded by `min_free_disk_bytes` OS headroom guard)
            min_free_disk_bytes: DEFAULT_MIN_FREE_DISK_BYTES,
            conflict_protection: true,
            conflict_host_tag: default_conflict_host_tag(),
            on_upload_success: None,
            on_upload_error: None,
            on_upload_conflict: None,
            lock_token_lookup: None,
            on_crash_recovery: None,
        }
    }
}

/// Snapshot of an in-flight background staged upload for live UI progress reporting.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActiveUploadProgress {
    /// Leaf filename currently uploading (e.g. `"movie.mp4"`).
    pub file_name: String,
    /// Bytes transmitted so far for this file (`0..=total_bytes`).
    pub uploaded_bytes: u64,
    /// Total file size in bytes.
    pub total_bytes: u64,
}

struct InFlightUploadSlot {
    file_name: String,
    total_bytes: u64,
    uploaded_bytes: AtomicU64,
}

struct StagedState {
    canonical_path: String,
    local_path: PathBuf,
    stage_seq: u64,
    size: u64,
    last_write_time: u64,
    open_handles: usize,
    write_handles: usize,
    dirty_generation: u64,
    uploaded_generation: u64,
    exists_on_remote: bool,
    /// Remote metadata fingerprint captured before local modification for `If-Match` / conflict check.
    base_etag: Option<String>,
    base_mtime: Option<u64>,
    base_size: Option<u64>,
    base_captured: bool,
    uploading: bool,
    deleted: bool,
    /// Last upload failure recorded for a specific `dirty_generation`, used to surface
    /// in-flight upload errors to coalesced `sync_file_now` waiters without starting a
    /// duplicate concurrent upload.
    last_upload_error: Option<(u64, BackendError)>,
    /// Set when a local staging write/resize failed (e.g. `DiskFull` exceeding `max_staging_bytes`
    /// or local disk I/O error). Prevents uploading a truncated/corrupted partial file on handle close.
    write_failed: Option<BackendError>,
    /// Ensures the write-failure notification hook fires at most once per failed write cycle.
    failure_notified: bool,
    /// Path currently being streamed directly by an in-flight background/sync upload worker.
    /// When `Some(p)` matches `local_path`, any concurrent write/truncate forks a Copy-on-Write
    /// sibling (`stage_<id>_v<gen>.bin`) so the in-flight uploader reads immutable bytes with
    /// zero `fs::copy` overhead on the 99.9% non-contended fast path.
    active_upload_path: Option<PathBuf>,
    /// Reusable local staging `File` handle held open across consecutive `write_at` / `set_len` /
    /// `read_at` IRPs to avoid Windows Defender (`MsMpEng.exe`) real-time scan hooks and NTFS
    /// open/close churn on every 64 KiB block. Always closed via `close_active_file()` before
    /// background streaming upload or `fs::remove_file` on Windows.
    active_file: Option<File>,
}

impl StagedState {
    /// Flushes and closes the cached local staging file handle so subsequent Windows
    /// uploads, `remove_file`, or `remove_dir_all` calls never hit `ERROR_SHARING_VIOLATION`.
    fn close_active_file(&mut self) {
        if let Some(mut f) = self.active_file.take() {
            let _ = f.flush();
            drop(f);
        }
    }

    /// Ensures `self.local_path` is safe to mutate without disturbing an in-flight zero-copy
    /// uploader streaming the previous generation. On the 99.9% uncontended path this is a
    /// single-branch no-op; only when a concurrent write arrives mid-upload does it fork a
    /// Copy-on-Write sibling (`stage_<id>_v<next_gen>.bin`).
    fn ensure_writable_cow(
        &mut self,
        staging_dir: &Path,
        file_id: u64,
        truncate_new: bool,
    ) -> BackendResult<()> {
        if self.active_upload_path.as_ref() != Some(&self.local_path) {
            return Ok(());
        }
        self.close_active_file();
        let next_gen = self.dirty_generation.saturating_add(1);
        let cow_path =
            staging_dir.join(format!("stage_{file_id}_{}_v{next_gen}.bin", self.stage_seq));
        if truncate_new {
            let f = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(true)
                .open(&cow_path)
                .map_err(|e| BackendError::Io(e.to_string()))?;
            self.active_file = Some(f);
        } else {
            fs::copy(&self.local_path, &cow_path).map_err(|e| BackendError::Io(e.to_string()))?;
        }
        write_stage_meta(&cow_path, &self.canonical_path);
        self.local_path = cow_path;
        Ok(())
    }

    /// Returns a mutable reference to the reusable local read/write file handle, opening it lazily.
    fn open_active_file_mut(&mut self) -> BackendResult<&mut File> {
        if self.active_file.is_none() {
            let f = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(&self.local_path)
                .map_err(|e| BackendError::Io(e.to_string()))?;
            self.active_file = Some(f);
        }
        Ok(self
            .active_file
            .as_mut()
            .expect("active_file was just initialized"))
    }
}

struct StagedEntry {
    state: Mutex<StagedState>,
    upload_cvar: Condvar,
}

struct UploadTask {
    file_id: u64,
    entry: Arc<StagedEntry>,
}

enum UploadOutcome {
    Uploaded(RemoteMetadata),
    ConflictBackedUp,
    Failed(BackendError),
}

fn meta_path_for(bin_path: &Path) -> PathBuf {
    bin_path.with_extension("meta")
}

fn write_stage_meta(bin_path: &Path, canonical_path: &str) {
    let _ = fs::write(meta_path_for(bin_path), canonical_path.as_bytes());
}

fn remove_stage_files(bin_path: &Path) {
    let _ = fs::remove_file(bin_path);
    let _ = fs::remove_file(meta_path_for(bin_path));
}

fn sanitize_recovery_leaf_name(raw_leaf: &str, fallback: &str) -> String {
    let mut out = String::with_capacity(raw_leaf.len().min(120));
    for ch in raw_leaf.chars() {
        if out.len() >= 120 {
            break;
        }
        let illegal = ch.is_control()
            || matches!(ch, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*');
        if illegal {
            out.push('_');
        } else {
            out.push(ch);
        }
    }
    let trimmed = out.trim().trim_end_matches(['.', ' ']);
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        return fallback.to_string();
    }
    let stem_upper = trimmed
        .split('.')
        .next()
        .unwrap_or(trimmed)
        .to_ascii_uppercase();
    let is_reserved = matches!(
        stem_upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    );
    if is_reserved {
        format!("_{trimmed}")
    } else {
        trimmed.to_string()
    }
}

fn unique_recovery_dir(staging_root: &Path) -> PathBuf {
    let stamp = current_utc_stamp();
    let base = staging_root.join(format!("recovered-{stamp}"));
    if !base.exists() {
        return base;
    }
    for n in 2..=9999u32 {
        let cand = staging_root.join(format!("recovered-{stamp}_{n}"));
        if !cand.exists() {
            return cand;
        }
    }
    staging_root.join(format!("recovered-{stamp}_{}", now_filetime()))
}

fn unique_recovery_dest_path(recovery_dir: &Path, safe_leaf: &str) -> PathBuf {
    let first = recovery_dir.join(safe_leaf);
    if !first.exists() {
        return first;
    }
    let (stem, ext) = match safe_leaf.rsplit_once('.') {
        Some((s, e)) if !s.is_empty() && !e.is_empty() => (s, Some(e)),
        _ => (safe_leaf, None),
    };
    for n in 2..=9999u32 {
        let name = match ext {
            Some(e) => format!("{stem} ({n}).{e}"),
            None => format!("{stem} ({n})"),
        };
        let cand = recovery_dir.join(name);
        if !cand.exists() {
            return cand;
        }
    }
    recovery_dir.join(format!("{safe_leaf}_{}", now_filetime()))
}

/// Scans `active_dir` for leftover non-empty `stage_*.bin` files from an unexpected crash or
/// failed unmount, moves them into a sibling `recovered-<timestamp>` folder under `staging_root`
/// with their original filenames (from `.meta` sidecars) and a `RECOVERY_INFO.txt` manifest,
/// and removes stale `.tmp`/`.meta`/0-byte files from `active_dir`.
fn quarantine_active_leftovers(staging_root: &Path, active_dir: &Path) -> Option<(PathBuf, usize)> {
    let Ok(rd) = fs::read_dir(active_dir) else {
        return None;
    };

    let mut stage_bins: Vec<(PathBuf, String, u64)> = Vec::new();
    let mut cleanup_paths: Vec<PathBuf> = Vec::new();

    for entry in rd.flatten() {
        let path = entry.path();
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if !ft.is_file() {
            continue;
        }
        let fname = entry.file_name().to_string_lossy().into_owned();
        if fname.starts_with("stage_") && fname.ends_with(".bin") {
            let len = entry.metadata().map(|m| m.len()).unwrap_or(0);
            if len > 0 {
                stage_bins.push((path, fname, len));
            } else {
                cleanup_paths.push(path);
            }
        } else if fname.ends_with(".meta") || fname.ends_with(".tmp") {
            cleanup_paths.push(path);
        }
    }

    if stage_bins.is_empty() {
        for p in cleanup_paths {
            let _ = fs::remove_file(p);
        }
        return None;
    }

    stage_bins.sort_by(|a, b| a.1.cmp(&b.1));
    let recovery_dir = unique_recovery_dir(staging_root);
    if fs::create_dir_all(&recovery_dir).is_err() {
        return None;
    }

    let mut manifest = String::from(
        "VeloMount Interrupted Upload Recovery\r\n\
         =====================================\r\n\
         These files had pending local edits when VeloMount exited unexpectedly or\r\n\
         could not finish uploading before disconnect. Copy them back to your remote\r\n\
         drive if needed, then delete this folder.\r\n\r\n",
    );
    let mut rescued = 0usize;

    for (bin_path, fallback_name, size) in stage_bins {
        let meta_path = meta_path_for(&bin_path);
        let orig_remote = fs::read_to_string(&meta_path)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let raw_leaf = orig_remote
            .as_deref()
            .and_then(|p| split_parent_and_leaf(p).map(|(_, leaf)| leaf))
            .unwrap_or(&fallback_name);
        let safe_leaf = sanitize_recovery_leaf_name(raw_leaf, &fallback_name);
        let dest = unique_recovery_dest_path(&recovery_dir, &safe_leaf);

        let moved = fs::rename(&bin_path, &dest).is_ok()
            || (fs::copy(&bin_path, &dest).is_ok() && fs::remove_file(&bin_path).is_ok());
        if moved {
            rescued += 1;
            let saved_name = dest
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or(safe_leaf);
            let remote_desc = orig_remote.as_deref().unwrap_or("(unknown path)");
            manifest.push_str(&format!(
                "- {saved_name}  |  remote: {remote_desc}  |  {size} bytes\r\n"
            ));
        }
        let _ = fs::remove_file(&meta_path);
    }

    for p in cleanup_paths {
        let _ = fs::remove_file(p);
    }

    if rescued > 0 {
        let _ = fs::write(recovery_dir.join("RECOVERY_INFO.txt"), manifest.as_bytes());
        Some((recovery_dir, rescued))
    } else {
        let _ = fs::remove_dir(&recovery_dir);
        None
    }
}

struct StagingCore<B: StorageBackend> {
    backend: Arc<B>,
    meta_cache: Arc<MetadataCache>,
    chunk_cache: Arc<ChunkCache<B>>,
    staging_root: PathBuf,
    staging_dir: PathBuf,
    max_staging_bytes: u64,
    min_free_disk_bytes: u64,
    next_stage_seq: AtomicU64,
    total_staged_bytes: AtomicU64,
    last_free_disk_bytes: AtomicU64,
    bytes_since_free_check: AtomicU64,
    entries: Mutex<HashMap<u64, Arc<StagedEntry>>>,
    active_or_queued_uploads: Mutex<usize>,
    idle_cvar: Condvar,
    upload_tx: Mutex<Option<Sender<UploadTask>>>,
    conflict_protection: bool,
    conflict_host_tag: String,
    on_upload_success: Option<UploadSuccessHook>,
    on_upload_error: Option<UploadErrorHook>,
    on_upload_conflict: Option<UploadConflictHook>,
    on_crash_recovery: Option<CrashRecoveryHook>,
    lock_token_lookup: Mutex<Option<LockTokenLookupHook>>,
    on_upload_finished: Mutex<Option<UploadFinishedHook>>,
    in_flight_uploads: Mutex<Vec<Arc<InFlightUploadSlot>>>,
    uploaded_wire_bytes: AtomicU64,
    completed_uploads: AtomicUsize,
    failed_uploads: AtomicUsize,
    conflict_backups: AtomicUsize,
}

/// Manages local staging files and background upload workers for `StageAndUpload` remotes.
pub struct StagingManager<B: StorageBackend> {
    core: Arc<StagingCore<B>>,
    workers: Vec<JoinHandle<()>>,
}

impl<B: StorageBackend> StagingManager<B> {
    pub fn new(
        backend: Arc<B>,
        meta_cache: Arc<MetadataCache>,
        chunk_cache: Arc<ChunkCache<B>>,
        config: StagingConfig,
    ) -> std::io::Result<Self> {
        let staging_root = match config.staging_dir {
            Some(dir) => dir,
            None => {
                let id = INSTANCE_COUNTER.fetch_add(1, Ordering::Relaxed);
                std::env::temp_dir().join(format!(
                    "velomount-stage-{}-{id}",
                    std::process::id()
                ))
            }
        };
        let active_dir = staging_root.join("active");
        if active_dir.is_dir() {
            if let Some((rec_dir, cnt)) = quarantine_active_leftovers(&staging_root, &active_dir) {
                if let Some(ref hook) = config.on_crash_recovery {
                    hook(&rec_dir, cnt);
                }
            }
        }
        fs::create_dir_all(&active_dir)?;

        let worker_count = config.upload_workers.max(1);
        let (tx, rx) = mpsc::channel::<UploadTask>();
        let shared_rx = Arc::new(Mutex::new(rx));

        let initial_free = disk_space_for_path(&active_dir)
            .map(|(avail, _)| avail)
            .unwrap_or(u64::MAX);
        let max_staging_bytes = if config.max_staging_bytes == 0 {
            0
        } else {
            config.max_staging_bytes.max(1024 * 1024)
        };

        let core = Arc::new(StagingCore {
            backend,
            meta_cache,
            chunk_cache,
            staging_root,
            staging_dir: active_dir,
            max_staging_bytes,
            min_free_disk_bytes: config.min_free_disk_bytes,
            next_stage_seq: AtomicU64::new(1),
            total_staged_bytes: AtomicU64::new(0),
            last_free_disk_bytes: AtomicU64::new(initial_free),
            bytes_since_free_check: AtomicU64::new(0),
            entries: Mutex::new(HashMap::new()),
            active_or_queued_uploads: Mutex::new(0),
            idle_cvar: Condvar::new(),
            upload_tx: Mutex::new(Some(tx)),
            conflict_protection: config.conflict_protection,
            conflict_host_tag: if config.conflict_host_tag.trim().is_empty() {
                default_conflict_host_tag()
            } else {
                config.conflict_host_tag
            },
            on_upload_success: config.on_upload_success,
            on_upload_error: config.on_upload_error,
            on_upload_conflict: config.on_upload_conflict,
            on_crash_recovery: config.on_crash_recovery,
            lock_token_lookup: Mutex::new(config.lock_token_lookup),
            on_upload_finished: Mutex::new(None),
            in_flight_uploads: Mutex::new(Vec::with_capacity(worker_count)),
            uploaded_wire_bytes: AtomicU64::new(0),
            completed_uploads: AtomicUsize::new(0),
            failed_uploads: AtomicUsize::new(0),
            conflict_backups: AtomicUsize::new(0),
        });

        let mut workers = Vec::new();
        for idx in 0..worker_count {
            let rx_clone = shared_rx.clone();
            let core_clone = core.clone();
            let handle = std::thread::Builder::new()
                .name(format!("velomount-upload-{idx}"))
                .spawn(move || {
                    Self::worker_loop(&core_clone, &rx_clone);
                })?;
            workers.push(handle);
        }

        Ok(Self { core, workers })
    }

    pub fn staging_dir(&self) -> &Path {
        &self.core.staging_dir
    }

    pub fn upload_stats(&self) -> (usize, usize) {
        (
            self.core.completed_uploads.load(Ordering::Relaxed),
            self.core.failed_uploads.load(Ordering::Relaxed),
        )
    }

    /// Monotonic cumulative bytes uploaded over the backend by background staging workers.
    pub fn uploaded_wire_bytes(&self) -> u64 {
        self.core.uploaded_wire_bytes.load(Ordering::Relaxed)
    }

    /// Snapshot of the primary currently uploading file (if any worker is actively transmitting).
    pub fn active_upload_progress(&self) -> Option<ActiveUploadProgress> {
        let guard = self
            .core
            .in_flight_uploads
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.first().map(|slot| ActiveUploadProgress {
            file_name: slot.file_name.clone(),
            uploaded_bytes: slot.uploaded_bytes.load(Ordering::Relaxed),
            total_bytes: slot.total_bytes,
        })
    }

    /// Number of conflicting uploads preserved as sibling conflict backup copies.
    pub fn conflict_backup_count(&self) -> usize {
        self.core.conflict_backups.load(Ordering::Relaxed)
    }

    /// Registers a lock-token lookup callback so staged uploads attach owned protocol lock tokens.
    pub fn set_lock_token_lookup(&self, hook: LockTokenLookupHook) {
        *self
            .core
            .lock_token_lookup
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(hook);
    }

    /// Registers a callback invoked when a staged file's background upload finishes with no more
    /// pending dirty generations (so deferred file locks can be unlocked immediately).
    pub fn set_on_upload_finished(&self, hook: UploadFinishedHook) {
        *self
            .core
            .on_upload_finished
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(hook);
    }

    /// Immediately schedules a background upload for `file_id` even if writer handles remain open
    /// (used for collaborative application lock files like MS Office `~$*` so sibling PCs observe them promptly).
    pub fn schedule_immediate_upload(&self, file_id: u64) {
        let opt = self
            .core
            .entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&file_id)
            .cloned();
        let Some(entry) = opt else {
            return;
        };
        let should_enqueue = {
            let mut st = entry.state.lock().unwrap_or_else(|e| e.into_inner());
            if !st.deleted
                && st.write_failed.is_none()
                && st.dirty_generation > st.uploaded_generation
                && !st.uploading
            {
                st.uploading = true;
                true
            } else {
                false
            }
        };
        if should_enqueue {
            self.enqueue_upload(file_id, &entry);
        }
    }

    /// Returns `true` if `file_id` still has an un-uploaded dirty generation or an in-flight upload.
    pub fn has_pending_upload(&self, file_id: u64) -> bool {
        let opt = self
            .core
            .entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&file_id)
            .cloned();
        let Some(entry) = opt else {
            return false;
        };
        let st = entry.state.lock().unwrap_or_else(|e| e.into_inner());
        !st.deleted
            && st.write_failed.is_none()
            && (st.uploading || st.dirty_generation > st.uploaded_generation)
    }

    /// Returns the number of staged files currently uploading or waiting to upload.
    pub fn pending_upload_count(&self) -> usize {
        let entries: Vec<Arc<StagedEntry>> = self
            .core
            .entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .cloned()
            .collect();
        entries
            .into_iter()
            .filter(|entry| {
                let st = entry.state.lock().unwrap_or_else(|e| e.into_inner());
                !st.deleted
                    && st.write_failed.is_none()
                    && (st.uploading || st.dirty_generation > st.uploaded_generation)
            })
            .count()
    }

    /// Returns `(staged_size, staged_last_write_time)` if `file_id` has an active staged copy.
    pub fn overlay_meta(&self, file_id: u64) -> Option<(u64, u64)> {
        let entry = self
            .core
            .entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&file_id)
            .cloned()?;
        let st = entry.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.deleted {
            None
        } else {
            Some((st.size, st.last_write_time))
        }
    }

    /// Returns `true` if `file_id` exists in staging and has already been uploaded to remote at least once.
    pub fn exists_on_remote(&self, file_id: u64) -> Option<bool> {
        let entry = self
            .core
            .entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&file_id)
            .cloned()?;
        let st = entry.state.lock().unwrap_or_else(|e| e.into_inner());
        Some(st.exists_on_remote)
    }

    /// Increments open handle count if `file_id` is currently staged; returns `true` if tracked.
    pub fn on_open_if_staged(&self, file_id: u64) -> bool {
        let opt = self
            .core
            .entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&file_id)
            .cloned();
        if let Some(entry) = opt {
            let mut st = entry.state.lock().unwrap_or_else(|e| e.into_inner());
            if !st.deleted {
                st.open_handles += 1;
                return true;
            }
        }
        false
    }

    /// Marks an open handle on `file_id` as an active writer so background upload runs as soon
    /// as all writer handles close (without waiting for concurrent read-only handles such as
    /// Windows Defender `MsMpEng.exe` scans).
    pub fn mark_writer_handle(&self, file_id: u64) {
        let opt = self
            .core
            .entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&file_id)
            .cloned();
        if let Some(entry) = opt {
            let mut st = entry.state.lock().unwrap_or_else(|e| e.into_inner());
            if !st.deleted {
                st.write_handles += 1;
            }
        }
    }

    /// Looks up an active staged file by normalized path (case-insensitively) so un-uploaded or
    /// mid-upload files remain visible across `MetadataCache` TTL expirations or cache clears.
    pub fn lookup_active_by_path(&self, raw_rel_path: &str) -> Option<(String, RemoteMetadata)> {
        let want_upper = normalize_rel_path(raw_rel_path).to_uppercase();
        let entries: Vec<Arc<StagedEntry>> = self
            .core
            .entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .cloned()
            .collect();
        for entry in entries {
            let st = entry.state.lock().unwrap_or_else(|e| e.into_inner());
            if !st.deleted && st.canonical_path.to_uppercase() == want_upper {
                return Some((
                    st.canonical_path.clone(),
                    RemoteMetadata {
                        kind: EntryKind::File,
                        size: st.size,
                        read_only: false,
                        creation_time: st.last_write_time,
                        last_access_time: st.last_write_time,
                        last_write_time: st.last_write_time,
                        etag: st.base_etag.clone(),
                    },
                ));
            }
        }
        None
    }

    /// Lists active staged files residing immediately inside `parent_rel_path`.
    pub fn list_active_children(&self, parent_rel_path: &str) -> Vec<(String, RemoteMetadata)> {
        let parent_upper = normalize_rel_path(parent_rel_path).to_uppercase();
        let entries: Vec<Arc<StagedEntry>> = self
            .core
            .entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .cloned()
            .collect();
        let mut out = Vec::new();
        for entry in entries {
            let st = entry.state.lock().unwrap_or_else(|e| e.into_inner());
            if st.deleted {
                continue;
            }
            if let Some((p, _leaf)) = split_parent_and_leaf(&st.canonical_path) {
                if p.to_uppercase() == parent_upper {
                    out.push((
                        st.canonical_path.clone(),
                        RemoteMetadata {
                            kind: EntryKind::File,
                            size: st.size,
                            read_only: false,
                            creation_time: st.last_write_time,
                            last_access_time: st.last_write_time,
                            last_write_time: st.last_write_time,
                            etag: st.base_etag.clone(),
                        },
                    ));
                }
            }
        }
        out
    }

    /// Stages a brand-new 0-byte file on `Create` without blocking on network upload.
    pub fn create_new_staged(&self, file_id: u64, canonical_path: &str) -> BackendResult<()> {
        let stage_seq = self.core.next_stage_seq.fetch_add(1, Ordering::Relaxed);
        let local_path = self
            .core
            .staging_dir
            .join(format!("stage_{file_id}_{stage_seq}.bin"));
        let active_file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&local_path)
            .map_err(|e| BackendError::Io(e.to_string()))?;
        write_stage_meta(&local_path, canonical_path);

        let now = now_filetime();
        let entry = Arc::new(StagedEntry {
            state: Mutex::new(StagedState {
                canonical_path: canonical_path.to_string(),
                local_path,
                stage_seq,
                size: 0,
                last_write_time: now,
                open_handles: 1,
                write_handles: 1,
                dirty_generation: 1,
                uploaded_generation: 0,
                exists_on_remote: false,
                base_etag: None,
                base_mtime: None,
                base_size: None,
                base_captured: false,
                uploading: false,
                deleted: false,
                last_upload_error: None,
                write_failed: None,
                failure_notified: false,
                active_upload_path: None,
                active_file: Some(active_file),
            }),
            upload_cvar: Condvar::new(),
        });

        self.core
            .entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(file_id, entry);
        Ok(())
    }

    /// Truncates or creates an empty local staged file for `Overwrite`.
    /// Returns `(new_last_write_time, newly_registered_handle)`.
    pub fn overwrite_staged(
        &self,
        file_id: u64,
        canonical_path: &str,
        base_md: Option<&RemoteMetadata>,
        opened_already_counted: bool,
    ) -> BackendResult<(u64, bool)> {
        let (entry, newly_tracked) = self.get_or_init_hydrated(
            file_id,
            canonical_path,
            base_md,
            0,
            true,
            opened_already_counted,
        )?;
        let now = now_filetime();
        let mut st = entry.state.lock().unwrap_or_else(|e| e.into_inner());
        st.ensure_writable_cow(&self.core.staging_dir, file_id, true)?;
        {
            let f = st.open_active_file_mut()?;
            f.set_len(0).map_err(|e| BackendError::Io(e.to_string()))?;
            f.seek(SeekFrom::Start(0))
                .map_err(|e| BackendError::Io(e.to_string()))?;
        }
        self.adjust_staged_bytes(st.size, 0)?;
        st.size = 0;
        st.last_write_time = now;
        st.dirty_generation += 1;
        st.last_upload_error = None;
        st.write_failed = None;
        st.failure_notified = false;
        Ok((now, newly_tracked))
    }

    /// Reads bytes directly from the pinned local staging file if `file_id` is staged.
    pub fn read_at(
        &self,
        file_id: u64,
        offset: u64,
        dst: &mut [u8],
    ) -> Option<BackendResult<usize>> {
        let entry = self
            .core
            .entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&file_id)
            .cloned()?;

        let mut st = entry.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.deleted {
            return Some(Err(BackendError::NotFound));
        }
        if offset >= st.size || dst.is_empty() {
            return Some(Ok(0));
        }

        let max_to_read = (st.size - offset).min(dst.len() as u64) as usize;
        let res = (|| -> BackendResult<usize> {
            let mut temp_file: Option<File> = None;
            let f: &mut File = match st.active_file.as_mut() {
                Some(active) => active,
                None => {
                    let opened = File::open(&st.local_path)
                        .map_err(|e| BackendError::Io(e.to_string()))?;
                    temp_file.insert(opened)
                }
            };
            f.seek(SeekFrom::Start(offset))
                .map_err(|e| BackendError::Io(e.to_string()))?;
            let mut total = 0usize;
            while total < max_to_read {
                match f.read(&mut dst[total..max_to_read]) {
                    Ok(0) => break,
                    Ok(n) => total += n,
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(BackendError::Io(e.to_string())),
                }
            }
            Ok(total)
        })();

        Some(res)
    }

    /// Writes `data` to the local staging copy (hydrating from remote on first modification if needed).
    /// Returns `(bytes_written, new_size, new_last_write_time, newly_registered_handle)`.
    #[allow(clippy::too_many_arguments)]
    pub fn write_at(
        &self,
        file_id: u64,
        canonical_path: &str,
        base_md: &RemoteMetadata,
        offset: u64,
        write_to_eof: bool,
        constrained_io: bool,
        data: &[u8],
        opened_already_counted: bool,
    ) -> BackendResult<(usize, u64, u64, bool)> {
        let (entry, newly_tracked) = self.get_or_init_hydrated(
            file_id,
            canonical_path,
            Some(base_md),
            base_md.size,
            false,
            opened_already_counted,
        )?;

        let mut st = entry.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ref prev_err) = st.write_failed {
            return Err(prev_err.clone());
        }
        let start = if write_to_eof { st.size } else { offset };
        let write_len = if constrained_io {
            if start >= st.size {
                return Ok((0, st.size, st.last_write_time, newly_tracked));
            }
            data.len().min((st.size - start) as usize)
        } else {
            data.len()
        };

        let Some(new_end) = start.checked_add(write_len as u64) else {
            st.write_failed = Some(BackendError::DiskFull);
            return Err(BackendError::DiskFull);
        };
        let new_size = st.size.max(new_end);
        let old_size = st.size;
        if let Err(err) = self.adjust_staged_bytes(old_size, new_size) {
            st.write_failed = Some(err.clone());
            return Err(err);
        }

        let write_io_res: BackendResult<()> = (|| {
            st.ensure_writable_cow(&self.core.staging_dir, file_id, false)?;
            let f = st.open_active_file_mut()?;
            if start > old_size {
                f.set_len(start)
                    .map_err(|e| BackendError::Io(e.to_string()))?;
            }
            f.seek(SeekFrom::Start(start))
                .map_err(|e| BackendError::Io(e.to_string()))?;
            f.write_all(&data[..write_len])
                .map_err(|e| BackendError::Io(e.to_string()))?;
            Ok(())
        })();
        if let Err(err) = write_io_res {
            let _ = self.adjust_staged_bytes(new_size, old_size);
            st.write_failed = Some(err.clone());
            return Err(err);
        }

        let now = now_filetime();
        st.size = new_size;
        st.last_write_time = now;
        st.dirty_generation += 1;
        st.last_upload_error = None;
        Ok((write_len, new_size, now, newly_tracked))
    }

    /// Resizes a staged file (hydrating from remote first if not yet staged).
    /// Returns `(new_size, new_last_write_time, newly_registered_handle)`.
    pub fn set_len(
        &self,
        file_id: u64,
        canonical_path: &str,
        base_md: &RemoteMetadata,
        new_size: u64,
        opened_already_counted: bool,
    ) -> BackendResult<(u64, u64, bool)> {
        let (entry, newly_tracked) = self.get_or_init_hydrated(
            file_id,
            canonical_path,
            Some(base_md),
            base_md.size,
            false,
            opened_already_counted,
        )?;

        let mut st = entry.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ref prev_err) = st.write_failed {
            return Err(prev_err.clone());
        }
        let old_size = st.size;
        if let Err(err) = self.adjust_staged_bytes(old_size, new_size) {
            st.write_failed = Some(err.clone());
            return Err(err);
        }
        let resize_res: BackendResult<()> = (|| {
            st.ensure_writable_cow(&self.core.staging_dir, file_id, new_size == 0)?;
            let f = st.open_active_file_mut()?;
            f.set_len(new_size)
                .map_err(|e| BackendError::Io(e.to_string()))
        })();
        if let Err(err) = resize_res {
            let _ = self.adjust_staged_bytes(new_size, old_size);
            st.write_failed = Some(err.clone());
            return Err(err);
        }

        let now = now_filetime();
        st.size = new_size;
        st.last_write_time = now;
        st.dirty_generation += 1;
        st.last_upload_error = None;
        Ok((new_size, now, newly_tracked))
    }

    /// Called when an open handle closes (`close` / `cleanup`): decrements open/writer handle counts
    /// and schedules an asynchronous background upload as soon as all writer handles close.
    pub fn on_handle_closed(&self, file_id: u64) {
        self.on_handle_closed_ex(file_id, true, true);
    }

    /// Extended handle-close hook distinguishing general open handles (e.g. concurrent readers)
    /// from writer handles (`create` / `write` / `overwrite` / `set_len`).
    pub fn on_handle_closed_ex(&self, file_id: u64, was_counted: bool, was_writer: bool) {
        let opt = self
            .core
            .entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&file_id)
            .cloned();
        let Some(entry) = opt else {
            return;
        };

        let mut evict_clean = false;
        let mut aborted_write_notice: Option<(String, BackendError)> = None;
        let should_enqueue = {
            let mut st = entry.state.lock().unwrap_or_else(|e| e.into_inner());
            if was_counted {
                st.open_handles = st.open_handles.saturating_sub(1);
            }
            if was_writer {
                st.write_handles = st.write_handles.saturating_sub(1);
            }
            if st.write_handles == 0 {
                st.close_active_file();
            }
            if st.deleted {
                if st.open_handles == 0 && st.write_handles == 0 && !st.uploading {
                    evict_clean = true;
                }
                false
            } else if st.write_handles == 0 && st.write_failed.is_some() {
                // Never upload a truncated/corrupted staged file after a write or DiskFull failure!
                if !st.failure_notified {
                    st.failure_notified = true;
                    if let Some(ref err) = st.write_failed {
                        aborted_write_notice = Some((st.canonical_path.clone(), err.clone()));
                    }
                }
                if st.open_handles == 0 && !st.uploading {
                    evict_clean = true;
                }
                false
            } else if st.write_handles == 0
                && st.dirty_generation > st.uploaded_generation
                && !st.uploading
            {
                st.uploading = true;
                true
            } else {
                if st.open_handles == 0
                    && st.write_handles == 0
                    && !st.uploading
                    && st.exists_on_remote
                    && st.dirty_generation == st.uploaded_generation
                {
                    evict_clean = true;
                }
                false
            }
        };

        if let Some((path, err)) = aborted_write_notice {
            self.core.failed_uploads.fetch_add(1, Ordering::Relaxed);
            self.core.chunk_cache.invalidate_file(file_id);
            self.core.meta_cache.invalidate_entry(&path);
            if let Some(hook) = &self.core.on_upload_error {
                hook(&path, &err);
            }
        }

        if should_enqueue {
            self.enqueue_upload(file_id, &entry);
        } else if evict_clean {
            let mut map = self.core.entries.lock().unwrap_or_else(|e| e.into_inner());
            let mut st = entry.state.lock().unwrap_or_else(|e| e.into_inner());
            if (st.deleted
                || (st.open_handles == 0
                    && st.write_handles == 0
                    && (st.write_failed.is_some()
                        || (st.exists_on_remote
                            && st.dirty_generation == st.uploaded_generation))))
                && !st.uploading
            {
                st.close_active_file();
                let sz = st.size;
                st.size = 0;
                self.core
                    .total_staged_bytes
                    .fetch_sub(sz, Ordering::SeqCst);
                remove_stage_files(&st.local_path);
                drop(st);
                if map
                    .get(&file_id)
                    .is_some_and(|cur| Arc::ptr_eq(cur, &entry))
                {
                    map.remove(&file_id);
                }
            }
        }
    }

    /// Synchronously ensures a dirty staged file has been uploaded (used before `backend.rename`
    /// or on explicit volume flush).
    ///
    /// If a background worker (or another caller) is already uploading `file_id`, this method
    /// coalesces by waiting on `entry.upload_cvar` instead of launching a second concurrent upload
    /// to the same remote path (which collides on OneDrive / S3 / WebDAV upload sessions).
    pub fn sync_file_now(&self, file_id: u64) -> BackendResult<()> {
        let opt = self
            .core
            .entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&file_id)
            .cloned();
        let Some(entry) = opt else {
            return Ok(());
        };

        struct SyncUploadGuard<'a> {
            entry: &'a StagedEntry,
            armed: bool,
        }
        impl Drop for SyncUploadGuard<'_> {
            fn drop(&mut self) {
                if self.armed {
                    let mut st = self.entry.state.lock().unwrap_or_else(|e| e.into_inner());
                    st.uploading = false;
                    st.active_upload_path = None;
                    self.entry.upload_cvar.notify_all();
                }
            }
        }

        let (
            gen_to_upload,
            remote_path,
            upload_path,
            snap_size,
            exists_remote,
            base_etag,
            base_mtime,
            base_size,
            base_captured,
        ) = {
            let mut st = entry.state.lock().unwrap_or_else(|e| e.into_inner());
            let mut waited_for_in_flight = false;
            while st.uploading && !st.deleted {
                waited_for_in_flight = true;
                st = entry.upload_cvar.wait(st).unwrap_or_else(|e| e.into_inner());
            }
            if st.deleted || st.dirty_generation <= st.uploaded_generation {
                return Ok(());
            }
            if let Some(ref wf_err) = st.write_failed {
                return Err(wf_err.clone());
            }
            if waited_for_in_flight {
                if let Some((err_gen, err)) = st.last_upload_error.as_ref() {
                    if *err_gen == st.dirty_generation {
                        return Err(err.clone());
                    }
                }
            }
            st.close_active_file();
            let direct_path = st.local_path.clone();
            st.uploading = true;
            st.active_upload_path = Some(direct_path.clone());
            st.last_upload_error = None;
            (
                st.dirty_generation,
                st.canonical_path.clone(),
                direct_path,
                st.size,
                st.exists_on_remote,
                st.base_etag.clone(),
                st.base_mtime,
                st.base_size,
                st.base_captured,
            )
        };

        let mut upload_guard = SyncUploadGuard {
            entry: &entry,
            armed: true,
        };

        let outcome = Self::upload_snapshot_with_guard(
            &self.core,
            file_id,
            &remote_path,
            &upload_path,
            snap_size,
            exists_remote,
            base_etag.as_deref(),
            base_mtime,
            base_size,
            base_captured,
        );
        // Post-upload L2 SSD Write-Through directly from the zero-copy staging file
        if let UploadOutcome::Uploaded(ref md) = outcome {
            if snap_size > 0 && md.size == snap_size && self.core.chunk_cache.has_healthy_disk_cache()
            {
                let fp = ContentFingerprint::new(md.size, md.last_write_time, md.etag.as_deref());
                let _ = self.core.chunk_cache.seed_l2_from_local_file(
                    &remote_path,
                    fp,
                    &upload_path,
                    snap_size,
                );
            }
        }

        match outcome {
            UploadOutcome::Uploaded(md) => {
                let (need_requeue, remove_obsolete_upload, was_deleted) = {
                    let mut st = entry.state.lock().unwrap_or_else(|e| e.into_inner());
                    st.active_upload_path = None;
                    let del = st.deleted;
                    let obsolete = del || st.local_path != upload_path;
                    st.exists_on_remote = true;
                    st.base_etag = md.etag.clone();
                    st.base_mtime = Some(md.last_write_time);
                    st.base_size = Some(md.size);
                    st.base_captured = true;
                    st.last_upload_error = None;
                    if gen_to_upload > st.uploaded_generation {
                        st.uploaded_generation = gen_to_upload;
                    }
                    let requeue = !del
                        && st.dirty_generation > st.uploaded_generation
                        && st.write_handles == 0;
                    if !requeue {
                        st.uploading = false;
                        entry.upload_cvar.notify_all();
                    }
                    upload_guard.armed = false;
                    (requeue, obsolete, del)
                };
                if remove_obsolete_upload {
                    remove_stage_files(&upload_path);
                }
                if need_requeue {
                    self.enqueue_upload(file_id, &entry);
                }
                if !was_deleted {
                    self.core.completed_uploads.fetch_add(1, Ordering::Relaxed);
                    self.core.chunk_cache.invalidate_file(file_id);
                    self.core.meta_cache.on_updated(&remote_path, md);
                    if let Some(hook) = &self.core.on_upload_success {
                        hook(&remote_path, snap_size);
                    }
                }
                Ok(())
            }
            UploadOutcome::ConflictBackedUp => {
                let (need_requeue, remove_obsolete_upload) = {
                    let mut st = entry.state.lock().unwrap_or_else(|e| e.into_inner());
                    st.active_upload_path = None;
                    let obsolete = st.deleted || st.local_path != upload_path;
                    st.last_upload_error = None;
                    if gen_to_upload > st.uploaded_generation {
                        st.uploaded_generation = gen_to_upload;
                    }
                    let requeue = !st.deleted
                        && st.dirty_generation > st.uploaded_generation
                        && st.write_handles == 0;
                    if !requeue {
                        st.uploading = false;
                        entry.upload_cvar.notify_all();
                    }
                    upload_guard.armed = false;
                    (requeue, obsolete)
                };
                if remove_obsolete_upload {
                    remove_stage_files(&upload_path);
                }
                if need_requeue {
                    self.enqueue_upload(file_id, &entry);
                }
                Ok(())
            }
            UploadOutcome::Failed(e) => {
                let (was_deleted, remove_obsolete_upload) = {
                    let mut st = entry.state.lock().unwrap_or_else(|e| e.into_inner());
                    st.active_upload_path = None;
                    let del = st.deleted;
                    let obsolete = del || st.local_path != upload_path;
                    st.last_upload_error = Some((gen_to_upload, e.clone()));
                    st.uploading = false;
                    upload_guard.armed = false;
                    entry.upload_cvar.notify_all();
                    (del, obsolete)
                };
                if remove_obsolete_upload {
                    remove_stage_files(&upload_path);
                }
                if !was_deleted {
                    self.core.failed_uploads.fetch_add(1, Ordering::Relaxed);
                    if let Some(hook) = &self.core.on_upload_error {
                        hook(&remote_path, &e);
                    }
                }
                Err(e)
            }
        }
    }

    /// Updates `canonical_path` on a staged entry when the file is renamed.
    pub fn on_renamed(&self, file_id: u64, new_canonical_path: &str) {
        self.on_renamed_with_meta(file_id, new_canonical_path, None);
    }

    /// Updates `canonical_path` and refreshes (or clears) the remote conflict fingerprint
    /// after a remote `rename` succeeds.
    pub fn on_renamed_with_meta(
        &self,
        file_id: u64,
        new_canonical_path: &str,
        fresh_meta: Option<&RemoteMetadata>,
    ) {
        let opt = self
            .core
            .entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&file_id)
            .cloned();
        if let Some(entry) = opt {
            let mut st = entry.state.lock().unwrap_or_else(|e| e.into_inner());
            st.canonical_path = new_canonical_path.to_string();
            write_stage_meta(&st.local_path, new_canonical_path);
            if let Some(md) = fresh_meta {
                st.base_etag = md.etag.clone();
                st.base_mtime = Some(md.last_write_time);
                st.base_size = Some(md.size);
                st.base_captured = true;
            } else {
                // Post-rename ETag/mtime may have changed server-side (e.g. SharePoint/S3/WebDAV).
                st.base_etag = None;
                st.base_mtime = None;
                st.base_size = None;
                st.base_captured = false;
            }
        }
    }

    /// Cancels and deletes any staged data for `file_id` (called on 2-phase `CleanupFlags::DELETE`
    /// or before replacing an existing destination file via `rename`).
    ///
    /// If a background worker is already uploading `file_id`, waits for that in-flight upload to
    /// settle before returning so an old upload can never resurrect a deleted file/folder or
    /// overwrite a newly recreated file at the same path. Returns `exists_on_remote` so the caller
    /// knows whether `backend.remove_file` is needed.
    pub fn discard(&self, file_id: u64) -> bool {
        let removed = self
            .core
            .entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&file_id);
        let Some(entry) = removed else {
            return true;
        };
        let mut st = entry.state.lock().unwrap_or_else(|e| e.into_inner());
        st.deleted = true;
        st.close_active_file();
        while st.uploading {
            st = entry
                .upload_cvar
                .wait(st)
                .unwrap_or_else(|e| e.into_inner());
        }
        let existed_remote = st.exists_on_remote;
        let sz = st.size;
        st.size = 0;
        let _ = self.adjust_staged_bytes(sz, 0);
        remove_stage_files(&st.local_path);
        entry.upload_cvar.notify_all();
        existed_remote
    }

    /// Enqueues any un-uploaded dirty staged entries and blocks until all queued and in-flight
    /// background uploads finish (or `timeout` elapses).
    pub fn flush_all(&self, timeout: Duration) -> bool {
        let dirty_to_enqueue: Vec<(u64, Arc<StagedEntry>)> = {
            let map = self.core.entries.lock().unwrap_or_else(|e| e.into_inner());
            let mut out = Vec::new();
            for (&fid, entry) in map.iter() {
                let mut st = entry.state.lock().unwrap_or_else(|e| e.into_inner());
                if !st.deleted
                    && st.write_failed.is_none()
                    && st.dirty_generation > st.uploaded_generation
                    && !st.uploading
                {
                    st.uploading = true;
                    out.push((fid, entry.clone()));
                }
            }
            out
        };
        for (fid, entry) in dirty_to_enqueue {
            self.enqueue_upload(fid, &entry);
        }

        let deadline = Instant::now() + timeout;
        let mut pending = self
            .core
            .active_or_queued_uploads
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        while *pending > 0 {
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            let (guard, res) = self
                .core
                .idle_cvar
                .wait_timeout(pending, deadline.duration_since(now))
                .unwrap_or_else(|e| e.into_inner());
            pending = guard;
            if res.timed_out() && *pending > 0 {
                return false;
            }
        }
        true
    }

    fn enqueue_upload(&self, file_id: u64, entry: &Arc<StagedEntry>) {
        {
            let mut cnt = self
                .core
                .active_or_queued_uploads
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            *cnt += 1;
        }
        let sent = self
            .core
            .upload_tx
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .is_some_and(|tx| {
                tx.send(UploadTask {
                    file_id,
                    entry: Arc::clone(entry),
                })
                .is_ok()
            });

        if !sent {
            {
                let mut st = entry.state.lock().unwrap_or_else(|e| e.into_inner());
                st.uploading = false;
                entry.upload_cvar.notify_all();
            }
            let mut cnt = self
                .core
                .active_or_queued_uploads
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            *cnt = cnt.saturating_sub(1);
            if *cnt == 0 {
                self.core.idle_cvar.notify_all();
            }
        }
    }

    fn check_host_disk_headroom(&self, additional_bytes: u64) -> BackendResult<()> {
        let min_free = self.core.min_free_disk_bytes;
        if min_free == 0 {
            return Ok(());
        }
        let since = self
            .core
            .bytes_since_free_check
            .fetch_add(additional_bytes, Ordering::Relaxed)
            .saturating_add(additional_bytes);
        let cached_free = self.core.last_free_disk_bytes.load(Ordering::Relaxed);
        let interval = if cached_free > min_free.saturating_add(FREE_SPACE_NEAR_MARGIN) {
            FREE_SPACE_CHECK_INTERVAL_NORMAL
        } else {
            FREE_SPACE_CHECK_INTERVAL_NEAR
        };
        let estimated_free = cached_free.saturating_sub(since);
        if since < interval && estimated_free >= min_free.saturating_add(additional_bytes) {
            return Ok(());
        }
        if let Some((live_free, _)) = disk_space_for_path(&self.core.staging_root) {
            self.core
                .last_free_disk_bytes
                .store(live_free, Ordering::Relaxed);
            self.core.bytes_since_free_check.store(0, Ordering::Relaxed);
            if live_free < min_free.saturating_add(additional_bytes) {
                return Err(BackendError::DiskFull);
            }
        }
        Ok(())
    }

    fn adjust_staged_bytes(&self, old_size: u64, new_size: u64) -> BackendResult<()> {
        if new_size > old_size {
            let delta = new_size - old_size;
            let prev = self
                .core
                .total_staged_bytes
                .fetch_add(delta, Ordering::SeqCst);
            if self.core.max_staging_bytes > 0
                && prev.saturating_add(delta) > self.core.max_staging_bytes
            {
                self.core
                    .total_staged_bytes
                    .fetch_sub(delta, Ordering::SeqCst);
                return Err(BackendError::DiskFull);
            }
            if let Err(err) = self.check_host_disk_headroom(delta) {
                self.core
                    .total_staged_bytes
                    .fetch_sub(delta, Ordering::SeqCst);
                return Err(err);
            }
        } else if old_size > new_size {
            let delta = old_size - new_size;
            self.core
                .total_staged_bytes
                .fetch_sub(delta, Ordering::SeqCst);
        }
        Ok(())
    }

    fn get_or_init_hydrated(
        &self,
        file_id: u64,
        canonical_path: &str,
        base_md: Option<&RemoteMetadata>,
        remote_size: u64,
        skip_hydrate: bool,
        opened_already_counted: bool,
    ) -> BackendResult<(Arc<StagedEntry>, bool)> {
        {
            let map = self
                .core
                .entries
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(existing) = map.get(&file_id).cloned() {
                let mut st = existing.state.lock().unwrap_or_else(|e| e.into_inner());
                if !st.deleted {
                    let newly_counted = if !opened_already_counted {
                        st.open_handles += 1;
                        true
                    } else {
                        false
                    };
                    drop(st);
                    return Ok((existing, newly_counted));
                }
            }
        }

        let hydrate_bytes = if skip_hydrate { 0 } else { remote_size };
        self.adjust_staged_bytes(0, hydrate_bytes)?;

        let tmp_hydrate = self
            .core
            .staging_dir
            .join(format!("hydrate_{file_id}_{}.tmp", now_filetime()));
        {
            let mut f = File::create(&tmp_hydrate).map_err(|e| {
                let _ = self.adjust_staged_bytes(hydrate_bytes, 0);
                BackendError::Io(e.to_string())
            })?;
            if hydrate_bytes > 0 {
                let mut buf = vec![0u8; HYDRATE_BUF_SIZE.min(hydrate_bytes as usize)];
                let mut copied = 0u64;
                while copied < hydrate_bytes {
                    let want = buf.len().min((hydrate_bytes - copied) as usize);
                    match self
                        .core
                        .backend
                        .read_at(canonical_path, copied, &mut buf[..want])
                    {
                        Ok(0) => break,
                        Ok(n) => {
                            if let Err(e) = f.write_all(&buf[..n]) {
                                drop(f);
                                let _ = fs::remove_file(&tmp_hydrate);
                                let _ = self.adjust_staged_bytes(hydrate_bytes, 0);
                                return Err(BackendError::Io(e.to_string()));
                            }
                            copied += n as u64;
                        }
                        Err(e) => {
                            drop(f);
                            let _ = fs::remove_file(&tmp_hydrate);
                            let _ = self.adjust_staged_bytes(hydrate_bytes, 0);
                            return Err(e);
                        }
                    }
                }
                if copied < hydrate_bytes {
                    let _ = self.adjust_staged_bytes(hydrate_bytes, copied);
                }
            }
        }

        let actual_len = fs::metadata(&tmp_hydrate)
            .map(|m| m.len())
            .unwrap_or(hydrate_bytes);

        let mut map = self
            .core
            .entries
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(raced) = map.get(&file_id).cloned() {
            let mut st = raced.state.lock().unwrap_or_else(|e| e.into_inner());
            if !st.deleted {
                let newly_counted = if !opened_already_counted {
                    st.open_handles += 1;
                    true
                } else {
                    false
                };
                drop(st);
                drop(map);
                let _ = fs::remove_file(&tmp_hydrate);
                let _ = self.adjust_staged_bytes(actual_len, 0);
                return Ok((raced, newly_counted));
            }
        }

        let stage_seq = self.core.next_stage_seq.fetch_add(1, Ordering::Relaxed);
        let final_path = self
            .core
            .staging_dir
            .join(format!("stage_{file_id}_{stage_seq}.bin"));
        fs::rename(&tmp_hydrate, &final_path).map_err(|e| {
            let _ = fs::remove_file(&tmp_hydrate);
            let _ = self.adjust_staged_bytes(actual_len, 0);
            BackendError::Io(e.to_string())
        })?;
        write_stage_meta(&final_path, canonical_path);

        let entry = Arc::new(StagedEntry {
            state: Mutex::new(StagedState {
                canonical_path: canonical_path.to_string(),
                local_path: final_path,
                stage_seq,
                size: actual_len,
                last_write_time: now_filetime(),
                open_handles: 1,
                write_handles: 0,
                dirty_generation: 0,
                uploaded_generation: 0,
                exists_on_remote: true,
                base_etag: base_md.and_then(|m| m.etag.clone()),
                base_mtime: base_md.map(|m| m.last_write_time),
                base_size: base_md.map(|m| m.size),
                base_captured: base_md.is_some(),
                uploading: false,
                deleted: false,
                last_upload_error: None,
                write_failed: None,
                failure_notified: false,
                active_upload_path: None,
                active_file: None,
            }),
            upload_cvar: Condvar::new(),
        });
        map.insert(file_id, entry.clone());
        Ok((entry, !opened_already_counted))
    }

    #[allow(clippy::too_many_arguments)]
    fn upload_snapshot_with_guard(
        core: &Arc<StagingCore<B>>,
        file_id: u64,
        remote_path: &str,
        snap_path: &Path,
        snap_size: u64,
        exists_on_remote: bool,
        base_etag: Option<&str>,
        base_mtime: Option<u64>,
        base_size: Option<u64>,
        base_captured: bool,
    ) -> UploadOutcome {
        let lock_token = core
            .lock_token_lookup
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .and_then(|lookup| lookup(remote_path));

        let leaf_name = split_parent_and_leaf(remote_path)
            .map(|(_, leaf)| leaf)
            .unwrap_or(remote_path)
            .to_string();
        let progress_slot = Arc::new(InFlightUploadSlot {
            file_name: leaf_name,
            total_bytes: snap_size,
            uploaded_bytes: AtomicU64::new(0),
        });
        core.in_flight_uploads
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(progress_slot.clone());

        struct InFlightSlotGuard<'a, B: StorageBackend> {
            core: &'a StagingCore<B>,
            slot: Arc<InFlightUploadSlot>,
        }
        impl<B: StorageBackend> Drop for InFlightSlotGuard<'_, B> {
            fn drop(&mut self) {
                self.core
                    .in_flight_uploads
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .retain(|s| !Arc::ptr_eq(s, &self.slot));
            }
        }
        let _slot_guard = InFlightSlotGuard {
            core,
            slot: progress_slot.clone(),
        };

        let high_water = AtomicU64::new(0);
        let on_progress = |sent_so_far: u64| {
            let clamped = sent_so_far.min(snap_size);
            progress_slot
                .uploaded_bytes
                .store(clamped, Ordering::Relaxed);
            let prev = high_water.load(Ordering::Relaxed);
            if clamped > prev && high_water.compare_exchange(prev, clamped, Ordering::Relaxed, Ordering::Relaxed).is_ok() {
                core.uploaded_wire_bytes
                    .fetch_add(clamped - prev, Ordering::Relaxed);
            }
        };

        let check_conflict = core.conflict_protection && exists_on_remote;
        // RFC 7232 §3.1: `If-Match` strictly mandates strong ETag comparison; sending a Weak ETag
        // (`W/"..."`, emitted by Apache `mod_dav` on same-second writes) unconditionally fails
        // with HTTP 412 even on our own unchanged file. Use `If-Match` only for Strong ETags and
        // fall back to weak-normalized preflight `stat` checks for Weak/missing ETags.
        let has_strong_etag = base_etag.is_some_and(is_strong_etag);
        let primary_res = if check_conflict
            && core.backend.supports_conditional_put()
            && has_strong_etag
        {
            core.backend.put_staged_file_with_progress(
                remote_path,
                snap_path,
                snap_size,
                base_etag,
                lock_token.as_deref(),
                &on_progress,
            )
        } else {
            // For backends without server-side `If-Match` (or weak/missing ETag), perform a
            // lightweight pre-upload `stat` check when modifying an existing file so external
            // edits are detected without tripping RFC 7232 weak-ETag 412 false conflicts.
            let mut preflight_conflict: Option<String> = None;
            if check_conflict && base_captured {
                if let Ok(live_md) = core.backend.stat(remote_path) {
                    let etag_changed = match (base_etag, live_md.etag.as_deref()) {
                        (Some(b), Some(l)) => normalize_etag_weak(b) != normalize_etag_weak(l),
                        _ => false,
                    };
                    let mtime_changed = base_mtime.is_some_and(|m| m != live_md.last_write_time);
                    let size_changed = base_size.is_some_and(|s| s != live_md.size);
                    if etag_changed || mtime_changed || size_changed {
                        preflight_conflict = Some(String::from(
                            "remote file changed while being edited",
                        ));
                    }
                }
            }
            if let Some(reason) = preflight_conflict {
                Err(BackendError::Conflict(reason))
            } else {
                core.backend.put_staged_file_with_progress(
                    remote_path,
                    snap_path,
                    snap_size,
                    None,
                    lock_token.as_deref(),
                    &on_progress,
                )
            }
        };

        match primary_res {
            Ok(md) => UploadOutcome::Uploaded(md),
            Err(BackendError::Conflict(reason)) => Self::save_conflict_backup(
                core,
                file_id,
                remote_path,
                snap_path,
                snap_size,
                &reason,
            ),
            Err(BackendError::Locked { owner }) => {
                let reason = match owner {
                    Some(o) => format!("locked by {o}"),
                    None => String::from("locked by another user"),
                };
                Self::save_conflict_backup(
                    core,
                    file_id,
                    remote_path,
                    snap_path,
                    snap_size,
                    &reason,
                )
            }
            Err(err) => UploadOutcome::Failed(err),
        }
    }

    fn save_conflict_backup(
        core: &Arc<StagingCore<B>>,
        file_id: u64,
        remote_path: &str,
        snap_path: &Path,
        snap_size: u64,
        reason: &str,
    ) -> UploadOutcome {
        let backup_path = build_conflict_copy_path(remote_path, &core.conflict_host_tag);
        let backup_hw = AtomicU64::new(0);
        let on_backup_prog = |sent_so_far: u64| {
            let clamped = sent_so_far.min(snap_size);
            let prev = backup_hw.load(Ordering::Relaxed);
            if clamped > prev
                && backup_hw
                    .compare_exchange(prev, clamped, Ordering::Relaxed, Ordering::Relaxed)
                    .is_ok()
            {
                core.uploaded_wire_bytes
                    .fetch_add(clamped - prev, Ordering::Relaxed);
            }
        };
        match core.backend.put_staged_file_with_progress(
            &backup_path,
            snap_path,
            snap_size,
            None,
            None,
            &on_backup_prog,
        ) {
            Ok(backup_md) => {
                core.conflict_backups.fetch_add(1, Ordering::Relaxed);
                core.meta_cache.on_created(&backup_path, backup_md);
                core.meta_cache.invalidate_entry(remote_path);
                core.chunk_cache.invalidate_file(file_id);
                if let Some(hook) = &core.on_upload_conflict {
                    hook(remote_path, &backup_path, reason);
                }
                UploadOutcome::ConflictBackedUp
            }
            Err(backup_err) => UploadOutcome::Failed(BackendError::Io(format!(
                "conflict ({reason}) and failed saving conflict backup '{backup_path}': {backup_err}"
            ))),
        }
    }

    fn worker_loop(
        core: &Arc<StagingCore<B>>,
        rx: &Arc<Mutex<mpsc::Receiver<UploadTask>>>,
    ) {
        loop {
            let task = {
                let guard = rx.lock().unwrap_or_else(|e| e.into_inner());
                guard.recv()
            };
            let Ok(task) = task else {
                break;
            };

            struct CounterGuard<'a, B: StorageBackend>(&'a StagingCore<B>);
            impl<B: StorageBackend> Drop for CounterGuard<'_, B> {
                fn drop(&mut self) {
                    let mut cnt = self
                        .0
                        .active_or_queued_uploads
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    *cnt = cnt.saturating_sub(1);
                    if *cnt == 0 {
                        self.0.idle_cvar.notify_all();
                    }
                }
            }
            let _cnt_guard = CounterGuard(core);

            let entry = task.entry;

            // Stream directly from the staged file with ZERO `fs::copy` overhead!
            // If a concurrent writer mutates this file while the upload is in flight,
            // `ensure_writable_cow` transparently forks a sibling `stage_<id>_v<gen>.bin`.
            let snapshot_info = {
                let mut st = entry.state.lock().unwrap_or_else(|e| e.into_inner());
                if st.deleted
                    || st.write_failed.is_some()
                    || st.dirty_generation <= st.uploaded_generation
                {
                    st.uploading = false;
                    st.active_upload_path = None;
                    entry.upload_cvar.notify_all();
                    None
                } else {
                    st.close_active_file();
                    let direct_path = st.local_path.clone();
                    st.active_upload_path = Some(direct_path.clone());
                    Some((
                        st.dirty_generation,
                        st.canonical_path.clone(),
                        direct_path,
                        st.size,
                        st.exists_on_remote,
                        st.base_etag.clone(),
                        st.base_mtime,
                        st.base_size,
                        st.base_captured,
                    ))
                }
            };

            let Some((
                gen_uploaded,
                remote_path,
                upload_path,
                snap_size,
                exists_remote,
                base_etag,
                base_mtime,
                base_size,
                base_captured,
            )) = snapshot_info
            else {
                continue;
            };

            let outcome = Self::upload_snapshot_with_guard(
                core,
                task.file_id,
                &remote_path,
                &upload_path,
                snap_size,
                exists_remote,
                base_etag.as_deref(),
                base_mtime,
                base_size,
                base_captured,
            );
            // Read small-file bytes (still hot in OS page cache) so immediate post-upload reads
            // hit `ChunkCache` with 0 remote round-trips, AND seed the persistent L2 SSD block
            // cache (Write-Through) directly from `upload_path` with zero extra disk copy.
            let small_wt_bytes: Option<Vec<u8>> = if matches!(outcome, UploadOutcome::Uploaded(_))
                && snap_size > 0
                && snap_size <= core.chunk_cache.effective_write_through_limit() as u64
            {
                fs::read(&upload_path)
                    .ok()
                    .filter(|b| b.len() as u64 == snap_size)
            } else {
                None
            };
            if let UploadOutcome::Uploaded(ref remote_md) = outcome {
                if snap_size > 0
                    && remote_md.size == snap_size
                    && core.chunk_cache.has_healthy_disk_cache()
                {
                    let fp = ContentFingerprint::new(
                        remote_md.size,
                        remote_md.last_write_time,
                        remote_md.etag.as_deref(),
                    );
                    if small_wt_bytes.is_none() {
                        let _ = core.chunk_cache.seed_l2_from_local_file(
                            &remote_path,
                            fp,
                            &upload_path,
                            snap_size,
                        );
                    }
                }
            }

            let mut need_requeue = false;
            let mut evict_clean = false;
            let mut remove_obsolete_upload = false;

            match outcome {
                UploadOutcome::Uploaded(remote_md) => {
                    let new_etag = remote_md.etag.clone();
                    let new_mtime = remote_md.last_write_time;
                    let new_size = remote_md.size;

                    let was_deleted = {
                        let mut st = entry.state.lock().unwrap_or_else(|e| e.into_inner());
                        st.active_upload_path = None;
                        let del = st.deleted;
                        if del || st.local_path != upload_path {
                            remove_obsolete_upload = true;
                        }
                        st.exists_on_remote = true;
                        st.base_etag = new_etag.clone();
                        st.base_mtime = Some(new_mtime);
                        st.base_size = Some(new_size);
                        st.base_captured = true;
                        st.last_upload_error = None;
                        if gen_uploaded > st.uploaded_generation {
                            st.uploaded_generation = gen_uploaded;
                        }

                        if !del {
                            let inv_gen = core.chunk_cache.invalidate_file(task.file_id);
                            if st.dirty_generation == gen_uploaded {
                                if let Some(bytes) = small_wt_bytes {
                                    let arc_bytes = Arc::new(bytes);
                                    if new_size == snap_size {
                                        let fp = ContentFingerprint::new(
                                            new_size,
                                            new_mtime,
                                            new_etag.as_deref(),
                                        );
                                        core.chunk_cache.seed_l2_block(
                                            &remote_path,
                                            fp,
                                            0,
                                            arc_bytes.clone(),
                                        );
                                    }
                                    let _ = core.chunk_cache.put_complete_small_file(
                                        task.file_id,
                                        inv_gen,
                                        arc_bytes,
                                    );
                                }
                            }
                        }

                        if del {
                            st.uploading = false;
                            entry.upload_cvar.notify_all();
                            evict_clean = true;
                        } else if st.dirty_generation > st.uploaded_generation {
                            // A newer write arrived while we were uploading!
                            if st.write_handles == 0 {
                                need_requeue = true;
                            } else {
                                st.uploading = false;
                                entry.upload_cvar.notify_all();
                            }
                        } else if st.open_handles == 0 && st.write_handles == 0 {
                            st.uploading = false;
                            entry.upload_cvar.notify_all();
                            evict_clean = true;
                        } else {
                            st.uploading = false;
                            entry.upload_cvar.notify_all();
                        }
                        del
                    };

                    if !was_deleted {
                        core.completed_uploads.fetch_add(1, Ordering::Relaxed);
                        core.meta_cache.on_updated(&remote_path, remote_md);
                        if let Some(hook) = &core.on_upload_success {
                            hook(&remote_path, snap_size);
                        }
                    }
                }
                UploadOutcome::ConflictBackedUp => {
                    let mut st = entry.state.lock().unwrap_or_else(|e| e.into_inner());
                    st.active_upload_path = None;
                    if st.deleted || st.local_path != upload_path {
                        remove_obsolete_upload = true;
                    }
                    st.last_upload_error = None;
                    if gen_uploaded > st.uploaded_generation {
                        st.uploaded_generation = gen_uploaded;
                    }
                    st.uploading = false;
                    entry.upload_cvar.notify_all();
                    if st.open_handles == 0 && st.write_handles == 0 {
                        evict_clean = true;
                    }
                }
                UploadOutcome::Failed(err) => {
                    let was_deleted = {
                        let mut st = entry.state.lock().unwrap_or_else(|e| e.into_inner());
                        st.active_upload_path = None;
                        if st.deleted || st.local_path != upload_path {
                            remove_obsolete_upload = true;
                        }
                        let del = st.deleted;
                        st.last_upload_error = Some((gen_uploaded, err.clone()));
                        st.uploading = false;
                        entry.upload_cvar.notify_all();
                        del
                    };
                    if !was_deleted {
                        core.failed_uploads.fetch_add(1, Ordering::Relaxed);
                        if let Some(hook) = &core.on_upload_error {
                            hook(&remote_path, &err);
                        }
                    }
                }
            }

            if remove_obsolete_upload {
                remove_stage_files(&upload_path);
            }

            if need_requeue {
                let mut cnt = core
                    .active_or_queued_uploads
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                *cnt += 1;
                drop(cnt);
                let requeued = core
                    .upload_tx
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .as_ref()
                    .is_some_and(|tx| {
                        tx.send(UploadTask {
                            file_id: task.file_id,
                            entry: Arc::clone(&entry),
                        })
                        .is_ok()
                    });
                if !requeued {
                    {
                        let mut st = entry.state.lock().unwrap_or_else(|e| e.into_inner());
                        st.uploading = false;
                        entry.upload_cvar.notify_all();
                    }
                    let mut cnt2 = core
                        .active_or_queued_uploads
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    *cnt2 = cnt2.saturating_sub(1);
                }
            } else {
                if evict_clean {
                    // Re-verify under map + entry locks before deleting the staged file so a concurrent
                    // `open` or `write` cannot race with cleanup.
                    let mut map = core.entries.lock().unwrap_or_else(|e| e.into_inner());
                    let mut st = entry.state.lock().unwrap_or_else(|e| e.into_inner());
                    if (st.deleted
                        || (st.open_handles == 0
                            && st.write_handles == 0
                            && st.dirty_generation == st.uploaded_generation))
                        && !st.uploading
                    {
                        st.close_active_file();
                        let sz = st.size;
                        st.size = 0;
                        core.total_staged_bytes.fetch_sub(sz, Ordering::SeqCst);
                        remove_stage_files(&st.local_path);
                        drop(st);
                        if map
                            .get(&task.file_id)
                            .is_some_and(|cur| Arc::ptr_eq(cur, &entry))
                        {
                            map.remove(&task.file_id);
                        }
                    }
                }
                let fin_hook = core
                    .on_upload_finished
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone();
                if let Some(cb) = fin_hook {
                    cb(&remote_path);
                }
            }
        }
    }
}

impl<B: StorageBackend> Drop for StagingManager<B> {
    fn drop(&mut self) {
        // Wait up to 5 seconds for pending uploads to finish cleanly on shutdown
        let _ = self.flush_all(Duration::from_secs(5));
        // Close sender so worker threads exit immediately
        let _ = self
            .core
            .upload_tx
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        for w in self.workers.drain(..) {
            let _ = w.join();
        }
        // Release every cached OS file handle before cleaning up `active/`.
        // Delete cleanly-uploaded, deleted, or write-failed files; preserve any genuinely
        // un-uploaded dirty files (e.g. network down during shutdown) by quarantining them
        // into `staging_root/recovered-<timestamp>/` so user edits are never silently lost.
        {
            let mut map = self
                .core
                .entries
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            for entry in map.values() {
                let mut st = entry.state.lock().unwrap_or_else(|e| e.into_inner());
                st.close_active_file();
                let still_dirty_unuploaded = !st.deleted
                    && st.write_failed.is_none()
                    && st.dirty_generation > st.uploaded_generation
                    && st.size > 0;
                if !still_dirty_unuploaded {
                    remove_stage_files(&st.local_path);
                }
            }
            map.clear();
        }
        if let Some((rec_dir, cnt)) =
            quarantine_active_leftovers(&self.core.staging_root, &self.core.staging_dir)
        {
            if let Some(ref hook) = self.core.on_crash_recovery {
                hook(&rec_dir, cnt);
            }
        }
        let _ = fs::remove_dir_all(&self.core.staging_dir);
        // Remove outer `staging_root` ONLY if empty so `recovered-*` folders remain intact!
        let _ = fs::remove_dir(&self.core.staging_root);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::{InstrumentedBackend, LocalBackend, WriteStrategy};
    use crate::chunk_cache::{ChunkCache, ChunkCacheConfig};
    use crate::concurrency::IoSemaphore;
    use crate::metadata_cache::{MetadataCache, MetadataCacheConfig};

    #[test]
    fn staged_upload_read_after_write_and_clean_shutdown() {
        let tmp = std::env::temp_dir().join(format!(
            "velomount_stage_unit_{}",
            winfsp_dl::now_filetime()
        ));
        let _ = fs::remove_dir_all(&tmp);
        let remote_root = tmp.join("remote");
        let stage_root = tmp.join("stage");
        fs::create_dir_all(&remote_root).unwrap();

        let backend = Arc::new(InstrumentedBackend::new(
            LocalBackend::new(&remote_root, WriteStrategy::StageAndUpload).unwrap(),
            Duration::ZERO,
            Duration::from_millis(80),
        ));
        let meta = Arc::new(MetadataCache::new(MetadataCacheConfig::default()));
        let sem = Arc::new(IoSemaphore::new(4));
        let chunks = Arc::new(ChunkCache::new(backend.clone(), sem, ChunkCacheConfig::default()));

        let mgr = StagingManager::new(
            backend,
            meta,
            chunks,
            StagingConfig {
                staging_dir: Some(stage_root.clone()),
                upload_workers: 2,
                max_staging_bytes: 16 * 1024 * 1024,
                on_upload_error: None,
                ..StagingConfig::default()
            },
        )
        .unwrap();

        let base_md = RemoteMetadata {
            kind: EntryKind::File,
            size: 0,
            read_only: false,
            creation_time: 0,
            last_access_time: 0,
            last_write_time: 0,
            etag: None,
        };
        mgr.create_new_staged(10, "/report.txt").unwrap();
        mgr.write_at(10, "/report.txt", &base_md, 0, false, false, b"hello-staged", true)
            .unwrap();
        mgr.on_handle_closed(10);

        // Immediately readable from pinned staging before 80ms upload finishes
        let mut buf = [0u8; 32];
        let n = mgr.read_at(10, 0, &mut buf).unwrap().unwrap();
        assert_eq!(&buf[..n], b"hello-staged");

        assert!(mgr.flush_all(Duration::from_secs(3)));
        assert_eq!(
            fs::read_to_string(remote_root.join("report.txt")).unwrap(),
            "hello-staged"
        );

        // Verify Drop joins workers and deletes staging_dir without hanging!
        drop(mgr);
        assert!(!stage_root.exists());
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn invokes_upload_error_hook_when_background_upload_fails() {
        struct FailingUploadBackend;
        impl StorageBackend for FailingUploadBackend {
            fn write_strategy(&self) -> WriteStrategy {
                WriteStrategy::StageAndUpload
            }
            fn stat(&self, _rel_path: &str) -> BackendResult<crate::backend::RemoteMetadata> {
                Err(BackendError::NotFound)
            }
            fn list_dir(&self, _rel_path: &str) -> BackendResult<Vec<crate::backend::RemoteEntry>> {
                Ok(Vec::new())
            }
            fn read_at(&self, _rel_path: &str, _offset: u64, _buf: &mut [u8]) -> BackendResult<usize> {
                Ok(0)
            }
            fn create_dir(&self, _rel_path: &str) -> BackendResult<crate::backend::RemoteMetadata> {
                Err(BackendError::Unsupported)
            }
            fn remove_file(&self, _rel_path: &str) -> BackendResult<()> {
                Ok(())
            }
            fn remove_dir(&self, _rel_path: &str) -> BackendResult<()> {
                Ok(())
            }
            fn is_dir_empty_for_delete(&self, _rel_path: &str) -> BackendResult<bool> {
                Ok(true)
            }
            fn rename(&self, _src: &str, _dst: &str, _overwrite: bool) -> BackendResult<()> {
                Err(BackendError::Unsupported)
            }
            fn put_staged_file(
                &self,
                _rel_path: &str,
                _staged_path: &Path,
                _expected_size: u64,
            ) -> BackendResult<crate::backend::RemoteMetadata> {
                Err(BackendError::PermissionDenied)
            }
        }

        let captured: Arc<Mutex<Vec<(String, BackendError)>>> = Arc::new(Mutex::new(Vec::new()));
        let cap_cb = captured.clone();

        let backend = Arc::new(FailingUploadBackend);
        let meta = Arc::new(MetadataCache::new(MetadataCacheConfig::default()));
        let sem = Arc::new(IoSemaphore::new(2));
        let chunks = Arc::new(ChunkCache::new(backend.clone(), sem, ChunkCacheConfig::default()));

        let mgr = StagingManager::new(
            backend,
            meta,
            chunks,
            StagingConfig {
                staging_dir: None,
                upload_workers: 1,
                max_staging_bytes: 8 * 1024 * 1024,
                on_upload_error: Some(Arc::new(move |path, err| {
                    cap_cb.lock().unwrap().push((path.to_string(), err.clone()));
                })),
                ..StagingConfig::default()
            },
        )
        .unwrap();

        let base_md = RemoteMetadata {
            kind: EntryKind::File,
            size: 0,
            read_only: false,
            creation_time: 0,
            last_access_time: 0,
            last_write_time: 0,
            etag: None,
        };
        mgr.create_new_staged(42, "/failed_upload.bin").unwrap();
        mgr.write_at(42, "/failed_upload.bin", &base_md, 0, false, false, b"data", true)
            .unwrap();
        mgr.on_handle_closed(42);
        assert!(mgr.flush_all(Duration::from_secs(3)));

        assert_eq!(mgr.upload_stats(), (0, 1));
        let errs = captured.lock().unwrap();
        assert_eq!(errs.len(), 1);
        assert_eq!(errs[0].0, "/failed_upload.bin");
        assert_eq!(errs[0].1, BackendError::PermissionDenied);
    }

    #[test]
    fn reusable_staging_handle_supports_multi_write_overwrite_sync_discard_and_drop() {
        let tmp = std::env::temp_dir().join(format!(
            "velomount_stage_handle_reuse_{}",
            winfsp_dl::now_filetime()
        ));
        let _ = fs::remove_dir_all(&tmp);
        let remote_root = tmp.join("remote");
        let stage_root = tmp.join("stage");
        fs::create_dir_all(&remote_root).unwrap();

        let backend = Arc::new(LocalBackend::new(&remote_root, WriteStrategy::StageAndUpload).unwrap());
        let meta = Arc::new(MetadataCache::new(MetadataCacheConfig::default()));
        let sem = Arc::new(IoSemaphore::new(4));
        let chunks = Arc::new(ChunkCache::new(backend.clone(), sem, ChunkCacheConfig::default()));

        let mgr = StagingManager::new(
            backend,
            meta,
            chunks,
            StagingConfig {
                staging_dir: Some(stage_root.clone()),
                upload_workers: 2,
                max_staging_bytes: 32 * 1024 * 1024,
                ..StagingConfig::default()
            },
        )
        .unwrap();

        let empty_md = RemoteMetadata {
            kind: EntryKind::File,
            size: 0,
            read_only: false,
            creation_time: 0,
            last_access_time: 0,
            last_write_time: 0,
            etag: None,
        };

        // 1. Create + 64 consecutive 64 KiB writes reusing the same OS File handle
        mgr.create_new_staged(100, "/multi.bin").unwrap();
        let block = vec![0x5Au8; 64 * 1024];
        for i in 0..64u64 {
            mgr.write_at(100, "/multi.bin", &empty_md, i * 64 * 1024, false, false, &block, true)
                .unwrap();
        }
        // Verify read_at works directly against the open reusable handle
        let mut rbuf = vec![0u8; 4096];
        let n = mgr.read_at(100, 32 * 64 * 1024, &mut rbuf).unwrap().unwrap();
        assert_eq!(n, 4096);
        assert!(rbuf.iter().all(|&b| b == 0x5A));

        // 2. Overwrite while handle is open must truncate cleanly without Windows sharing violation
        mgr.overwrite_staged(100, "/multi.bin", Some(&empty_md), true)
            .unwrap();
        mgr.write_at(100, "/multi.bin", &empty_md, 0, false, false, b"overwritten-v2", true)
            .unwrap();

        // 3. sync_file_now while handle is still open must close handle cleanly before snapshot copy
        mgr.sync_file_now(100).unwrap();
        assert_eq!(
            fs::read_to_string(remote_root.join("multi.bin")).unwrap(),
            "overwritten-v2"
        );

        // 4. Subsequent write lazily reopens handle, and discard closes + removes local file cleanly
        mgr.write_at(100, "/multi.bin", &empty_md, 0, false, false, b"after-sync", true)
            .unwrap();
        assert!(mgr.discard(100));

        // 5. Open another staged file and leave it open across Drop -> staging_dir must still be deleted!
        mgr.create_new_staged(200, "/abrupt.bin").unwrap();
        mgr.write_at(200, "/abrupt.bin", &empty_md, 0, false, false, b"pending", true)
            .unwrap();
        drop(mgr);
        assert!(
            !stage_root.exists(),
            "Drop must release all cached staging File handles before remove_dir_all"
        );
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn sync_file_now_coalesces_with_in_flight_background_upload_without_duplicate_put() {
        struct SlowCountingBackend {
            in_flight: AtomicUsize,
            max_concurrent: AtomicUsize,
            upload_calls: AtomicUsize,
            fail_next: Mutex<Option<BackendError>>,
        }
        impl StorageBackend for SlowCountingBackend {
            fn write_strategy(&self) -> WriteStrategy {
                WriteStrategy::StageAndUpload
            }
            fn stat(&self, _rel_path: &str) -> BackendResult<RemoteMetadata> {
                Err(BackendError::NotFound)
            }
            fn list_dir(&self, _rel_path: &str) -> BackendResult<Vec<crate::backend::RemoteEntry>> {
                Ok(Vec::new())
            }
            fn read_at(&self, _rel_path: &str, _offset: u64, _buf: &mut [u8]) -> BackendResult<usize> {
                Ok(0)
            }
            fn create_dir(&self, _rel_path: &str) -> BackendResult<RemoteMetadata> {
                Err(BackendError::Unsupported)
            }
            fn remove_file(&self, _rel_path: &str) -> BackendResult<()> {
                Ok(())
            }
            fn remove_dir(&self, _rel_path: &str) -> BackendResult<()> {
                Ok(())
            }
            fn is_dir_empty_for_delete(&self, _rel_path: &str) -> BackendResult<bool> {
                Ok(true)
            }
            fn rename(&self, _src: &str, _dst: &str, _overwrite: bool) -> BackendResult<()> {
                Ok(())
            }
            fn put_staged_file(
                &self,
                _rel_path: &str,
                _staged_path: &Path,
                expected_size: u64,
            ) -> BackendResult<RemoteMetadata> {
                let cur = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                self.max_concurrent.fetch_max(cur, Ordering::SeqCst);
                self.upload_calls.fetch_add(1, Ordering::SeqCst);
                std::thread::sleep(Duration::from_millis(120));
                self.in_flight.fetch_sub(1, Ordering::SeqCst);
                if let Some(err) = self.fail_next.lock().unwrap().take() {
                    return Err(err);
                }
                Ok(RemoteMetadata {
                    kind: EntryKind::File,
                    size: expected_size,
                    read_only: false,
                    creation_time: 100,
                    last_access_time: 100,
                    last_write_time: 100,
                    etag: Some(String::from("\"etag-v1\"")),
                })
            }
        }

        let captured_errs: Arc<Mutex<Vec<(String, BackendError)>>> =
            Arc::new(Mutex::new(Vec::new()));
        let err_cb = captured_errs.clone();

        let backend = Arc::new(SlowCountingBackend {
            in_flight: AtomicUsize::new(0),
            max_concurrent: AtomicUsize::new(0),
            upload_calls: AtomicUsize::new(0),
            fail_next: Mutex::new(None),
        });
        let meta = Arc::new(MetadataCache::new(MetadataCacheConfig::default()));
        let sem = Arc::new(IoSemaphore::new(2));
        let chunks = Arc::new(ChunkCache::new(backend.clone(), sem, ChunkCacheConfig::default()));
        let mgr = StagingManager::new(
            backend.clone(),
            meta,
            chunks,
            StagingConfig {
                staging_dir: None,
                upload_workers: 2,
                max_staging_bytes: 16 * 1024 * 1024,
                on_upload_error: Some(Arc::new(move |path, err| {
                    err_cb.lock().unwrap().push((path.to_string(), err.clone()));
                })),
                ..StagingConfig::default()
            },
        )
        .unwrap();

        let base_md = RemoteMetadata {
            kind: EntryKind::File,
            size: 0,
            read_only: false,
            creation_time: 0,
            last_access_time: 0,
            last_write_time: 0,
            etag: None,
        };

        // 1. Atomic write-close-rename pattern: close kicks off background upload, then rename calls
        //    `sync_file_now` immediately. Must wait & coalesce onto the single in-flight upload.
        mgr.create_new_staged(501, "/atomic.tmp").unwrap();
        mgr.write_at(501, "/atomic.tmp", &base_md, 0, false, false, b"payload-32m-sim", true)
            .unwrap();
        // Simulate rename opening a handle while writer closes
        assert!(mgr.on_open_if_staged(501));
        mgr.on_handle_closed_ex(501, true, true);
        // Immediately sync (as `VeloVfs::rename` does) while background upload is still running
        mgr.sync_file_now(501).unwrap();
        assert_eq!(
            backend.upload_calls.load(Ordering::SeqCst),
            1,
            "sync_file_now must coalesce with in-flight background upload instead of double-uploading"
        );
        assert_eq!(
            backend.max_concurrent.load(Ordering::SeqCst),
            1,
            "never issue two concurrent uploads for the same staged file"
        );
        mgr.on_handle_closed_ex(501, true, false);
        assert!(mgr.flush_all(Duration::from_secs(3)));

        // 2. If a file is discarded while its background upload is failing with NotFound,
        //    `on_upload_error` must NOT fire a spurious error notification.
        *backend.fail_next.lock().unwrap() = Some(BackendError::NotFound);
        mgr.create_new_staged(502, "/deleted_mid_upload.tmp").unwrap();
        mgr.write_at(502, "/deleted_mid_upload.tmp", &base_md, 0, false, false, b"temp", true)
            .unwrap();
        mgr.on_handle_closed(502);
        std::thread::sleep(Duration::from_millis(20));
        let _ = mgr.discard(502);
        assert!(mgr.flush_all(Duration::from_secs(3)));
        assert!(
            captured_errs.lock().unwrap().is_empty(),
            "discarded file must not emit spurious background upload error notifications"
        );
    }

    #[test]
    fn post_upload_large_file_write_through_seeds_l2_ssd_for_zero_remote_reread() {
        use crate::backend::{InstrumentedBackend, LocalBackend, WriteStrategy};
        use crate::chunk_cache::{ChunkCacheConfig, SeqReadTracker};
        use crate::concurrency::IoSemaphore;
        use crate::disk_cache::{DiskBlockCache, DiskCacheConfig, DiskCachePreset};
        use crate::metadata_cache::MetadataCacheConfig;

        let tmp = std::env::temp_dir().join(format!(
            "velomount_stage_l2_wt_{}",
            winfsp_dl::now_filetime()
        ));
        let remote_root = tmp.join("remote");
        let cache_dir = tmp.join("l2_cache");
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&remote_root).unwrap();

        let chunk_sz = 256 * 1024;
        // 1.5 MiB file (> 1 MiB small-file L1 WT cap, spans 6 full chunks!)
        let file_len = 6 * chunk_sz;
        let payload: Vec<u8> = (0..file_len)
            .map(|i: usize| ((i.wrapping_mul(37) + 13) & 0xFF) as u8)
            .collect();

        let l2 = DiskBlockCache::open_resilient(DiskCacheConfig {
            cache_dir: cache_dir.clone(),
            max_bytes: 32 * 1024 * 1024,
            full_block_size: chunk_sz,
            sub_block_size: 64 * 1024,
            sub_zone_percent: 20,
            preset: DiskCachePreset::Performance,
            min_free_space_ratio: 0.0,
            min_free_space_bytes: 0,
            slab_max_bytes: 8 * 1024 * 1024,
            ..DiskCacheConfig::default()
        })
        .unwrap();

        let local = LocalBackend::new(&remote_root, WriteStrategy::StageAndUpload).unwrap();
        let backend = Arc::new(InstrumentedBackend::new(local, Duration::ZERO, Duration::ZERO));
        let sem = Arc::new(IoSemaphore::new(4));
        let meta = Arc::new(MetadataCache::new(MetadataCacheConfig::default()));
        let cc = Arc::new(ChunkCache::new(
            backend.clone(),
            sem.clone(),
            ChunkCacheConfig {
                chunk_size: chunk_sz,
                sub_chunk_size: 64 * 1024,
                max_write_through_bytes: 512 * 1024, // strictly smaller than file_len!
                max_cache_bytes: 2 * chunk_sz,
                read_ahead_chunks: 0,
                prefetch_workers: 0,
                disk_cache: Some(l2.clone()),
                disk_cache_namespace: String::from("stage-prof"),
                ..ChunkCacheConfig::default()
            },
        ));
        let mgr = StagingManager::new(
            backend.clone(),
            meta.clone(),
            cc.clone(),
            StagingConfig {
                staging_dir: Some(tmp.join("stage")),
                upload_workers: 1,
                max_staging_bytes: 32 * 1024 * 1024,
                conflict_protection: false,
                ..StagingConfig::default()
            },
        )
        .unwrap();

        let base_md = RemoteMetadata {
            kind: EntryKind::File,
            size: 0,
            read_only: false,
            creation_time: 0,
            last_access_time: 0,
            last_write_time: 0,
            etag: None,
        };
        mgr.create_new_staged(701, "/render.mov").unwrap();
        mgr.write_at(701, "/render.mov", &base_md, 0, false, false, &payload, true)
            .unwrap();
        mgr.on_handle_closed(701);
        assert!(mgr.flush_all(Duration::from_secs(5)));
        l2.flush_blocking();

        let remote_md = backend.stat("/render.mov").unwrap();
        assert_eq!(remote_md.size, file_len as u64);

        // Now open a BRAND-NEW cold L1 ChunkCache pointing to the same L2 SSD cache and read
        // back the entire 1.5 MiB uploaded file -> MUST hit L2 SSD with ZERO remote reads!
        backend.read_calls.store(0, Ordering::SeqCst);
        let cold_cc = ChunkCache::new(
            backend.clone(),
            sem,
            ChunkCacheConfig {
                chunk_size: chunk_sz,
                sub_chunk_size: 64 * 1024,
                max_cache_bytes: 2 * chunk_sz,
                read_ahead_chunks: 0,
                prefetch_workers: 0,
                disk_cache: Some(l2.clone()),
                disk_cache_namespace: String::from("stage-prof"),
                ..ChunkCacheConfig::default()
            },
        );
        let fp = ContentFingerprint::new(
            remote_md.size,
            remote_md.last_write_time,
            remote_md.etag.as_deref(),
        );
        let tracker = SeqReadTracker::new();
        let mut got = Vec::with_capacity(file_len);
        let mut pos = 0usize;
        while pos < file_len {
            let mut buf = vec![0u8; chunk_sz];
            let n = cold_cc
                .read_at_fingerprinted(
                    888,
                    "/render.mov",
                    remote_md.size,
                    Some(fp),
                    pos as u64,
                    &mut buf,
                    &tracker,
                )
                .unwrap();
            assert!(n > 0);
            got.extend_from_slice(&buf[..n]);
            pos += n;
        }
        assert_eq!(got, payload);
        assert_eq!(
            backend.read_calls.load(Ordering::SeqCst),
            0,
            "reading freshly uploaded multi-chunk file must hit L2 Write-Through with 0 remote reads"
        );
        assert_eq!(cold_cc.l2_hit_count(), 6);

        drop(cold_cc);
        drop(mgr);
        drop(cc);
        l2.shutdown();
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn staging_disk_full_aborts_truncated_upload_and_reclaims_quota() {
        let tmp = std::env::temp_dir().join(format!(
            "velomount_stage_diskfull_guard_{}",
            winfsp_dl::now_filetime()
        ));
        let _ = fs::remove_dir_all(&tmp);
        let remote_root = tmp.join("remote");
        let stage_root = tmp.join("stage");
        fs::create_dir_all(&remote_root).unwrap();

        let backend = Arc::new(InstrumentedBackend::new(
            LocalBackend::new(&remote_root, WriteStrategy::StageAndUpload).unwrap(),
            Duration::ZERO,
            Duration::ZERO,
        ));
        let meta = Arc::new(MetadataCache::new(MetadataCacheConfig::default()));
        let sem = Arc::new(IoSemaphore::new(4));
        let cc = Arc::new(ChunkCache::new(
            backend.clone(),
            sem,
            ChunkCacheConfig::default(),
        ));

        let err_events = Arc::new(Mutex::new(Vec::<(String, BackendError)>::new()));
        let err_clone = err_events.clone();

        // Minimum enforced ceiling is 1 MiB (`max_staging_bytes.max(1024 * 1024)`).
        let mgr = StagingManager::new(
            backend.clone(),
            meta,
            cc,
            StagingConfig {
                staging_dir: Some(stage_root),
                upload_workers: 1,
                max_staging_bytes: 1024 * 1024,
                on_upload_error: Some(Arc::new(move |p, e| {
                    err_clone
                        .lock()
                        .unwrap()
                        .push((p.to_string(), e.clone()));
                })),
                ..StagingConfig::default()
            },
        )
        .unwrap();

        let base_md = RemoteMetadata {
            kind: EntryKind::File,
            size: 0,
            read_only: false,
            creation_time: 0,
            last_access_time: 0,
            last_write_time: 0,
            etag: None,
        };
        let chunk_700k = vec![0xABu8; 700 * 1024];

        // 1. Write 700 KiB -> succeeds; write another 700 KiB (1.4 MiB > 1 MiB ceiling) -> DiskFull!
        mgr.create_new_staged(901, "/giant.mkv").unwrap();
        mgr.write_at(901, "/giant.mkv", &base_md, 0, false, false, &chunk_700k, true)
            .unwrap();
        let err = mgr
            .write_at(
                901,
                "/giant.mkv",
                &base_md,
                700 * 1024,
                false,
                false,
                &chunk_700k,
                true,
            )
            .unwrap_err();
        assert_eq!(err, BackendError::DiskFull);

        // 2. App closes handle without deleting -> MUST NOT upload truncated 700 KiB file!
        mgr.on_handle_closed(901);
        assert!(mgr.flush_all(Duration::from_secs(3)));
        assert_eq!(
            backend.upload_calls.load(Ordering::SeqCst),
            0,
            "truncated staged file after DiskFull must NEVER be uploaded"
        );
        assert_eq!(
            backend.stat("/giant.mkv"),
            Err(BackendError::NotFound),
            "remote must not receive truncated partial file"
        );
        assert_eq!(
            mgr.core.total_staged_bytes.load(Ordering::SeqCst),
            0,
            "aborted staged bytes must be reclaimed immediately"
        );
        let logged = err_events.lock().unwrap();
        assert_eq!(logged.len(), 1);
        assert_eq!(logged[0].0, "/giant.mkv");
        assert_eq!(logged[0].1, BackendError::DiskFull);

        drop(logged);
        drop(mgr);
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn staging_quarantines_crashed_leftovers_and_preserves_recovery_across_clean_drop() {
        let tmp = std::env::temp_dir().join(format!(
            "velomount_stage_crash_quarantine_{}",
            now_filetime()
        ));
        let _ = fs::remove_dir_all(&tmp);
        let remote_root = tmp.join("remote");
        let stage_root = tmp.join("stage");
        let active_dir = stage_root.join("active");
        fs::create_dir_all(&remote_root).unwrap();
        fs::create_dir_all(&active_dir).unwrap();

        // Simulate a prior process crash leaving a dirty staged file + sidecar + stale snapshot
        fs::write(active_dir.join("stage_7.bin"), b"unsaved-important-report").unwrap();
        fs::write(active_dir.join("stage_7.meta"), "/Finance/Q4_Report.xlsx").unwrap();
        fs::write(active_dir.join("stage_8.bin"), b"").unwrap(); // 0-byte placeholder -> ignored
        fs::write(active_dir.join("upload_7_gen1.tmp"), b"stale-snapshot").unwrap();

        let rescued_events: Arc<Mutex<Vec<(PathBuf, usize)>>> = Arc::new(Mutex::new(Vec::new()));
        let rescued_clone = rescued_events.clone();

        let backend = Arc::new(
            LocalBackend::new(&remote_root, WriteStrategy::StageAndUpload).unwrap(),
        );
        let meta = Arc::new(MetadataCache::new(MetadataCacheConfig::default()));
        let sem = Arc::new(IoSemaphore::new(4));
        let chunks = Arc::new(ChunkCache::new(
            backend.clone(),
            sem,
            ChunkCacheConfig::default(),
        ));

        let mgr = StagingManager::new(
            backend,
            meta,
            chunks,
            StagingConfig {
                staging_dir: Some(stage_root.clone()),
                upload_workers: 1,
                on_crash_recovery: Some(Arc::new(move |dir, cnt| {
                    rescued_clone
                        .lock()
                        .unwrap()
                        .push((dir.to_path_buf(), cnt));
                })),
                ..StagingConfig::default()
            },
        )
        .unwrap();

        let events = rescued_events.lock().unwrap().clone();
        assert_eq!(events.len(), 1, "crash recovery hook must fire once");
        let (rec_dir, cnt) = &events[0];
        assert_eq!(*cnt, 1, "only non-empty leftover stage file must be rescued");
        assert_eq!(
            fs::read(rec_dir.join("Q4_Report.xlsx")).unwrap(),
            b"unsaved-important-report"
        );
        let manifest = fs::read_to_string(rec_dir.join("RECOVERY_INFO.txt")).unwrap();
        assert!(manifest.contains("/Finance/Q4_Report.xlsx"));
        assert!(!active_dir.join("stage_7.bin").exists());
        assert!(!active_dir.join("upload_7_gen1.tmp").exists());

        // Normal clean unmount/Drop must remove `active/` while preserving `recovered-*`!
        drop(mgr);
        assert!(!active_dir.exists(), "active/ must be removed on clean Drop");
        assert!(
            rec_dir.join("Q4_Report.xlsx").exists(),
            "rescued crash file must survive clean Drop untouched"
        );

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn staging_drop_quarantines_failed_unuploaded_files_instead_of_deleting() {
        struct AlwaysFailUploadBackend;
        impl StorageBackend for AlwaysFailUploadBackend {
            fn write_strategy(&self) -> WriteStrategy {
                WriteStrategy::StageAndUpload
            }
            fn stat(&self, _rel_path: &str) -> BackendResult<RemoteMetadata> {
                Err(BackendError::NotFound)
            }
            fn list_dir(&self, _rel_path: &str) -> BackendResult<Vec<crate::backend::RemoteEntry>> {
                Ok(Vec::new())
            }
            fn read_at(&self, _rel_path: &str, _offset: u64, _buf: &mut [u8]) -> BackendResult<usize> {
                Ok(0)
            }
            fn create_dir(&self, _rel_path: &str) -> BackendResult<RemoteMetadata> {
                Err(BackendError::Unsupported)
            }
            fn remove_file(&self, _rel_path: &str) -> BackendResult<()> {
                Ok(())
            }
            fn remove_dir(&self, _rel_path: &str) -> BackendResult<()> {
                Ok(())
            }
            fn is_dir_empty_for_delete(&self, _rel_path: &str) -> BackendResult<bool> {
                Ok(true)
            }
            fn rename(&self, _s: &str, _d: &str, _o: bool) -> BackendResult<()> {
                Ok(())
            }
            fn put_staged_file(
                &self,
                _rel_path: &str,
                _local_path: &Path,
                _size: u64,
            ) -> BackendResult<RemoteMetadata> {
                Err(BackendError::Timeout)
            }
        }

        let tmp = std::env::temp_dir().join(format!(
            "velomount_stage_drop_rescue_{}",
            now_filetime()
        ));
        let _ = fs::remove_dir_all(&tmp);
        let stage_root = tmp.join("stage");
        let rescued: Arc<Mutex<Vec<(PathBuf, usize)>>> = Arc::new(Mutex::new(Vec::new()));
        let rescued_c = rescued.clone();

        let backend = Arc::new(AlwaysFailUploadBackend);
        let meta = Arc::new(MetadataCache::new(MetadataCacheConfig::default()));
        let sem = Arc::new(IoSemaphore::new(2));
        let chunks = Arc::new(ChunkCache::new(
            backend.clone(),
            sem,
            ChunkCacheConfig::default(),
        ));

        let mgr = StagingManager::new(
            backend,
            meta,
            chunks,
            StagingConfig {
                staging_dir: Some(stage_root.clone()),
                upload_workers: 1,
                on_crash_recovery: Some(Arc::new(move |dir, cnt| {
                    rescued_c.lock().unwrap().push((dir.to_path_buf(), cnt));
                })),
                ..StagingConfig::default()
            },
        )
        .unwrap();

        let empty_md = RemoteMetadata {
            kind: EntryKind::File,
            size: 0,
            read_only: false,
            creation_time: 0,
            last_access_time: 0,
            last_write_time: 0,
            etag: None,
        };
        mgr.create_new_staged(42, "/Docs/offline_draft.txt").unwrap();
        mgr.write_at(42, "/Docs/offline_draft.txt", &empty_md, 0, false, false, b"offline-work", true)
            .unwrap();
        mgr.on_handle_closed(42);
        let _ = mgr.flush_all(Duration::from_secs(2));
        drop(mgr);

        let events = rescued.lock().unwrap();
        assert_eq!(events.len(), 1, "Drop must rescue un-uploaded dirty file when upload failed");
        let (rec_dir, cnt) = &events[0];
        assert_eq!(*cnt, 1);
        assert_eq!(
            fs::read(rec_dir.join("offline_draft.txt")).unwrap(),
            b"offline-work"
        );

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn staging_zero_copy_streams_without_tmp_copy_and_uses_cow_on_concurrent_write() {
        use std::sync::Barrier;

        type UploadedRecords = Arc<Mutex<Vec<(String, Vec<u8>)>>>;
        struct CowVerifyingBackend {
            gate_start: Arc<Barrier>,
            gate_finish: Arc<Barrier>,
            uploads: UploadedRecords,
            saw_tmp_copy: Arc<AtomicUsize>,
            call_count: AtomicUsize,
        }
        impl StorageBackend for CowVerifyingBackend {
            fn write_strategy(&self) -> WriteStrategy {
                WriteStrategy::StageAndUpload
            }
            fn stat(&self, _rel_path: &str) -> BackendResult<RemoteMetadata> {
                Err(BackendError::NotFound)
            }
            fn list_dir(&self, _rel_path: &str) -> BackendResult<Vec<crate::backend::RemoteEntry>> {
                Ok(Vec::new())
            }
            fn read_at(&self, _rel_path: &str, _offset: u64, _buf: &mut [u8]) -> BackendResult<usize> {
                Ok(0)
            }
            fn create_dir(&self, _rel_path: &str) -> BackendResult<RemoteMetadata> {
                Err(BackendError::Unsupported)
            }
            fn remove_file(&self, _rel_path: &str) -> BackendResult<()> {
                Ok(())
            }
            fn remove_dir(&self, _rel_path: &str) -> BackendResult<()> {
                Ok(())
            }
            fn is_dir_empty_for_delete(&self, _rel_path: &str) -> BackendResult<bool> {
                Ok(true)
            }
            fn rename(&self, _s: &str, _d: &str, _o: bool) -> BackendResult<()> {
                Ok(())
            }
            fn put_staged_file(
                &self,
                rel_path: &str,
                local_path: &Path,
                size: u64,
            ) -> BackendResult<RemoteMetadata> {
                let n = self.call_count.fetch_add(1, Ordering::SeqCst);
                let fname = local_path
                    .file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_default();
                if fname.ends_with(".tmp") {
                    self.saw_tmp_copy.fetch_add(1, Ordering::SeqCst);
                }
                if n == 0 {
                    // Pause upload #1 so main thread writes v2 concurrently while upload #1 is in flight!
                    self.gate_start.wait();
                    self.gate_finish.wait();
                }
                let bytes = fs::read(local_path).map_err(|e| BackendError::Io(e.to_string()))?;
                self.uploads
                    .lock()
                    .unwrap()
                    .push((rel_path.to_string(), bytes));
                let now = now_filetime();
                Ok(RemoteMetadata {
                    kind: EntryKind::File,
                    size,
                    read_only: false,
                    creation_time: now,
                    last_access_time: now,
                    last_write_time: now,
                    etag: Some(format!("\"v{}\"", n + 1)),
                })
            }
        }

        let tmp = std::env::temp_dir().join(format!(
            "velomount_stage_zero_copy_cow_{}",
            now_filetime()
        ));
        let _ = fs::remove_dir_all(&tmp);
        let stage_root = tmp.join("stage");

        let gate_start = Arc::new(Barrier::new(2));
        let gate_finish = Arc::new(Barrier::new(2));
        let uploads = Arc::new(Mutex::new(Vec::new()));
        let saw_tmp_copy = Arc::new(AtomicUsize::new(0));

        let backend = Arc::new(CowVerifyingBackend {
            gate_start: gate_start.clone(),
            gate_finish: gate_finish.clone(),
            uploads: uploads.clone(),
            saw_tmp_copy: saw_tmp_copy.clone(),
            call_count: AtomicUsize::new(0),
        });
        let meta = Arc::new(MetadataCache::new(MetadataCacheConfig::default()));
        let sem = Arc::new(IoSemaphore::new(2));
        let chunks = Arc::new(ChunkCache::new(
            backend.clone(),
            sem,
            ChunkCacheConfig::default(),
        ));

        let mgr = StagingManager::new(
            backend,
            meta,
            chunks,
            StagingConfig {
                staging_dir: Some(stage_root.clone()),
                upload_workers: 1,
                min_free_disk_bytes: 0,
                ..StagingConfig::default()
            },
        )
        .unwrap();

        let empty_md = RemoteMetadata {
            kind: EntryKind::File,
            size: 0,
            read_only: false,
            creation_time: 0,
            last_access_time: 0,
            last_write_time: 0,
            etag: None,
        };
        mgr.create_new_staged(77, "/video.bin").unwrap();
        mgr.write_at(77, "/video.bin", &empty_md, 0, false, false, b"VERSION-ONE-IMMUTABLE", true)
            .unwrap();
        mgr.on_handle_closed(77);

        // Wait until upload #1 is actively inside put_staged_file()
        gate_start.wait();

        // While upload #1 is streaming `stage_77.bin`, concurrently open & overwrite with v2!
        assert!(mgr.on_open_if_staged(77));
        mgr.mark_writer_handle(77);
        mgr.write_at(77, "/video.bin", &empty_md, 0, false, false, b"VERSION-TWO-COW-WRITE", true)
            .unwrap();
        mgr.on_handle_closed(77);

        // Resume upload #1 and wait for both generations to finish cleanly
        gate_finish.wait();
        assert!(mgr.flush_all(Duration::from_secs(5)));

        assert_eq!(
            saw_tmp_copy.load(Ordering::SeqCst),
            0,
            "zero-copy staging must stream stage_*.bin directly without upload_*.tmp copy"
        );
        let uploaded = uploads.lock().unwrap();
        assert_eq!(uploaded.len(), 2, "must upload v1 then COW v2 cleanly");
        assert_eq!(
            uploaded[0].1, b"VERSION-ONE-IMMUTABLE",
            "in-flight upload #1 must NOT be corrupted by concurrent v2 write!"
        );
        assert_eq!(
            uploaded[1].1, b"VERSION-TWO-COW-WRITE",
            "subsequent upload #2 must deliver intact COW v2 bytes!"
        );

        drop(uploaded);
        drop(mgr);
        assert!(!stage_root.exists(), "all COW & original stage files must clean up on Drop");
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn staging_dynamic_min_free_disk_guard_blocks_before_exhausting_host_volume() {
        let tmp = std::env::temp_dir().join(format!(
            "velomount_stage_min_free_guard_{}",
            now_filetime()
        ));
        let _ = fs::remove_dir_all(&tmp);
        let remote_root = tmp.join("remote");
        let stage_root = tmp.join("stage");
        fs::create_dir_all(&remote_root).unwrap();

        let backend = Arc::new(
            LocalBackend::new(&remote_root, WriteStrategy::StageAndUpload).unwrap(),
        );
        let meta = Arc::new(MetadataCache::new(MetadataCacheConfig::default()));
        let sem = Arc::new(IoSemaphore::new(2));
        let chunks = Arc::new(ChunkCache::new(
            backend.clone(),
            sem,
            ChunkCacheConfig::default(),
        ));

        // Set max_staging_bytes = 0 (dynamic unlimited), and min_free_disk_bytes impossibly high
        // so host-volume headroom protection deterministically triggers DiskFull!
        let mgr = StagingManager::new(
            backend,
            meta,
            chunks,
            StagingConfig {
                staging_dir: Some(stage_root),
                upload_workers: 1,
                max_staging_bytes: 0,
                min_free_disk_bytes: u64::MAX / 2,
                ..StagingConfig::default()
            },
        )
        .unwrap();

        let empty_md = RemoteMetadata {
            kind: EntryKind::File,
            size: 0,
            read_only: false,
            creation_time: 0,
            last_access_time: 0,
            last_write_time: 0,
            etag: None,
        };
        mgr.create_new_staged(500, "/huge.mkv").unwrap();
        let err = mgr
            .write_at(500, "/huge.mkv", &empty_md, 0, false, false, &[0xAB; 64 * 1024], true)
            .unwrap_err();
        assert_eq!(err, BackendError::DiskFull);
        mgr.on_handle_closed(500);
        assert!(mgr.flush_all(Duration::from_secs(3)));
        assert!(!remote_root.join("huge.mkv").exists());

        drop(mgr);
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn delete_and_recreate_same_file_id_during_in_flight_upload_preserves_new_file() {
        use std::sync::Barrier;

        struct BarrierBackend {
            gate_start: Arc<Barrier>,
            gate_finish: Arc<Barrier>,
            calls: AtomicUsize,
            uploads: Arc<Mutex<Vec<Vec<u8>>>>,
        }
        impl StorageBackend for BarrierBackend {
            fn write_strategy(&self) -> WriteStrategy {
                WriteStrategy::StageAndUpload
            }
            fn stat(&self, _: &str) -> BackendResult<RemoteMetadata> {
                Err(BackendError::NotFound)
            }
            fn list_dir(&self, _: &str) -> BackendResult<Vec<crate::backend::RemoteEntry>> {
                Ok(Vec::new())
            }
            fn read_at(&self, _: &str, _: u64, _: &mut [u8]) -> BackendResult<usize> {
                Ok(0)
            }
            fn create_dir(&self, _: &str) -> BackendResult<RemoteMetadata> {
                Err(BackendError::Unsupported)
            }
            fn remove_file(&self, _: &str) -> BackendResult<()> {
                Ok(())
            }
            fn is_dir_empty_for_delete(&self, _: &str) -> BackendResult<bool> {
                Ok(true)
            }
            fn remove_dir(&self, _: &str) -> BackendResult<()> {
                Ok(())
            }
            fn rename(&self, _: &str, _: &str, _: bool) -> BackendResult<()> {
                Ok(())
            }
            fn put_staged_file(
                &self,
                _rel_path: &str,
                staged_path: &Path,
                _expected_size: u64,
            ) -> BackendResult<RemoteMetadata> {
                let n = self.calls.fetch_add(1, Ordering::SeqCst);
                if n == 0 {
                    self.gate_start.wait();
                    self.gate_finish.wait();
                }
                let bytes = fs::read(staged_path).map_err(|e| BackendError::Io(e.to_string()))?;
                let sz = bytes.len() as u64;
                self.uploads.lock().unwrap().push(bytes);
                let now = now_filetime();
                Ok(RemoteMetadata {
                    kind: EntryKind::File,
                    size: sz,
                    read_only: false,
                    creation_time: now,
                    last_access_time: now,
                    last_write_time: now,
                    etag: Some(format!("\"e-{n}\"")),
                })
            }
        }

        let tmp = std::env::temp_dir().join(format!(
            "velomount_stage_del_recreate_{}",
            now_filetime()
        ));
        let _ = fs::remove_dir_all(&tmp);
        let stage_root = tmp.join("stage");
        let gate_start = Arc::new(Barrier::new(2));
        let gate_finish = Arc::new(Barrier::new(2));
        let uploads = Arc::new(Mutex::new(Vec::new()));

        let backend = Arc::new(BarrierBackend {
            gate_start: gate_start.clone(),
            gate_finish: gate_finish.clone(),
            calls: AtomicUsize::new(0),
            uploads: uploads.clone(),
        });
        let meta = Arc::new(MetadataCache::new(MetadataCacheConfig::default()));
        let sem = Arc::new(IoSemaphore::new(2));
        let chunks = Arc::new(ChunkCache::new(
            backend.clone(),
            sem,
            ChunkCacheConfig::default(),
        ));
        let mgr = StagingManager::new(
            backend,
            meta,
            chunks,
            StagingConfig {
                staging_dir: Some(stage_root),
                upload_workers: 1,
                min_free_disk_bytes: 0,
                conflict_protection: false,
                ..StagingConfig::default()
            },
        )
        .unwrap();

        let empty_md = RemoteMetadata {
            kind: EntryKind::File,
            size: 0,
            read_only: false,
            creation_time: 0,
            last_access_time: 0,
            last_write_time: 0,
            etag: None,
        };

        // 1. Create & close v1 -> enters in-flight upload #1
        mgr.create_new_staged(88, "/reborn.txt").unwrap();
        mgr.write_at(88, "/reborn.txt", &empty_md, 0, false, false, b"OLD-V1-DATA", true)
            .unwrap();
        mgr.on_handle_closed(88);
        gate_start.wait();

        // 2. While v1 is uploading, delete must wait for v1's in-flight upload to settle
        //    so v1 cannot resurrect a deleted file or overwrite the newly recreated v2!
        let gate_finish_bg = gate_finish.clone();
        let releaser = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(40));
            gate_finish_bg.wait();
        });
        let existed_remote = mgr.discard(88);
        releaser.join().unwrap();
        assert!(
            existed_remote,
            "discard must observe exists_on_remote=true after awaiting in-flight upload so VFS deletes it remotely"
        );

        // 3. Recreate the exact same file_id (88) -> clean new entry with zero interference from v1!
        mgr.create_new_staged(88, "/reborn.txt").unwrap();
        mgr.write_at(88, "/reborn.txt", &empty_md, 0, false, false, b"REBORN-NEW-DATA", true)
            .unwrap();
        let mut read_back = vec![0u8; 32];
        let n = mgr.read_at(88, 0, &mut read_back).unwrap().unwrap();
        assert_eq!(&read_back[..n], b"REBORN-NEW-DATA");

        // 4. Close new handle and flush -> new data must upload intact!
        mgr.on_handle_closed(88);
        assert!(mgr.flush_all(Duration::from_secs(5)));

        let all = uploads.lock().unwrap();
        assert_eq!(all.len(), 2);
        assert_eq!(all[0], b"OLD-V1-DATA");
        assert_eq!(all[1], b"REBORN-NEW-DATA");

        drop(all);
        drop(mgr);
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn overwrite_staged_counts_uncounted_handle_preserving_concurrent_reader() {
        let tmp = std::env::temp_dir().join(format!(
            "velomount_stage_overwrite_refcnt_{}",
            now_filetime()
        ));
        let _ = fs::remove_dir_all(&tmp);
        let remote_root = tmp.join("remote");
        let stage_root = tmp.join("stage");
        fs::create_dir_all(&remote_root).unwrap();

        let backend = Arc::new(
            LocalBackend::new(&remote_root, WriteStrategy::StageAndUpload).unwrap(),
        );
        let meta = Arc::new(MetadataCache::new(MetadataCacheConfig::default()));
        let sem = Arc::new(IoSemaphore::new(2));
        let chunks = Arc::new(ChunkCache::new(
            backend.clone(),
            sem,
            ChunkCacheConfig::default(),
        ));
        let mgr = StagingManager::new(
            backend,
            meta,
            chunks,
            StagingConfig {
                staging_dir: Some(stage_root),
                upload_workers: 1,
                min_free_disk_bytes: 0,
                ..StagingConfig::default()
            },
        )
        .unwrap();

        let empty_md = RemoteMetadata {
            kind: EntryKind::File,
            size: 0,
            read_only: false,
            creation_time: 0,
            last_access_time: 0,
            last_write_time: 0,
            etag: None,
        };

        // Handle A creates staged entry (open_handles = 1, write_handles = 1), writes, and stays open as reader
        mgr.create_new_staged(91, "/shared.bin").unwrap();
        mgr.write_at(91, "/shared.bin", &empty_md, 0, false, false, b"hello", true)
            .unwrap();

        // Handle B (opened before staging, so `opened_already_counted = false`) overwrites the same file
        let (_now, newly_counted) = mgr
            .overwrite_staged(91, "/shared.bin", Some(&empty_md), false)
            .unwrap();
        assert!(newly_counted, "uncounted handle overwriting existing staged entry MUST be counted");
        mgr.mark_writer_handle(91);
        mgr.write_at(91, "/shared.bin", &empty_md, 0, false, false, b"world!", true)
            .unwrap();

        // Close Handle B (counted + writer) -> Handle A is still open so entry MUST remain staged!
        mgr.on_handle_closed_ex(91, true, true);
        let mut buf = vec![0u8; 16];
        let n = mgr.read_at(91, 0, &mut buf).unwrap().unwrap();
        assert_eq!(&buf[..n], b"world!");

        // Close Handle A -> now uploads & cleans up cleanly
        mgr.on_handle_closed_ex(91, true, true);
        assert!(mgr.flush_all(Duration::from_secs(3)));
        assert_eq!(fs::read(remote_root.join("shared.bin")).unwrap(), b"world!");

        drop(mgr);
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn weak_etag_skips_if_match_and_promotes_cleanly_without_false_conflict() {
        struct WeakEtagBackend {
            live_etag: Mutex<String>,
            live_mtime: u64,
            saw_if_match: AtomicUsize,
            payload: Mutex<Vec<u8>>,
        }
        impl StorageBackend for WeakEtagBackend {
            fn write_strategy(&self) -> WriteStrategy {
                WriteStrategy::StageAndUpload
            }
            fn supports_conditional_put(&self) -> bool {
                true
            }
            fn stat(&self, _rel_path: &str) -> BackendResult<RemoteMetadata> {
                let len = self.payload.lock().unwrap().len() as u64;
                Ok(RemoteMetadata {
                    kind: EntryKind::File,
                    size: len,
                    read_only: false,
                    creation_time: self.live_mtime,
                    last_access_time: self.live_mtime,
                    last_write_time: self.live_mtime,
                    etag: Some(self.live_etag.lock().unwrap().clone()),
                })
            }
            fn list_dir(&self, _rel_path: &str) -> BackendResult<Vec<crate::backend::RemoteEntry>> {
                Ok(Vec::new())
            }
            fn read_at(&self, _rel_path: &str, offset: u64, buf: &mut [u8]) -> BackendResult<usize> {
                let p = self.payload.lock().unwrap();
                if offset as usize >= p.len() {
                    return Ok(0);
                }
                let slice = &p[offset as usize..];
                let n = slice.len().min(buf.len());
                buf[..n].copy_from_slice(&slice[..n]);
                Ok(n)
            }
            fn create_dir(&self, _rel_path: &str) -> BackendResult<RemoteMetadata> {
                Err(BackendError::Unsupported)
            }
            fn remove_file(&self, _rel_path: &str) -> BackendResult<()> {
                Ok(())
            }
            fn remove_dir(&self, _rel_path: &str) -> BackendResult<()> {
                Ok(())
            }
            fn is_dir_empty_for_delete(&self, _rel_path: &str) -> BackendResult<bool> {
                Ok(true)
            }
            fn rename(&self, _s: &str, _d: &str, _o: bool) -> BackendResult<()> {
                Ok(())
            }
            fn put_staged_file(
                &self,
                rel_path: &str,
                staged_path: &Path,
                expected_size: u64,
            ) -> BackendResult<RemoteMetadata> {
                self.put_staged_file_conditional(rel_path, staged_path, expected_size, None, None)
            }
            fn put_staged_file_conditional(
                &self,
                _rel_path: &str,
                staged_path: &Path,
                _expected_size: u64,
                expected_etag: Option<&str>,
                _lock_token: Option<&str>,
            ) -> BackendResult<RemoteMetadata> {
                if let Some(et) = expected_etag {
                    self.saw_if_match.fetch_add(1, Ordering::SeqCst);
                    if et.trim().starts_with("W/") {
                        return Err(BackendError::Conflict(String::from("RFC7232 weak If-Match 412")));
                    }
                }
                let data = fs::read(staged_path).unwrap();
                let sz = data.len() as u64;
                *self.payload.lock().unwrap() = data;
                Ok(RemoteMetadata {
                    kind: EntryKind::File,
                    size: sz,
                    read_only: false,
                    creation_time: self.live_mtime,
                    last_access_time: self.live_mtime,
                    last_write_time: self.live_mtime,
                    etag: Some(String::from("W/\"same-sec-tag\"")),
                })
            }
        }

        let tmp = std::env::temp_dir().join(format!(
            "velomount_stage_weak_etag_{}",
            now_filetime()
        ));
        let _ = fs::remove_dir_all(&tmp);
        let stage_root = tmp.join("stage");
        let backend = Arc::new(WeakEtagBackend {
            // Simulate Apache promoting W/"same-sec-tag" -> "same-sec-tag" after 1 second
            live_etag: Mutex::new(String::from("\"same-sec-tag\"")),
            live_mtime: 133_500_000_000_000_000,
            saw_if_match: AtomicUsize::new(0),
            payload: Mutex::new(b"v1-body".to_vec()),
        });
        let meta = Arc::new(MetadataCache::new(MetadataCacheConfig::default()));
        let sem = Arc::new(IoSemaphore::new(2));
        let chunks = Arc::new(ChunkCache::new(
            backend.clone(),
            sem,
            ChunkCacheConfig::default(),
        ));
        let conflicts = Arc::new(AtomicUsize::new(0));
        let c_hook = conflicts.clone();
        let mgr = StagingManager::new(
            backend.clone(),
            meta,
            chunks,
            StagingConfig {
                staging_dir: Some(stage_root),
                upload_workers: 1,
                min_free_disk_bytes: 0,
                conflict_protection: true,
                on_upload_conflict: Some(Arc::new(move |_, _, _| {
                    c_hook.fetch_add(1, Ordering::SeqCst);
                })),
                ..StagingConfig::default()
            },
        )
        .unwrap();

        let weak_base_md = RemoteMetadata {
            kind: EntryKind::File,
            size: 7,
            read_only: false,
            creation_time: backend.live_mtime,
            last_access_time: backend.live_mtime,
            last_write_time: backend.live_mtime,
            etag: Some(String::from("W/\"same-sec-tag\"")),
        };
        let _ = mgr
            .overwrite_staged(701, "/doc.txt", Some(&weak_base_md), false)
            .unwrap();
        mgr.mark_writer_handle(701);
        mgr.write_at(701, "/doc.txt", &weak_base_md, 0, false, false, b"v2-body", true)
            .unwrap();
        mgr.on_handle_closed_ex(701, true, true);
        assert!(mgr.flush_all(Duration::from_secs(5)));

        assert_eq!(
            backend.saw_if_match.load(Ordering::SeqCst),
            0,
            "Weak ETag must NOT be sent in If-Match header"
        );
        assert_eq!(
            conflicts.load(Ordering::SeqCst),
            0,
            "Weak->Strong ETag promotion on unchanged file must not create a false conflict copy"
        );
        assert_eq!(*backend.payload.lock().unwrap(), b"v2-body");

        drop(mgr);
        let _ = fs::remove_dir_all(&tmp);
    }
}
