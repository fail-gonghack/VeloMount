// Copyright 2026 VeloMount Contributors
// SPDX-License-Identifier: Apache-2.0

//! Hybrid multi-user collaborative file locking (`FileLockManager<B>`).
//!
//! Prevents concurrent overwrite collisions when multiple users (even sharing the same
//! remote WebDAV/SFTP/cloud account) open the same file simultaneously:
//! 1. **RFC 4918 WebDAV Class 2 (`LOCK` / `UNLOCK` / `PROPFIND lockdiscovery`):**
//!    Used automatically on servers advertising `DAV: 2` (Synology, Nextcloud, Apache `mod_dav`).
//!    Embeds `owner@PC [velomount:<client_id>]` inside `<D:owner>` and refreshes leases in the
//!    background so crashed clients expire cleanly without orphaned locks.
//! 2. **Cooperative Hidden Lockfile Fallback (`.velolock.<filename>` + Heartbeat TTL):**
//!    Used automatically on Class-1 WebDAV servers (e.g. Nginx `ngx_http_dav_module`) and all
//!    other protocols (SFTP, SMB, FTP, NFS, S3, Google Drive, OneDrive, LocalFolder).
//!    Lockfiles are hidden from Explorer directory listings and carry a JSON heartbeat timestamp
//!    so stale locks from abruptly disconnected PCs are automatically reclaimed after TTL.

use core::fmt;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::backend::{
    BackendError, BackendResult, NativeLockOutcome, StorageBackend, WriteStrategy,
};
use crate::metadata_cache::{
    is_app_lock_file_name, is_shell_probe_name, join_rel_path, normalize_rel_path,
    split_parent_and_leaf,
};

/// Filename prefix for VeloMount cooperative hidden lockfiles (`.velolock.<target>`).
pub const VELOLOCK_PREFIX: &str = ".velolock.";

static CLIENT_ID_SEQ: AtomicU64 = AtomicU64::new(1);

/// Multi-user file locking strategy for a mounted VFS volume.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum FileLockMode {
    /// Disabled (default — zero extra RPCs for single-user mounts).
    #[default]
    Off,
    /// Prefer native RFC 4918 WebDAV Class 2 `LOCK`/`UNLOCK` when supported by the server,
    /// automatically falling back to cooperative `.velolock.*` files with heartbeat TTL.
    Auto,
    /// Always use cooperative `.velolock.*` files (works on every protocol & server).
    LockfileOnly,
}

/// Callback invoked when a file cannot be opened for writing or is opened read-only because
/// another user/PC currently holds the lock: `(canonical_path, owner_label)`.
pub type FileLockNoticeHook = Arc<dyn Fn(&str, &str) + Send + Sync>;

/// Configuration for `FileLockManager`.
#[derive(Clone)]
pub struct FileLockConfig {
    pub mode: FileLockMode,
    /// Human-readable owner label shown to other users (defaults to `USERNAME@COMPUTERNAME`).
    pub owner_label: String,
    /// Optional explicit unique client ID (auto-generated random/unique ID when empty).
    pub client_id: String,
    /// Lock lease / heartbeat expiration TTL in seconds (default: 300s; minimum: 10s).
    pub lease_ttl_secs: u64,
    /// Directory lock scan cache TTL so Explorer scrolling stays fast (default: 5s).
    pub dir_scan_ttl: Duration,
    /// Per-file tray notification cooldown so repeated OS probes do not spam balloons (default: 20s).
    pub notice_cooldown: Duration,
    /// Optional callback triggered when another user holds the lock on a file we access.
    pub on_locked_by_other: Option<FileLockNoticeHook>,
}

impl fmt::Debug for FileLockConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FileLockConfig")
            .field("mode", &self.mode)
            .field("owner_label", &self.owner_label)
            .field("client_id", &self.client_id)
            .field("lease_ttl_secs", &self.lease_ttl_secs)
            .field("dir_scan_ttl", &self.dir_scan_ttl)
            .field("notice_cooldown", &self.notice_cooldown)
            .field("has_notice_hook", &self.on_locked_by_other.is_some())
            .finish()
    }
}

impl Default for FileLockConfig {
    fn default() -> Self {
        Self {
            mode: FileLockMode::Off,
            owner_label: default_lock_owner_label(),
            client_id: String::new(),
            lease_ttl_secs: 300,
            dir_scan_ttl: Duration::from_secs(5),
            notice_cooldown: Duration::from_secs(20),
            on_locked_by_other: None,
        }
    }
}

/// Sanitizes an untrusted remote lock `owner` label received from another peer's `.velolock.*`
/// file or WebDAV `<D:owner>` XML before displaying it in notifications or UI dialogs.
///
/// Strips control characters (including CR/LF/TAB), Unicode BiDi override/isolate spoofing
/// characters, collapses whitespace, and caps length at 48 Unicode scalar values.
pub fn sanitize_remote_lock_owner(raw: &str) -> String {
    const MAX_CHARS: usize = 48;
    let mut cleaned = String::with_capacity(raw.len().min(64));
    let mut prev_space = true;
    let mut char_count = 0usize;
    let mut truncated = false;

    for ch in raw.chars() {
        let is_bidi_or_invisible = matches!(
            ch,
            '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
                | '\u{FEFF}'
        );
        if ch.is_control() || is_bidi_or_invisible || ch.is_whitespace() {
            if !prev_space {
                if char_count >= MAX_CHARS {
                    truncated = true;
                    break;
                }
                cleaned.push(' ');
                char_count += 1;
                prev_space = true;
            }
            continue;
        }
        if char_count >= MAX_CHARS {
            truncated = true;
            break;
        }
        cleaned.push(ch);
        char_count += 1;
        prev_space = false;
    }

    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        String::from("another user")
    } else if truncated {
        format!("{trimmed}...")
    } else {
        trimmed.to_string()
    }
}

/// Returns `"USERNAME@COMPUTERNAME"` from OS environment variables for lock owner display.
pub fn default_lock_owner_label() -> String {
    let user = std::env::var("USERNAME")
        .or_else(|_| std::env::var("USER"))
        .unwrap_or_default();
    let host = std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_default();
    let u = user.trim();
    let h = host.trim();
    match (u.is_empty(), h.is_empty()) {
        (false, false) => format!("{u}@{h}"),
        (false, true) => u.to_string(),
        (true, false) => h.to_string(),
        (true, true) => String::from("VeloMountUser"),
    }
}

fn generate_client_id() -> String {
    #[cfg(any(feature = "cloud", feature = "lan"))]
    {
        let mut bytes = [0u8; 12];
        if getrandom::fill(&mut bytes).is_ok() {
            const HEX: &[u8; 16] = b"0123456789abcdef";
            let mut out = String::with_capacity(24);
            for b in bytes {
                out.push(HEX[(b >> 4) as usize] as char);
                out.push(HEX[(b & 0x0F) as usize] as char);
            }
            return out;
        }
    }
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let pid = std::process::id();
    let seq = CLIENT_ID_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("{pid:08x}{seq:04x}{:012x}", (nanos as u64) & 0xFFFF_FFFF_FFFF)
}

/// Returns `true` if `leaf_name` is a VeloMount cooperative lockfile (`.velolock.*`).
pub fn is_velolock_filename(leaf_name: &str) -> bool {
    let prefix = VELOLOCK_PREFIX.as_bytes();
    leaf_name.len() > prefix.len()
        && leaf_name.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix)
}

/// Maps `"/Docs/Report.xlsx"` -> `Some("/Docs/.velolock.Report.xlsx")`.
pub fn lockfile_path_for(canonical_path: &str) -> Option<String> {
    let norm = normalize_rel_path(canonical_path);
    let (parent, leaf) = split_parent_and_leaf(&norm)?;
    if leaf.is_empty() || is_velolock_filename(leaf) {
        return None;
    }
    let lock_leaf = format!("{VELOLOCK_PREFIX}{leaf}");
    Some(join_rel_path(parent, &lock_leaf))
}

/// Maps `"/Docs/.velolock.Report.xlsx"` -> `Some("/Docs/Report.xlsx")`.
pub fn target_path_from_lockfile(lock_path: &str) -> Option<String> {
    let norm = normalize_rel_path(lock_path);
    let (parent, leaf) = split_parent_and_leaf(&norm)?;
    if !is_velolock_filename(leaf) {
        return None;
    }
    let target_leaf = leaf.get(VELOLOCK_PREFIX.len()..)?;
    if target_leaf.is_empty() {
        return None;
    }
    Some(join_rel_path(parent, target_leaf))
}

/// Returns `true` for paths that should never acquire collaborative locks (root, Explorer probes,
/// or temporary companion lockfiles themselves).
pub fn should_skip_locking(canonical_path: &str) -> bool {
    let norm = normalize_rel_path(canonical_path);
    let Some((_, leaf)) = split_parent_and_leaf(&norm) else {
        return true;
    };
    is_velolock_filename(leaf) || is_app_lock_file_name(leaf) || is_shell_probe_name(leaf)
}

/// Outcome of attempting to acquire a collaborative write lock on a file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LockAcquireOutcome {
    /// Lock acquired (or already owned by this client) — proceed with read/write open.
    Acquired,
    /// Another user/PC actively holds the lock — caller must deny write access & mark read-only.
    LockedByOther { owner: String },
}

/// Mechanism backing an active lock entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LockMechanism {
    WebDavNative,
    CooperativeLockfile,
}

/// Public snapshot of an active lock (either owned by this client or observed from a peer).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LockSnapshotEntry {
    pub path: String,
    pub owner: String,
    pub is_mine: bool,
    pub mechanism: LockMechanism,
}

#[derive(Clone, Debug)]
enum OwnedKind {
    Native { token: String },
    Lockfile { lock_path: String },
}

#[derive(Clone, Debug)]
struct OwnedLock {
    canonical_path: String,
    kind: OwnedKind,
    ref_count: usize,
    acquired_unix: u64,
    last_refresh: Instant,
    lease_ttl_secs: u64,
    release_after_upload: bool,
}

#[derive(Clone, Debug)]
struct PeerLockEntry {
    canonical_path: String,
    owner: String,
    mechanism: LockMechanism,
    observed_at: Instant,
    cache_ttl: Duration,
}

struct LockState {
    owned: HashMap<String, OwnedLock>,
    peers: HashMap<String, PeerLockEntry>,
    dir_scans: HashMap<String, Instant>,
    last_notice_at: HashMap<String, Instant>,
    stopped: bool,
}

struct LockCore<B: StorageBackend> {
    backend: Arc<B>,
    mode: FileLockMode,
    owner_label: String,
    client_id: String,
    lease_ttl_secs: u64,
    dir_scan_ttl: Duration,
    notice_cooldown: Duration,
    on_locked_by_other: Option<FileLockNoticeHook>,
    state: Mutex<LockState>,
    stop_cvar: Condvar,
}

/// Manages hybrid RFC 4918 WebDAV locks and cooperative `.velolock.*` lockfiles with
/// background lease heartbeats and clean unlock-on-unmount teardown.
pub struct FileLockManager<B: StorageBackend> {
    core: Arc<LockCore<B>>,
    heartbeat_thread: Option<JoinHandle<()>>,
}

impl<B: StorageBackend> FileLockManager<B> {
    pub fn new(backend: Arc<B>, config: FileLockConfig) -> Self {
        let owner_label = if config.owner_label.trim().is_empty() {
            default_lock_owner_label()
        } else {
            config.owner_label.trim().to_string()
        };
        let client_id = if config.client_id.trim().is_empty() {
            generate_client_id()
        } else {
            config.client_id.trim().to_string()
        };
        let lease_ttl_secs = config.lease_ttl_secs.max(10);

        let core = Arc::new(LockCore {
            backend,
            mode: config.mode,
            owner_label,
            client_id,
            lease_ttl_secs,
            dir_scan_ttl: config.dir_scan_ttl,
            notice_cooldown: config.notice_cooldown,
            on_locked_by_other: config.on_locked_by_other,
            state: Mutex::new(LockState {
                owned: HashMap::new(),
                peers: HashMap::new(),
                dir_scans: HashMap::new(),
                last_notice_at: HashMap::new(),
                stopped: false,
            }),
            stop_cvar: Condvar::new(),
        });

        let heartbeat_thread = if config.mode != FileLockMode::Off {
            let hb_core = core.clone();
            std::thread::Builder::new()
                .name(String::from("velomount-lock-hb"))
                .spawn(move || Self::heartbeat_loop(&hb_core))
                .ok()
        } else {
            None
        };

        Self {
            core,
            heartbeat_thread,
        }
    }

    #[inline]
    pub fn is_enabled(&self) -> bool {
        !matches!(self.core.mode, FileLockMode::Off)
    }

    #[inline]
    pub fn mode(&self) -> FileLockMode {
        self.core.mode
    }

    pub fn client_id(&self) -> &str {
        &self.core.client_id
    }

    pub fn owner_label(&self) -> &str {
        &self.core.owner_label
    }

    /// Returns the active lock mechanism currently preferred for this backend.
    pub fn active_mechanism(&self) -> Option<LockMechanism> {
        match self.core.mode {
            FileLockMode::Off => None,
            FileLockMode::Auto if self.core.backend.supports_native_lock() => {
                Some(LockMechanism::WebDavNative)
            }
            FileLockMode::Auto | FileLockMode::LockfileOnly => {
                Some(LockMechanism::CooperativeLockfile)
            }
        }
    }

    fn key(canonical_path: &str) -> String {
        normalize_rel_path(canonical_path).to_uppercase()
    }

    /// Returns the active RFC 4918 WebDAV lock token owned by this client for `canonical_path`, if any.
    pub fn owned_token_for(&self, canonical_path: &str) -> Option<String> {
        if !self.is_enabled() {
            return None;
        }
        let k = Self::key(canonical_path);
        let st = self.core.state.lock().unwrap_or_else(|e| e.into_inner());
        match st.owned.get(&k) {
            Some(OwnedLock {
                kind: OwnedKind::Native { token },
                ..
            }) => Some(token.clone()),
            _ => None,
        }
    }

    /// Returns `Some(owner)` if `canonical_path` is currently cached as locked by another user.
    pub fn is_locked_by_other(&self, canonical_path: &str) -> Option<String> {
        if !self.is_enabled() || should_skip_locking(canonical_path) {
            return None;
        }
        let k = Self::key(canonical_path);
        let now = Instant::now();
        let st = self.core.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.owned.contains_key(&k) {
            return None;
        }
        st.peers
            .get(&k)
            .filter(|p| now.duration_since(p.observed_at) <= p.cache_ttl)
            .map(|p| p.owner.clone())
    }

    /// Re-verifies a cached peer lock directly against the remote backend so a newly released
    /// lock clears `FILE_ATTRIBUTE_READONLY` immediately before Windows evaluates `IRP_MJ_CREATE`
    /// write permissions. Performs **0 remote RPCs** for unlocked files (not present in `peers`).
    pub fn recheck_cached_peer_lock(&self, canonical_path: &str) -> Option<String> {
        if !self.is_enabled() || should_skip_locking(canonical_path) {
            return None;
        }
        let norm = normalize_rel_path(canonical_path);
        let k = Self::key(&norm);
        {
            let st = self.core.state.lock().unwrap_or_else(|e| e.into_inner());
            if st.owned.contains_key(&k) || !st.peers.contains_key(&k) {
                return None;
            }
        }
        self.check_locked_by_other_fresh(&norm)
    }

    /// Performs a live remote check for whether another user currently locks `canonical_path`
    /// (bypassing short cache entries). Used for delete/rename guards and fresh read-only checks.
    pub fn check_locked_by_other_fresh(&self, canonical_path: &str) -> Option<String> {
        if !self.is_enabled() || should_skip_locking(canonical_path) {
            return None;
        }
        let norm = normalize_rel_path(canonical_path);
        let k = Self::key(&norm);
        {
            let st = self.core.state.lock().unwrap_or_else(|e| e.into_inner());
            if st.owned.contains_key(&k) {
                return None;
            }
        }

        if self.core.mode == FileLockMode::Auto && self.core.backend.supports_native_lock() {
            if let Ok(opt_info) = self.core.backend.native_query_lock(&norm) {
                if let Some(info) = opt_info {
                    if info.client_id.as_deref() != Some(self.core.client_id.as_str()) {
                        let safe_owner = sanitize_remote_lock_owner(&info.owner);
                        self.record_peer_lock(&norm, &safe_owner, LockMechanism::WebDavNative);
                        return Some(safe_owner);
                    }
                } else {
                    self.clear_peer_lock(&norm);
                    return None;
                }
            }
        }

        if let Some(lock_path) = lockfile_path_for(&norm) {
            match self.read_lockfile(&lock_path) {
                Ok(Some(rec)) if rec.client_id != self.core.client_id && !rec.is_expired(now_unix_secs()) => {
                    let safe_owner = sanitize_remote_lock_owner(&rec.owner);
                    self.record_peer_lock(&norm, &safe_owner, LockMechanism::CooperativeLockfile);
                    return Some(safe_owner);
                }
                Ok(_) => {
                    self.clear_peer_lock(&norm);
                }
                Err(_) => {}
            }
        }

        self.is_locked_by_other(&norm)
    }

    /// Acquires an exclusive collaborative write lock for `canonical_path`.
    /// Re-entrant for the same client (increments `ref_count` with 0 remote RPCs).
    pub fn acquire_write_lock(&self, canonical_path: &str) -> BackendResult<LockAcquireOutcome> {
        if !self.is_enabled() || should_skip_locking(canonical_path) {
            return Ok(LockAcquireOutcome::Acquired);
        }

        let norm = normalize_rel_path(canonical_path);
        let k = Self::key(&norm);

        // Fast re-entrant path if this client already holds the lock
        {
            let mut st = self.core.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(existing) = st.owned.get_mut(&k) {
                existing.ref_count += 1;
                existing.release_after_upload = false;
                return Ok(LockAcquireOutcome::Acquired);
            }
        }

        // 1. Try native RFC 4918 WebDAV LOCK first when `mode == Auto` and supported
        if self.core.mode == FileLockMode::Auto && self.core.backend.supports_native_lock() {
            match self.core.backend.native_lock(
                &norm,
                &self.core.owner_label,
                &self.core.client_id,
                self.core.lease_ttl_secs,
            )? {
                NativeLockOutcome::Acquired(info) => {
                    let token = info.token.unwrap_or_default();
                    let ttl = info.timeout_secs.max(30);
                    {
                        let mut st = self.core.state.lock().unwrap_or_else(|e| e.into_inner());
                        st.peers.remove(&k);
                        st.owned.insert(
                            k,
                            OwnedLock {
                                canonical_path: norm,
                                kind: OwnedKind::Native { token },
                                ref_count: 1,
                                acquired_unix: now_unix_secs(),
                                last_refresh: Instant::now(),
                                lease_ttl_secs: ttl,
                                release_after_upload: false,
                            },
                        );
                    }
                    return Ok(LockAcquireOutcome::Acquired);
                }
                NativeLockOutcome::AlreadyLockedByOther(info) => {
                    let safe_owner = sanitize_remote_lock_owner(&info.owner);
                    self.record_peer_lock(&norm, &safe_owner, LockMechanism::WebDavNative);
                    self.notify_locked_by_other(&norm, &safe_owner);
                    return Ok(LockAcquireOutcome::LockedByOther { owner: safe_owner });
                }
                NativeLockOutcome::Unsupported => {
                    // Fall through seamlessly to cooperative `.velolock.*` fallback!
                }
            }
        }

        // 2. Cooperative hidden `.velolock.<filename>` fallback
        self.acquire_lockfile(&norm)
    }

    /// Releases a handle reference to a previously acquired write lock.
    ///
    /// When `defer_until_upload_done` is `true` (background staged upload still in flight),
    /// keeps the remote lock alive so the background `PUT` succeeds with our `Lock-Token`,
    /// then unlocks automatically in [`on_upload_finished`].
    pub fn release_write_lock(&self, canonical_path: &str, defer_until_upload_done: bool) {
        if !self.is_enabled() {
            return;
        }
        let k = Self::key(canonical_path);
        let to_unlock = {
            let mut st = self.core.state.lock().unwrap_or_else(|e| e.into_inner());
            let Some(entry) = st.owned.get_mut(&k) else {
                return;
            };
            entry.ref_count = entry.ref_count.saturating_sub(1);
            if entry.ref_count > 0 {
                None
            } else if defer_until_upload_done {
                entry.release_after_upload = true;
                None
            } else {
                st.owned.remove(&k)
            }
        };

        if let Some(lock) = to_unlock {
            Self::unlock_remote(&self.core, &lock);
        }
    }

    /// Called by `StagingManager` immediately after a background upload completes (or fails/conflicts)
    /// so any deferred write lock is released promptly.
    pub fn on_upload_finished(&self, canonical_path: &str) {
        if !self.is_enabled() {
            return;
        }
        let k = Self::key(canonical_path);
        let to_unlock = {
            let mut st = self.core.state.lock().unwrap_or_else(|e| e.into_inner());
            if st
                .owned
                .get(&k)
                .is_some_and(|e| e.ref_count == 0 && e.release_after_upload)
            {
                st.owned.remove(&k)
            } else {
                None
            }
        };
        if let Some(lock) = to_unlock {
            Self::unlock_remote(&self.core, &lock);
        }
    }

    /// Updates internal lock bookkeeping when a file is renamed (including Office atomic saves
    /// where a temporary file replaces a locked destination file).
    pub fn on_renamed(&self, old_canonical: &str, new_canonical: &str) {
        if !self.is_enabled() {
            return;
        }
        let old_norm = normalize_rel_path(old_canonical);
        let new_norm = normalize_rel_path(new_canonical);
        let old_k = Self::key(&old_norm);
        let new_k = Self::key(&new_norm);
        if old_k == new_k {
            return;
        }

        let old_lockfile_move = {
            let mut st = self.core.state.lock().unwrap_or_else(|e| e.into_inner());
            st.peers.remove(&old_k);
            st.peers.remove(&new_k);
            if let Some(mut owned) = st.owned.remove(&old_k) {
                let mut move_pair = None;
                owned.canonical_path = new_norm.clone();
                if let OwnedKind::Lockfile { ref mut lock_path } = owned.kind {
                    if let Some(new_lp) = lockfile_path_for(&new_norm) {
                        let prev_lp = std::mem::replace(lock_path, new_lp.clone());
                        move_pair = Some((prev_lp, new_lp));
                    }
                }
                st.owned.insert(new_k, owned);
                move_pair
            } else {
                // If `src` had no lock and replaced a previously deferred-unlock destination
                // (`ref_count == 0`), clear the replaced destination's stale lock entry so
                // future operations on `new_canonical` never send an obsolete lock token.
                if st.owned.get(&new_k).is_some_and(|e| e.ref_count == 0) {
                    st.owned.remove(&new_k);
                }
                None
            }
        };

        if let Some((old_lp, new_lp)) = old_lockfile_move {
            let _ = self.core.backend.rename(&old_lp, &new_lp, true);
        }
    }

    /// Cleans up owned/peer lock state when a file is deleted.
    pub fn on_deleted(&self, canonical_path: &str) {
        if !self.is_enabled() {
            return;
        }
        let k = Self::key(canonical_path);
        let removed = {
            let mut st = self.core.state.lock().unwrap_or_else(|e| e.into_inner());
            st.peers.remove(&k);
            st.owned.remove(&k)
        };
        if let Some(OwnedLock {
            kind: OwnedKind::Lockfile { lock_path },
            ..
        }) = removed
        {
            let _ = self.core.backend.remove_file(&lock_path);
        }
    }

    /// Observes directory listing results to keep `peers` lock attributes fresh for Explorer
    /// and read-only opens:
    /// - On RFC 4918 WebDAV Class 2 servers: runs a rate-limited `PROPFIND Depth: 1` (`lockdiscovery`).
    /// - On Lockfile-fallback backends: inspects any `.velolock.*` entries already returned in the
    ///   directory listing (0 extra directory RPCs).
    pub fn observe_dir_listing(&self, dir_canonical: &str, observed_lockfile_names: &[String]) {
        if !self.is_enabled() {
            return;
        }
        let norm_dir = normalize_rel_path(dir_canonical);
        let dir_k = Self::key(&norm_dir);
        let now = Instant::now();

        // 1. Inspect any `.velolock.*` companion files present in the directory listing
        let mut active_lockfile_targets = HashSet::new();
        for lf_name in observed_lockfile_names {
            let lf_path = join_rel_path(&norm_dir, lf_name);
            let Some(target_path) = target_path_from_lockfile(&lf_path) else {
                continue;
            };
            let tk = Self::key(&target_path);
            active_lockfile_targets.insert(tk.clone());

            let skip_read = {
                let st = self.core.state.lock().unwrap_or_else(|e| e.into_inner());
                st.owned.contains_key(&tk)
                    || st
                        .peers
                        .get(&tk)
                        .is_some_and(|p| now.duration_since(p.observed_at) < self.core.dir_scan_ttl)
            };
            if skip_read {
                continue;
            }
            if let Ok(Some(rec)) = self.read_lockfile(&lf_path) {
                if rec.client_id != self.core.client_id && !rec.is_expired(now_unix_secs()) {
                    self.record_peer_lock(
                        &target_path,
                        &rec.owner,
                        LockMechanism::CooperativeLockfile,
                    );
                } else {
                    self.clear_peer_lock(&target_path);
                }
            }
        }

        // Clear stale lockfile peer entries in this directory whose `.velolock.*` disappeared
        {
            let mut st = self.core.state.lock().unwrap_or_else(|e| e.into_inner());
            let dir_prefix = if norm_dir == "/" {
                String::from("/")
            } else {
                format!("{}/", norm_dir.to_uppercase())
            };
            st.peers.retain(|tk, peer| {
                if peer.mechanism != LockMechanism::CooperativeLockfile {
                    return true;
                }
                let in_this_dir = if let Some(rest) = tk.strip_prefix(&dir_prefix) {
                    !rest.contains('/')
                } else {
                    false
                };
                !in_this_dir || active_lockfile_targets.contains(tk)
            });
        }

        // 2. On Class-2 WebDAV servers, perform a rate-limited single `PROPFIND Depth: 1` lock scan
        if self.core.mode == FileLockMode::Auto && self.core.backend.supports_native_lock() {
            let should_scan = {
                let mut st = self.core.state.lock().unwrap_or_else(|e| e.into_inner());
                let due = st
                    .dir_scans
                    .get(&dir_k)
                    .is_none_or(|t| now.duration_since(*t) >= self.core.dir_scan_ttl);
                if due {
                    st.dir_scans.insert(dir_k.clone(), now);
                }
                due
            };
            if should_scan {
                if let Ok(locks) = self.core.backend.native_list_dir_locks(&norm_dir) {
                    let mut seen_keys = HashSet::new();
                    for (child_name, info) in locks {
                        if info.client_id.as_deref() == Some(self.core.client_id.as_str()) {
                            continue;
                        }
                        let child_path = join_rel_path(&norm_dir, &child_name);
                        seen_keys.insert(Self::key(&child_path));
                        self.record_peer_lock(&child_path, &info.owner, LockMechanism::WebDavNative);
                    }
                    // Evict native locks in this directory that were released by peers
                    let mut st = self.core.state.lock().unwrap_or_else(|e| e.into_inner());
                    let dir_prefix = if norm_dir == "/" {
                        String::from("/")
                    } else {
                        format!("{}/", norm_dir.to_uppercase())
                    };
                    st.peers.retain(|tk, peer| {
                        if peer.mechanism != LockMechanism::WebDavNative {
                            return true;
                        }
                        let in_this_dir = if let Some(rest) = tk.strip_prefix(&dir_prefix) {
                            !rest.contains('/')
                        } else {
                            false
                        };
                        !in_this_dir || seen_keys.contains(tk)
                    });
                }
            }
        }
    }

    /// Fires the `on_locked_by_other` notification hook (subject to per-file cooldown).
    pub fn notify_locked_by_other(&self, canonical_path: &str, owner: &str) {
        let Some(ref hook) = self.core.on_locked_by_other else {
            return;
        };
        let k = Self::key(canonical_path);
        let now = Instant::now();
        let should_fire = {
            let mut st = self.core.state.lock().unwrap_or_else(|e| e.into_inner());
            let due = st
                .last_notice_at
                .get(&k)
                .is_none_or(|t| now.duration_since(*t) >= self.core.notice_cooldown);
            if due {
                st.last_notice_at.insert(k, now);
            }
            due
        };
        if should_fire {
            hook(canonical_path, owner);
        }
    }

    /// Returns a UI-friendly snapshot of all active locks owned by this mount or observed from peers.
    pub fn active_locks_snapshot(&self) -> Vec<LockSnapshotEntry> {
        let now = Instant::now();
        let st = self.core.state.lock().unwrap_or_else(|e| e.into_inner());
        let mut out = Vec::new();
        for owned in st.owned.values() {
            out.push(LockSnapshotEntry {
                path: owned.canonical_path.clone(),
                owner: self.core.owner_label.clone(),
                is_mine: true,
                mechanism: match owned.kind {
                    OwnedKind::Native { .. } => LockMechanism::WebDavNative,
                    OwnedKind::Lockfile { .. } => LockMechanism::CooperativeLockfile,
                },
            });
        }
        for peer in st.peers.values() {
            if now.duration_since(peer.observed_at) <= peer.cache_ttl {
                out.push(LockSnapshotEntry {
                    path: peer.canonical_path.clone(),
                    owner: peer.owner.clone(),
                    is_mine: false,
                    mechanism: peer.mechanism.clone(),
                });
            }
        }
        out.sort_by(|a, b| a.path.cmp(&b.path));
        out
    }

    /// Force-unlocks a specific path (either owned by this client or an orphaned peer lock).
    pub fn force_unlock(&self, canonical_path: &str) -> BackendResult<()> {
        let norm = normalize_rel_path(canonical_path);
        let k = Self::key(&norm);
        let owned = {
            let mut st = self.core.state.lock().unwrap_or_else(|e| e.into_inner());
            st.peers.remove(&k);
            st.owned.remove(&k)
        };
        if let Some(lock) = owned {
            Self::unlock_remote(&self.core, &lock);
            return Ok(());
        }

        // Try unlocking remote native lock (if server exposes token) and deleting any `.velolock.*`
        if self.core.backend.supports_native_lock() {
            if let Ok(Some(info)) = self.core.backend.native_query_lock(&norm) {
                if let Some(tok) = info.token {
                    let _ = self.core.backend.native_unlock(&norm, &tok);
                }
            }
        }
        if let Some(lp) = lockfile_path_for(&norm) {
            let _ = self.core.backend.remove_file(&lp);
        }
        Ok(())
    }

    /// Releases all locks currently held by this mount (called on unmount or user action).
    pub fn release_all_owned(&self) {
        let all: Vec<OwnedLock> = {
            let mut st = self.core.state.lock().unwrap_or_else(|e| e.into_inner());
            st.owned.drain().map(|(_, v)| v).collect()
        };
        for lock in all {
            Self::unlock_remote(&self.core, &lock);
        }
    }

    /// Clears cached peer lock observations and directory scan timestamps (e.g. on manual refresh).
    pub fn clear_peer_cache(&self) {
        let mut st = self.core.state.lock().unwrap_or_else(|e| e.into_inner());
        st.peers.clear();
        st.dir_scans.clear();
    }

    fn record_peer_lock(&self, canonical_path: &str, owner: &str, mechanism: LockMechanism) {
        let norm = normalize_rel_path(canonical_path);
        let k = Self::key(&norm);
        let ttl = self.core.dir_scan_ttl.max(Duration::from_secs(5)) * 2;
        let safe_owner = sanitize_remote_lock_owner(owner);
        let mut st = self.core.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.owned.contains_key(&k) {
            return;
        }
        st.peers.insert(
            k,
            PeerLockEntry {
                canonical_path: norm,
                owner: safe_owner,
                mechanism,
                observed_at: Instant::now(),
                cache_ttl: ttl,
            },
        );
    }

    fn clear_peer_lock(&self, canonical_path: &str) {
        let k = Self::key(canonical_path);
        self.core
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .peers
            .remove(&k);
    }

    fn acquire_lockfile(&self, norm_path: &str) -> BackendResult<LockAcquireOutcome> {
        let Some(lock_path) = lockfile_path_for(norm_path) else {
            return Ok(LockAcquireOutcome::Acquired);
        };
        let now = now_unix_secs();

        // 1. Check whether a live non-expired lockfile already exists
        if let Ok(Some(existing)) = self.read_lockfile(&lock_path) {
            if existing.client_id == self.core.client_id {
                let k = Self::key(norm_path);
                let mut st = self.core.state.lock().unwrap_or_else(|e| e.into_inner());
                st.peers.remove(&k);
                st.owned.insert(
                    k,
                    OwnedLock {
                        canonical_path: norm_path.to_string(),
                        kind: OwnedKind::Lockfile { lock_path },
                        ref_count: 1,
                        acquired_unix: existing.acquired_unix,
                        last_refresh: Instant::now(),
                        lease_ttl_secs: self.core.lease_ttl_secs,
                        release_after_upload: false,
                    },
                );
                return Ok(LockAcquireOutcome::Acquired);
            }
            if !existing.is_expired(now) {
                self.record_peer_lock(norm_path, &existing.owner, LockMechanism::CooperativeLockfile);
                self.notify_locked_by_other(norm_path, &existing.owner);
                return Ok(LockAcquireOutcome::LockedByOther {
                    owner: existing.owner,
                });
            }
            // Expired orphaned lockfile -> reclaim cleanly
            let _ = self.core.backend.remove_file(&lock_path);
        }

        // 2. Write our cooperative lockfile record
        let leaf = split_parent_and_leaf(norm_path)
            .map(|(_, l)| l)
            .unwrap_or(norm_path);
        let rec = LockfileRecord {
            target: leaf.to_string(),
            owner: self.core.owner_label.clone(),
            client_id: self.core.client_id.clone(),
            acquired_unix: now,
            heartbeat_unix: now,
            ttl_secs: self.core.lease_ttl_secs,
        };
        Self::write_lockfile_via_backend(&*self.core.backend, &lock_path, &rec)?;

        // 3. Check-after-write race verification: confirm we won any simultaneous write race
        if let Ok(Some(verified)) = self.read_lockfile(&lock_path) {
            if verified.client_id != self.core.client_id && !verified.is_expired(now_unix_secs()) {
                self.record_peer_lock(norm_path, &verified.owner, LockMechanism::CooperativeLockfile);
                self.notify_locked_by_other(norm_path, &verified.owner);
                return Ok(LockAcquireOutcome::LockedByOther {
                    owner: verified.owner,
                });
            }
        }

        let k = Self::key(norm_path);
        {
            let mut st = self.core.state.lock().unwrap_or_else(|e| e.into_inner());
            st.peers.remove(&k);
            st.owned.insert(
                k,
                OwnedLock {
                    canonical_path: norm_path.to_string(),
                    kind: OwnedKind::Lockfile { lock_path },
                    ref_count: 1,
                    acquired_unix: now,
                    last_refresh: Instant::now(),
                    lease_ttl_secs: self.core.lease_ttl_secs,
                    release_after_upload: false,
                },
            );
        }
        Ok(LockAcquireOutcome::Acquired)
    }

    fn read_lockfile(&self, lock_path: &str) -> BackendResult<Option<LockfileRecord>> {
        let md = match self.core.backend.stat(lock_path) {
            Ok(m) => m,
            Err(BackendError::NotFound) => return Ok(None),
            Err(e) => return Err(e),
        };
        if md.is_dir() || md.size == 0 {
            return Ok(None);
        }
        let want = (md.size as usize).min(16 * 1024);
        let mut buf = vec![0u8; want];
        match self.core.backend.read_at(lock_path, 0, &mut buf) {
            Ok(0) => Ok(None),
            Ok(n) => {
                let text = String::from_utf8_lossy(&buf[..n]);
                Ok(LockfileRecord::from_json(&text))
            }
            Err(BackendError::NotFound) => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn write_lockfile_via_backend(
        backend: &B,
        lock_path: &str,
        rec: &LockfileRecord,
    ) -> BackendResult<()> {
        let payload = rec.to_json();
        let bytes = payload.as_bytes();
        match backend.write_strategy() {
            WriteStrategy::DirectRandomWrite => {
                match backend.create_file(lock_path) {
                    Ok(_) => {}
                    Err(BackendError::AlreadyExists) => {
                        let _ = backend.set_len(lock_path, 0);
                    }
                    Err(e) => return Err(e),
                }
                let _ = backend.write_at(lock_path, 0, bytes)?;
                let _ = backend.close_file(lock_path);
                Ok(())
            }
            WriteStrategy::StageAndUpload => {
                let seq = CLIENT_ID_SEQ.fetch_add(1, Ordering::Relaxed);
                let tmp = std::env::temp_dir().join(format!(
                    "velomount_lock_{}_{seq}.json",
                    std::process::id()
                ));
                fs::write(&tmp, bytes).map_err(|e| BackendError::Io(e.to_string()))?;
                let res = backend.put_staged_file(lock_path, &tmp, bytes.len() as u64);
                let _ = fs::remove_file(&tmp);
                res.map(|_| ())
            }
        }
    }

    fn unlock_remote(core: &Arc<LockCore<B>>, lock: &OwnedLock) {
        match &lock.kind {
            OwnedKind::Native { token } => {
                let _ = core.backend.native_unlock(&lock.canonical_path, token);
            }
            OwnedKind::Lockfile { lock_path } => {
                let _ = core.backend.remove_file(lock_path);
            }
        }
    }

    fn heartbeat_loop(core: &Arc<LockCore<B>>) {
        let tick = Duration::from_secs(5);
        loop {
            let due_locks: Vec<(String, OwnedLock)> = {
                let st = core.state.lock().unwrap_or_else(|e| e.into_inner());
                if st.stopped {
                    break;
                }
                let (st_guard, _) = core
                    .stop_cvar
                    .wait_timeout(st, tick)
                    .unwrap_or_else(|e| e.into_inner());
                if st_guard.stopped {
                    break;
                }
                let now = Instant::now();
                st_guard
                    .owned
                    .iter()
                    .filter(|(_, l)| {
                        let interval = Duration::from_secs((l.lease_ttl_secs / 3).max(5));
                        now.duration_since(l.last_refresh) >= interval
                    })
                    .map(|(k, l)| (k.clone(), l.clone()))
                    .collect()
            };

            for (k, lock) in due_locks {
                let refreshed = match &lock.kind {
                    OwnedKind::Native { token } => core
                        .backend
                        .native_refresh_lock(&lock.canonical_path, token, lock.lease_ttl_secs)
                        .is_ok(),
                    OwnedKind::Lockfile { lock_path } => {
                        let leaf = split_parent_and_leaf(&lock.canonical_path)
                            .map(|(_, l)| l)
                            .unwrap_or(&lock.canonical_path);
                        let rec = LockfileRecord {
                            target: leaf.to_string(),
                            owner: core.owner_label.clone(),
                            client_id: core.client_id.clone(),
                            acquired_unix: lock.acquired_unix,
                            heartbeat_unix: now_unix_secs(),
                            ttl_secs: lock.lease_ttl_secs,
                        };
                        Self::write_lockfile_via_backend(&*core.backend, lock_path, &rec).is_ok()
                    }
                };
                if refreshed {
                    let mut st = core.state.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(entry) = st.owned.get_mut(&k) {
                        entry.last_refresh = Instant::now();
                    }
                }
            }
        }
    }
}

impl<B: StorageBackend> Drop for FileLockManager<B> {
    fn drop(&mut self) {
        {
            let mut st = self.core.state.lock().unwrap_or_else(|e| e.into_inner());
            st.stopped = true;
            self.core.stop_cvar.notify_all();
        }
        if let Some(handle) = self.heartbeat_thread.take() {
            let _ = handle.join();
        }
        self.release_all_owned();
    }
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

// ─── Minimal Zero-Dependency JSON Codec for `.velolock.*` Records ────────────

#[derive(Clone, Debug, PartialEq, Eq)]
struct LockfileRecord {
    target: String,
    owner: String,
    client_id: String,
    acquired_unix: u64,
    heartbeat_unix: u64,
    ttl_secs: u64,
}

impl LockfileRecord {
    fn is_expired(&self, now_unix: u64) -> bool {
        now_unix > self.heartbeat_unix.saturating_add(self.ttl_secs)
    }

    fn to_json(&self) -> String {
        format!(
            "{{\"version\":1,\"target\":\"{}\",\"owner\":\"{}\",\"client_id\":\"{}\",\
             \"acquired_unix\":{},\"heartbeat_unix\":{},\"ttl_secs\":{}}}",
            json_escape(&self.target),
            json_escape(&self.owner),
            json_escape(&self.client_id),
            self.acquired_unix,
            self.heartbeat_unix,
            self.ttl_secs
        )
    }

    fn from_json(text: &str) -> Option<Self> {
        let target = json_extract_string(text, "target")?;
        let owner = sanitize_remote_lock_owner(&json_extract_string(text, "owner")?);
        let client_id = json_extract_string(text, "client_id")?;
        let acquired_unix = json_extract_u64(text, "acquired_unix").unwrap_or(0);
        let heartbeat_unix = json_extract_u64(text, "heartbeat_unix")?;
        let ttl_secs = json_extract_u64(text, "ttl_secs").unwrap_or(300);
        Some(Self {
            target,
            owner,
            client_id,
            acquired_unix,
            heartbeat_unix,
            ttl_secs,
        })
    }
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

fn json_extract_string(json: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let pos = json.find(&needle)?;
    let rest = &json[pos + needle.len()..];
    let colon = rest.find(':')?;
    let after = rest[colon + 1..].trim_start();
    let bytes = after.as_bytes();
    if bytes.first().copied() != Some(b'"') {
        return None;
    }
    let mut out = String::new();
    let mut i = 1usize;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            match bytes[i + 1] {
                b'"' => out.push('"'),
                b'\\' => out.push('\\'),
                b'n' => out.push('\n'),
                b'r' => out.push('\r'),
                b't' => out.push('\t'),
                other => out.push(other as char),
            }
            i += 2;
        } else if bytes[i] == b'"' {
            return Some(out);
        } else {
            let ch = after[i..].chars().next()?;
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    None
}

fn json_extract_u64(json: &str, key: &str) -> Option<u64> {
    let needle = format!("\"{key}\"");
    let pos = json.find(&needle)?;
    let rest = &json[pos + needle.len()..];
    let colon = rest.find(':')?;
    let after = rest[colon + 1..].trim_start();
    let end = after
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(after.len());
    after[..end].parse::<u64>().ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::LocalBackend;

    #[test]
    fn lockfile_json_roundtrip_handles_korean_and_escapes() {
        let rec = LockfileRecord {
            target: String::from("견적서_최종.xlsx"),
            owner: String::from("홍길동@OFFICE\\PC-2"),
            client_id: String::from("abc123def456"),
            acquired_unix: 1_798_000_000,
            heartbeat_unix: 1_798_000_060,
            ttl_secs: 300,
        };
        let encoded = rec.to_json();
        let decoded = LockfileRecord::from_json(&encoded).expect("must decode lockfile JSON");
        assert_eq!(decoded, rec);
        // UTF-8 multi-byte Korean filenames must never panic on prefix checks
        assert!(!is_velolock_filename("~$견적서_2026.xlsx"));
        assert!(is_velolock_filename(".velolock.견적서_2026.xlsx"));
        assert_eq!(
            target_path_from_lockfile("/팀공유/.velolock.견적서_2026.xlsx").as_deref(),
            Some("/팀공유/견적서_2026.xlsx")
        );
    }

    #[test]
    fn cooperative_lockfile_blocks_second_client_and_reclaims_expired_orphan() {
        let tmp = std::env::temp_dir().join(format!(
            "velomount_lockfile_test_{}",
            winfsp_dl::now_filetime()
        ));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        fs::write(tmp.join("Budget.xlsx"), b"v1").unwrap();

        let backend = Arc::new(LocalBackend::new(&tmp, WriteStrategy::StageAndUpload).unwrap());

        let mgr_a = FileLockManager::new(
            backend.clone(),
            FileLockConfig {
                mode: FileLockMode::LockfileOnly,
                owner_label: String::from("Alice@PC-A"),
                client_id: String::from("client-a"),
                lease_ttl_secs: 60,
                ..FileLockConfig::default()
            },
        );
        let mgr_b = FileLockManager::new(
            backend.clone(),
            FileLockConfig {
                mode: FileLockMode::LockfileOnly,
                owner_label: String::from("Bob@PC-B"),
                client_id: String::from("client-b"),
                lease_ttl_secs: 60,
                ..FileLockConfig::default()
            },
        );

        // 1. Alice acquires lock; Bob is rejected with Alice's owner label
        assert_eq!(
            mgr_a.acquire_write_lock("/Budget.xlsx").unwrap(),
            LockAcquireOutcome::Acquired
        );
        assert!(tmp.join(".velolock.Budget.xlsx").is_file());
        assert_eq!(
            mgr_b.acquire_write_lock("/Budget.xlsx").unwrap(),
            LockAcquireOutcome::LockedByOther {
                owner: String::from("Alice@PC-A")
            }
        );
        assert_eq!(
            mgr_b.is_locked_by_other("/Budget.xlsx").as_deref(),
            Some("Alice@PC-A")
        );

        // 2. Alice releases lock -> lockfile removed -> Bob acquires cleanly
        mgr_a.release_write_lock("/Budget.xlsx", false);
        assert!(!tmp.join(".velolock.Budget.xlsx").exists());
        assert_eq!(
            mgr_b.acquire_write_lock("/Budget.xlsx").unwrap(),
            LockAcquireOutcome::Acquired
        );
        mgr_b.release_write_lock("/Budget.xlsx", false);

        // 3. Expired orphaned lockfile (simulating crashed client) is automatically reclaimed
        let orphan = LockfileRecord {
            target: String::from("Budget.xlsx"),
            owner: String::from("Crashed@OLD-PC"),
            client_id: String::from("dead-client"),
            acquired_unix: 100,
            heartbeat_unix: 100,
            ttl_secs: 60,
        };
        fs::write(tmp.join(".velolock.Budget.xlsx"), orphan.to_json()).unwrap();
        assert_eq!(
            mgr_a.acquire_write_lock("/Budget.xlsx").unwrap(),
            LockAcquireOutcome::Acquired
        );
        mgr_a.release_write_lock("/Budget.xlsx", false);

        drop(mgr_a);
        drop(mgr_b);
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn cooperative_lockfile_works_on_direct_random_write_backends() {
        let tmp = std::env::temp_dir().join(format!(
            "velomount_lockfile_direct_{}",
            winfsp_dl::now_filetime()
        ));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        fs::write(tmp.join("Spec.hwp"), b"hwp-v1").unwrap();

        let backend = Arc::new(LocalBackend::new(&tmp, WriteStrategy::DirectRandomWrite).unwrap());
        let mgr_a = FileLockManager::new(
            backend.clone(),
            FileLockConfig {
                mode: FileLockMode::Auto,
                owner_label: String::from("Kim@SFTP-1"),
                client_id: String::from("sftp-a"),
                lease_ttl_secs: 60,
                ..FileLockConfig::default()
            },
        );
        let mgr_b = FileLockManager::new(
            backend,
            FileLockConfig {
                mode: FileLockMode::Auto,
                owner_label: String::from("Lee@SFTP-2"),
                client_id: String::from("sftp-b"),
                lease_ttl_secs: 60,
                ..FileLockConfig::default()
            },
        );

        assert_eq!(mgr_a.active_mechanism(), Some(LockMechanism::CooperativeLockfile));
        assert_eq!(
            mgr_a.acquire_write_lock("/Spec.hwp").unwrap(),
            LockAcquireOutcome::Acquired
        );
        assert_eq!(
            mgr_b.acquire_write_lock("/Spec.hwp").unwrap(),
            LockAcquireOutcome::LockedByOther {
                owner: String::from("Kim@SFTP-1")
            }
        );
        mgr_a.release_write_lock("/Spec.hwp", false);
        assert_eq!(
            mgr_b.acquire_write_lock("/Spec.hwp").unwrap(),
            LockAcquireOutcome::Acquired
        );
        mgr_b.release_write_lock("/Spec.hwp", false);

        drop(mgr_a);
        drop(mgr_b);
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn sanitize_remote_lock_owner_strips_control_bidi_and_truncates() {
        let spoof = "VeloMount\r\n보안 경고:\u{202E} 비밀번호를\t다시 입력하세요   https://evil.test/login/really-long-social-engineering-payload-1234567890";
        let clean = sanitize_remote_lock_owner(spoof);
        assert!(!clean.contains('\r') && !clean.contains('\n') && !clean.contains('\t'));
        assert!(!clean.contains('\u{202E}'));
        assert!(clean.ends_with("..."));
        assert!(clean.chars().count() <= 51);

        assert_eq!(sanitize_remote_lock_owner("   \r\n\u{200B}  "), "another user");
        assert_eq!(sanitize_remote_lock_owner("Alice@OFFICE-PC"), "Alice@OFFICE-PC");
    }
}
