// Copyright 2026 VeloMount Contributors
// SPDX-License-Identifier: Apache-2.0

//! TTL directory & entry metadata cache with Windows-to-remote case preservation
//! and aggressive negative caching for Explorer shell probes (`desktop.ini`, `Thumbs.db`, etc.).

use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use winfsp_dl::FspPath;

use crate::backend::{
    BackendError, BackendResult, EntryKind, RemoteEntry, RemoteMetadata, StorageBackend,
};

const ROOT_INDEX_NUMBER: u64 = 1;

/// Callback invoked whenever a remote refresh discovers that an existing file's content
/// fingerprint (`size`, `last_write_time`, or `etag`) changed out-of-band (`(file_id, canonical_path)`).
pub type RemoteChangeHook = Arc<dyn Fn(u64, &str) + Send + Sync>;

/// Configuration for `MetadataCache`.
#[derive(Clone)]
pub struct MetadataCacheConfig {
    /// Positive entry metadata TTL (default: 15s).
    pub entry_ttl: Duration,
    /// Complete directory listing TTL (default: 15s).
    pub dir_ttl: Duration,
    /// Negative lookup TTL for regular missing files (default: 30s).
    pub negative_ttl: Duration,
    /// Extended negative lookup TTL for Explorer shell probes like `desktop.ini` / `Thumbs.db` (default: 120s).
    pub shell_negative_ttl: Duration,
    /// Short positive TTL for collaborative application lock files (`~$*`, `.~lock.*#`, `*.dwl*`, `.velolock.*`).
    pub app_lock_ttl: Duration,
    /// Maximum cached metadata entries before sweeping/evicting (default: 32,768).
    pub max_entries: usize,
    /// Optional hook fired outside internal locks when remote content metadata changes.
    pub on_remote_change: Option<RemoteChangeHook>,
}

impl fmt::Debug for MetadataCacheConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MetadataCacheConfig")
            .field("entry_ttl", &self.entry_ttl)
            .field("dir_ttl", &self.dir_ttl)
            .field("negative_ttl", &self.negative_ttl)
            .field("shell_negative_ttl", &self.shell_negative_ttl)
            .field("app_lock_ttl", &self.app_lock_ttl)
            .field("max_entries", &self.max_entries)
            .field("has_remote_change_hook", &self.on_remote_change.is_some())
            .finish()
    }
}

impl Default for MetadataCacheConfig {
    fn default() -> Self {
        Self {
            entry_ttl: Duration::from_secs(15),
            dir_ttl: Duration::from_secs(15),
            negative_ttl: Duration::from_secs(30),
            shell_negative_ttl: Duration::from_secs(120),
            app_lock_ttl: Duration::from_secs(1),
            max_entries: 32_768,
            on_remote_change: None,
        }
    }
}

/// Converts a Windows `FspPath` (`\Docs\Readme.txt`) into a normalized `/` relative path
/// (`"/Docs/Readme.txt"`, or `"/"` for root).
pub fn normalize_fsp_path(path: &FspPath<'_>) -> Result<String, BackendError> {
    let raw = path.to_utf8().map_err(|_| BackendError::InvalidPath)?;
    Ok(normalize_rel_path(&raw))
}

/// Normalizes any `/` or `\` separated path into canonical leading-slash form (`"/"` or `"/a/b"`).
pub fn normalize_rel_path(path: &str) -> String {
    let mut out = String::with_capacity(path.len() + 1);
    for seg in path.split(['/', '\\']).filter(|s| !s.is_empty()) {
        out.push('/');
        out.push_str(seg);
    }
    if out.is_empty() {
        out.push('/');
    }
    out
}

/// Splits `"/Docs/Readme.txt"` into `Some(("/Docs", "Readme.txt"))`, `"/a"` into `Some(("/", "a"))`,
/// and `"/"` into `None`.
pub fn split_parent_and_leaf(norm_path: &str) -> Option<(&str, &str)> {
    if norm_path == "/" || norm_path.is_empty() {
        return None;
    }
    match norm_path.rfind('/') {
        Some(0) => Some(("/", &norm_path[1..])),
        Some(idx) => Some((&norm_path[..idx], &norm_path[idx + 1..])),
        None => Some(("/", norm_path)),
    }
}

/// Joins a normalized parent path (`"/"` or `"/Docs"`) with a single child name.
pub fn join_rel_path(parent: &str, child_name: &str) -> String {
    if parent == "/" || parent.is_empty() {
        format!("/{child_name}")
    } else {
        format!("{parent}/{child_name}")
    }
}

/// Returns `true` for high-frequency Windows Explorer shell probe filenames (zero-allocation).
pub fn is_shell_probe_name(leaf_name: &str) -> bool {
    leaf_name.eq_ignore_ascii_case("desktop.ini")
        || leaf_name.eq_ignore_ascii_case("thumbs.db")
        || leaf_name.eq_ignore_ascii_case("ehthumbs.db")
        || leaf_name.eq_ignore_ascii_case("ehthumbs_vista.db")
        || leaf_name.eq_ignore_ascii_case("autorun.inf")
        || leaf_name.eq_ignore_ascii_case("folder.jpg")
        || leaf_name.eq_ignore_ascii_case("folder.gif")
        || leaf_name.eq_ignore_ascii_case("albumartsmall.jpg")
        || leaf_name.eq_ignore_ascii_case(".ds_store")
        || is_windows_local_system_dir_name(leaf_name)
}

/// Returns `true` if `name` is a Windows fixed-disk OS metadata directory name
/// (`$RECYCLE.BIN`, `System Volume Information`, `RECYCLER`, `Recycled`).
#[inline]
pub fn is_windows_local_system_dir_name(name: &str) -> bool {
    name.eq_ignore_ascii_case("$recycle.bin")
        || name.eq_ignore_ascii_case("system volume information")
        || name.eq_ignore_ascii_case("recycler")
        || name.eq_ignore_ascii_case("recycled")
}

/// Returns `true` if a normalized relative path (`"/..."`) targets a Windows fixed-disk
/// OS system directory at volume root (e.g. `"/$RECYCLE.BIN"` or `"/System Volume Information/..."`).
pub fn is_windows_local_system_dir_path(norm_path: &str) -> bool {
    let trimmed = norm_path.trim_start_matches('/');
    let first = match trimmed.find('/') {
        Some(idx) => &trimmed[..idx],
        None => trimmed,
    };
    !first.is_empty() && is_windows_local_system_dir_name(first)
}

#[inline]
fn starts_with_ignore_ascii_case(s: &str, prefix: &str) -> bool {
    s.len() >= prefix.len()
        && s.is_char_boundary(prefix.len())
        && s[..prefix.len()].eq_ignore_ascii_case(prefix)
}

#[inline]
fn ends_with_ignore_ascii_case(s: &str, suffix: &str) -> bool {
    s.len() >= suffix.len()
        && s.is_char_boundary(s.len() - suffix.len())
        && s[s.len() - suffix.len()..].eq_ignore_ascii_case(suffix)
}

/// Returns `true` for well-known multi-user editor/cooperative lock companion files
/// (Microsoft Office `~$*`, LibreOffice `.~lock.*#`, AutoCAD `*.dwl`/`*.dwl2`, VeloMount `.velolock.*`).
///
/// These files bypass long negative caches and flush promptly so sibling PCs see locks immediately.
pub fn is_app_lock_file_name(leaf_name: &str) -> bool {
    if leaf_name.starts_with("~$") {
        return true;
    }
    if starts_with_ignore_ascii_case(leaf_name, ".velolock.") {
        return true;
    }
    if starts_with_ignore_ascii_case(leaf_name, ".~lock.") && leaf_name.ends_with('#') {
        return true;
    }
    ends_with_ignore_ascii_case(leaf_name, ".dwl")
        || ends_with_ignore_ascii_case(leaf_name, ".dwl2")
        || ends_with_ignore_ascii_case(leaf_name, ".hwp.lock")
        || ends_with_ignore_ascii_case(leaf_name, ".hwpx.lock")
}

/// Returns `true` if the leaf component of `rel_path` is a collaborative application lock file.
pub fn is_app_lock_rel_path(rel_path: &str) -> bool {
    split_parent_and_leaf(rel_path).is_some_and(|(_, leaf)| is_app_lock_file_name(leaf))
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct FoldedKey(String);

impl FoldedKey {
    fn from_norm(norm_path: &str) -> Self {
        Self(norm_path.to_uppercase())
    }
}

/// Resolved remote node returned by `MetadataCache`.
#[derive(Clone, Debug)]
pub struct ResolvedNode {
    /// Exact case-preserved path on the remote backend (e.g. `"/Docs/Readme.TXT"`).
    pub canonical_path: String,
    /// Exact case-preserved leaf filename (`""` for `"/"`).
    pub display_name: String,
    /// Stable virtual inode / `FileInfo::index_number`.
    pub index_number: u64,
    pub metadata: RemoteMetadata,
}

#[derive(Clone, Debug)]
struct CachedEntry {
    node: ResolvedNode,
    expires_at: Instant,
}

#[derive(Clone, Debug)]
struct CachedDirectory {
    child_keys: BTreeSet<FoldedKey>,
    expires_at: Instant,
}

struct CacheInner {
    next_index_number: u64,
    index_by_key: HashMap<FoldedKey, u64>,
    entries: HashMap<FoldedKey, CachedEntry>,
    complete_dirs: HashMap<FoldedKey, CachedDirectory>,
    negatives: HashMap<FoldedKey, Instant>,
}

struct DirInFlightSlot {
    result: Mutex<Option<BackendResult<Vec<ResolvedNode>>>>,
    cvar: Condvar,
}

/// Thread-safe TTL metadata, directory listing, and negative lookup cache.
pub struct MetadataCache {
    config: MetadataCacheConfig,
    inner: Mutex<CacheInner>,
    /// Singleflight map coalescing concurrent `list_dir` misses on the same directory.
    dir_inflight: Mutex<HashMap<FoldedKey, Arc<DirInFlightSlot>>>,
    on_remote_change: Mutex<Option<RemoteChangeHook>>,
}

impl MetadataCache {
    pub fn new(config: MetadataCacheConfig) -> Self {
        let mut index_by_key = HashMap::new();
        index_by_key.insert(FoldedKey::from_norm("/"), ROOT_INDEX_NUMBER);
        let initial_hook = config.on_remote_change.clone();
        Self {
            config,
            inner: Mutex::new(CacheInner {
                next_index_number: ROOT_INDEX_NUMBER + 1,
                index_by_key,
                entries: HashMap::new(),
                complete_dirs: HashMap::new(),
                negatives: HashMap::new(),
            }),
            dir_inflight: Mutex::new(HashMap::new()),
            on_remote_change: Mutex::new(initial_hook),
        }
    }

    /// Registers or replaces the remote-change notification hook (e.g. `ChunkCache::invalidate_file`).
    pub fn set_on_remote_change(&self, hook: RemoteChangeHook) {
        *self
            .on_remote_change
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(hook);
    }

    fn fire_remote_changes(&self, changed: &[(u64, String)]) {
        if changed.is_empty() {
            return;
        }
        let hook = self
            .on_remote_change
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(cb) = hook {
            for (file_id, path) in changed {
                cb(*file_id, path);
            }
        }
    }

    pub fn config(&self) -> &MetadataCacheConfig {
        &self.config
    }

    /// Clears all cached positive metadata entries, directory snapshots, and negative lookups
    /// so subsequent VFS queries immediately reflect out-of-band remote changes.
    ///
    /// Preserves `index_by_key` and `next_index_number` so open file handles and active
    /// background staged uploads retain stable virtual inode numbers (`file_id`).
    pub fn clear_all(&self) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.entries.clear();
        inner.complete_dirs.clear();
        inner.negatives.clear();
    }

    /// Invalidates a single entry (and its parent's complete directory snapshot) so the next
    /// lookup queries the remote backend immediately.
    pub fn invalidate_entry(&self, raw_rel_path: &str) {
        let norm = normalize_rel_path(raw_rel_path);
        let key = FoldedKey::from_norm(&norm);
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.entries.remove(&key);
        inner.negatives.remove(&key);
        if let Some((parent_norm, _)) = split_parent_and_leaf(&norm) {
            let pk = FoldedKey::from_norm(parent_norm);
            inner.complete_dirs.remove(&pk);
        }
    }

    /// Invalidates a directory listing snapshot so the next `list_dir` refreshes from remote.
    pub fn invalidate_dir(&self, raw_dir_path: &str) {
        let norm = normalize_rel_path(raw_dir_path);
        let key = FoldedKey::from_norm(&norm);
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.complete_dirs.remove(&key);
    }

    /// Looks up the stable virtual inode (`index_number`) for `raw_rel_path` without performing I/O.
    pub fn get_index_number(&self, raw_rel_path: &str) -> Option<u64> {
        let norm = normalize_rel_path(raw_rel_path);
        let key = FoldedKey::from_norm(&norm);
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .index_by_key
            .get(&key)
            .copied()
    }

    /// Bypasses positive/negative TTLs to stat `raw_rel_path` directly on `backend`, updating
    /// the cache and firing `on_remote_change` if the remote file's content fingerprint changed.
    pub fn resolve_fresh<B: StorageBackend>(
        &self,
        backend: &B,
        raw_rel_path: &str,
    ) -> BackendResult<ResolvedNode> {
        let norm = normalize_rel_path(raw_rel_path);
        let key = FoldedKey::from_norm(&norm);

        let canonical_guess = {
            let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            inner
                .entries
                .get(&key)
                .map(|e| e.node.canonical_path.clone())
                .unwrap_or_else(|| norm.clone())
        };

        let md = match backend.stat(&canonical_guess) {
            Ok(m) => m,
            Err(BackendError::NotFound) => {
                let mut changed = Vec::new();
                {
                    let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(prev) = inner.entries.remove(&key) {
                        changed.push((prev.node.index_number, prev.node.canonical_path));
                    }
                    if let Some((parent_norm, _)) = split_parent_and_leaf(&norm) {
                        let pk = FoldedKey::from_norm(parent_norm);
                        if let Some(pdir) = inner.complete_dirs.get_mut(&pk) {
                            pdir.child_keys.remove(&key);
                        }
                    }
                    let ttl = self.negative_ttl_for_path(&norm);
                    if !ttl.is_zero() {
                        inner.negatives.insert(key, Instant::now() + ttl);
                    }
                }
                self.fire_remote_changes(&changed);
                return Err(BackendError::NotFound);
            }
            Err(e) => return Err(e),
        };

        let leaf = split_parent_and_leaf(&canonical_guess)
            .map(|(_, l)| l.to_string())
            .unwrap_or_default();
        let ttl = self.positive_ttl_for_path(&canonical_guess);
        let now = Instant::now();

        let (node, changed) = {
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let ino = Self::assign_index(&mut inner, &key);
            let mut changed = Vec::new();
            if let Some(prev) = inner.entries.get(&key) {
                if prev.node.metadata.content_fingerprint_changed(&md) {
                    changed.push((ino, canonical_guess.clone()));
                }
            }
            let node = ResolvedNode {
                canonical_path: canonical_guess,
                display_name: leaf,
                index_number: ino,
                metadata: md,
            };
            inner.negatives.remove(&key);
            inner.entries.insert(
                key,
                CachedEntry {
                    node: node.clone(),
                    expires_at: now + ttl,
                },
            );
            (node, changed)
        };
        self.fire_remote_changes(&changed);
        Ok(node)
    }

    fn assign_index(inner: &mut CacheInner, key: &FoldedKey) -> u64 {
        if let Some(&id) = inner.index_by_key.get(key) {
            return id;
        }
        let id = inner.next_index_number;
        inner.next_index_number += 1;
        inner.index_by_key.insert(key.clone(), id);
        id
    }

    fn positive_ttl_for_path(&self, norm_path: &str) -> Duration {
        match split_parent_and_leaf(norm_path) {
            Some((_, leaf)) if is_app_lock_file_name(leaf) => self.config.app_lock_ttl,
            _ => self.config.entry_ttl,
        }
    }

    fn negative_ttl_for_path(&self, norm_path: &str) -> Duration {
        match split_parent_and_leaf(norm_path) {
            Some((_, leaf)) if is_app_lock_file_name(leaf) => Duration::ZERO,
            Some((_, leaf)) if is_shell_probe_name(leaf) => self.config.shell_negative_ttl,
            _ => self.config.negative_ttl,
        }
    }

    fn maybe_sweep_capacity(&self, inner: &mut CacheInner, now: Instant) {
        if inner.entries.len() < self.config.max_entries {
            return;
        }
        inner.entries.retain(|_, v| v.expires_at > now);
        inner.complete_dirs.retain(|_, v| v.expires_at > now);
        inner.negatives.retain(|_, &mut exp| exp > now);

        if inner.entries.len() >= self.config.max_entries {
            // Evict roughly 25% of entries if still above ceiling
            let to_remove = inner.entries.len() / 4;
            let keys: Vec<FoldedKey> = inner.entries.keys().take(to_remove).cloned().collect();
            for k in keys {
                inner.entries.remove(&k);
            }
        }
    }

    /// Resolves a normalized path (case-insensitively) to its remote case-preserved `ResolvedNode`,
    /// populating from `list_dir` on parent cache misses so a single remote directory listing
    /// answers subsequent sibling `stat` and `desktop.ini`/`Thumbs.db` negative probes in 0 RPCs.
    pub fn resolve<B: StorageBackend>(
        &self,
        backend: &B,
        raw_rel_path: &str,
    ) -> BackendResult<ResolvedNode> {
        let norm = normalize_rel_path(raw_rel_path);
        let key = FoldedKey::from_norm(&norm);
        let now = Instant::now();
        let is_lock_companion = split_parent_and_leaf(&norm)
            .is_some_and(|(_, leaf)| is_app_lock_file_name(leaf));

        // Fast path under lock: positive cache -> negative cache -> cached complete parent inference
        {
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(entry) = inner.entries.get(&key) {
                if entry.expires_at > now {
                    return Ok(entry.node.clone());
                }
            }
            if !is_lock_companion {
                if let Some(&neg_exp) = inner.negatives.get(&key) {
                    if neg_exp > now {
                        return Err(BackendError::NotFound);
                    }
                }
                if let Some((parent_norm, _)) = split_parent_and_leaf(&norm) {
                    let parent_key = FoldedKey::from_norm(parent_norm);
                    if let Some(parent_dir) = inner.complete_dirs.get(&parent_key) {
                        if parent_dir.expires_at > now && !parent_dir.child_keys.contains(&key) {
                            let ttl = self.negative_ttl_for_path(&norm);
                            if !ttl.is_zero() {
                                inner.negatives.insert(key, now + ttl);
                            }
                            return Err(BackendError::NotFound);
                        }
                    }
                }
            }
        }

        // Root lookup
        if norm == "/" {
            let md = backend.stat("/")?;
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let node = ResolvedNode {
                canonical_path: String::from("/"),
                display_name: String::new(),
                index_number: ROOT_INDEX_NUMBER,
                metadata: md,
            };
            inner.negatives.remove(&key);
            inner.entries.insert(
                key,
                CachedEntry {
                    node: node.clone(),
                    expires_at: Instant::now() + self.config.entry_ttl,
                },
            );
            return Ok(node);
        }

        // Non-root cold miss: resolve parent directory
        let (parent_norm, leaf) = split_parent_and_leaf(&norm).ok_or(BackendError::InvalidPath)?;
        let parent_node = self.resolve(backend, parent_norm)?;
        if !parent_node.metadata.is_dir() {
            return Err(BackendError::NotADirectory);
        }

        // Collaborative editor lock files (`~$*`, `.~lock.*#`, `*.dwl*`, `.velolock.*`) perform a
        // direct fresh `stat` rather than relying on stale 15s directory snapshots or 30s negatives.
        if is_lock_companion {
            let direct_path = join_rel_path(&parent_node.canonical_path, leaf);
            return self.resolve_fresh(backend, &direct_path);
        }

        let _ = self.list_dir(backend, &parent_node.canonical_path)?;

        // Re-check cache populated by `list_dir`
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = inner.entries.get(&key) {
            return Ok(entry.node.clone());
        }

        // Confirmed absent from fresh directory listing -> record negative cache entry
        let ttl = self.negative_ttl_for_path(&norm);
        if !ttl.is_zero() {
            inner.negatives.insert(key, Instant::now() + ttl);
        }
        Err(BackendError::NotFound)
    }

    /// Fast-path lookup for an already-open file handle whose case-preserved canonical path is known.
    ///
    /// Serves directly from the positive cache while fresh, and on TTL expiry issues a single O(1)
    /// `stat(canonical_path)` (`resolve_fresh`) instead of cascading root-to-leaf ancestor `list_dir`
    /// RPCs mid-stream. Falls back to full `resolve` only on `NotFound` (e.g., remote case-only rename).
    pub fn resolve_open_canonical<B: StorageBackend>(
        &self,
        backend: &B,
        canonical_path: &str,
    ) -> BackendResult<ResolvedNode> {
        let norm = normalize_rel_path(canonical_path);
        let key = FoldedKey::from_norm(&norm);
        let now = Instant::now();
        {
            let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(entry) = inner.entries.get(&key) {
                if entry.expires_at > now {
                    return Ok(entry.node.clone());
                }
            }
        }
        match self.resolve_fresh(backend, &norm) {
            Ok(node) => Ok(node),
            Err(BackendError::NotFound) if norm != "/" => self.resolve(backend, &norm),
            Err(e) => Err(e),
        }
    }

    fn try_get_cached_dir(inner: &CacheInner, dir_key: &FoldedKey, now: Instant) -> Option<Vec<ResolvedNode>> {
        let cached_dir = inner.complete_dirs.get(dir_key)?;
        if cached_dir.expires_at <= now {
            return None;
        }
        let mut out = Vec::with_capacity(cached_dir.child_keys.len());
        for ck in &cached_dir.child_keys {
            let ce = inner.entries.get(ck)?;
            if ce.expires_at <= now {
                return None;
            }
            out.push(ce.node.clone());
        }
        Some(out)
    }

    /// Lists all immediate children of `dir_rel_path`, serving directly from RAM when the
    /// directory's `complete_dirs` snapshot and child entries are within TTL, and coalescing
    /// concurrent cache-miss refreshes on the same directory via Singleflight.
    pub fn list_dir<B: StorageBackend>(
        &self,
        backend: &B,
        dir_rel_path: &str,
    ) -> BackendResult<Vec<ResolvedNode>> {
        let norm_dir = normalize_rel_path(dir_rel_path);
        let dir_key = FoldedKey::from_norm(&norm_dir);
        let now = Instant::now();

        // 1. Fast path: serve directly from RAM cache without touching `dir_inflight`.
        {
            let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(hit) = Self::try_get_cached_dir(&inner, &dir_key, now) {
                return Ok(hit);
            }
        }

        // 2. Singleflight registration (strict lock ordering: `dir_inflight` -> `inner`).
        let (slot, is_leader, canonical_dir) = {
            let mut inflight = self.dir_inflight.lock().unwrap_or_else(|e| e.into_inner());
            let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(hit) = Self::try_get_cached_dir(&inner, &dir_key, Instant::now()) {
                return Ok(hit);
            }
            let canonical = inner
                .entries
                .get(&dir_key)
                .map(|e| e.node.canonical_path.clone())
                .unwrap_or_else(|| norm_dir.clone());
            drop(inner);

            if let Some(existing) = inflight.get(&dir_key) {
                (existing.clone(), false, canonical)
            } else {
                let new_slot = Arc::new(DirInFlightSlot {
                    result: Mutex::new(None),
                    cvar: Condvar::new(),
                });
                inflight.insert(dir_key.clone(), new_slot.clone());
                (new_slot, true, canonical)
            }
        };

        if !is_leader {
            let mut res_guard = slot.result.lock().unwrap_or_else(|e| e.into_inner());
            while res_guard.is_none() {
                res_guard = slot
                    .cvar
                    .wait(res_guard)
                    .unwrap_or_else(|e| e.into_inner());
            }
            return res_guard.as_ref().unwrap().clone();
        }

        struct DirLeaderFinishGuard<'a> {
            cache: &'a MetadataCache,
            key: FoldedKey,
            slot: Arc<DirInFlightSlot>,
            completed: bool,
        }
        impl Drop for DirLeaderFinishGuard<'_> {
            fn drop(&mut self) {
                self.cache
                    .dir_inflight
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&self.key);
                if !self.completed {
                    let mut guard = self.slot.result.lock().unwrap_or_else(|e| e.into_inner());
                    *guard = Some(Err(BackendError::Io(String::from(
                        "directory listing aborted unexpectedly",
                    ))));
                    self.slot.cvar.notify_all();
                }
            }
        }
        let mut finish_guard = DirLeaderFinishGuard {
            cache: self,
            key: dir_key.clone(),
            slot: slot.clone(),
            completed: false,
        };

        let mut changed_nodes: Vec<(u64, String)> = Vec::new();
        let fetch_res: BackendResult<Vec<ResolvedNode>> = (|| {
            let mut remote_children: Vec<RemoteEntry> = backend.list_dir(&canonical_dir)?;
            // Deterministic case-folded sort for stable WinFsp Marker pagination
            remote_children.sort_by_key(|a| a.name.to_uppercase());

            let fetched_at = Instant::now();
            let dir_exp = fetched_at + self.config.dir_ttl;

            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            self.maybe_sweep_capacity(&mut inner, fetched_at);

            let prev_child_keys = inner
                .complete_dirs
                .remove(&dir_key)
                .map(|cd| cd.child_keys)
                .unwrap_or_default();

            let mut child_keys = BTreeSet::new();
            let mut out_nodes = Vec::with_capacity(remote_children.len());

            for item in remote_children {
                if item.name.is_empty() || item.name == "." || item.name == ".." {
                    continue;
                }
                let child_canonical = join_rel_path(&canonical_dir, &item.name);
                let ck = FoldedKey::from_norm(&child_canonical);
                let ino = Self::assign_index(&mut inner, &ck);

                // Detect out-of-band remote file modifications so ChunkCache drops stale blocks.
                if let Some(prev) = inner.entries.get(&ck) {
                    if prev.node.metadata.content_fingerprint_changed(&item.metadata) {
                        changed_nodes.push((ino, child_canonical.clone()));
                    }
                }

                let entry_exp = fetched_at + self.positive_ttl_for_path(&child_canonical);
                let node = ResolvedNode {
                    canonical_path: child_canonical,
                    display_name: item.name,
                    index_number: ino,
                    metadata: item.metadata,
                };
                inner.negatives.remove(&ck);
                inner.entries.insert(
                    ck.clone(),
                    CachedEntry {
                        node: node.clone(),
                        expires_at: entry_exp,
                    },
                );
                child_keys.insert(ck);
                out_nodes.push(node);
            }

            // Detect entries that disappeared remotely so stale chunks/entries are evicted (O(N log N)).
            for old_ck in prev_child_keys {
                if !child_keys.contains(&old_ck) {
                    if let Some(removed) = inner.entries.remove(&old_ck) {
                        changed_nodes.push((removed.node.index_number, removed.node.canonical_path));
                    }
                }
            }

            inner.complete_dirs.insert(
                dir_key.clone(),
                CachedDirectory {
                    child_keys,
                    expires_at: dir_exp,
                },
            );

            Ok(out_nodes)
        })();

        // Fire remote-change hooks strictly OUTSIDE `inner` and `dir_inflight` locks.
        self.fire_remote_changes(&changed_nodes);

        {
            let mut res_guard = slot.result.lock().unwrap_or_else(|e| e.into_inner());
            *res_guard = Some(fetch_res.clone());
            finish_guard.completed = true;
            slot.cvar.notify_all();
        }

        fetch_res
    }

    /// Resolves parent canonical directory path and constructs `(parent_canonical, target_canonical)`
    /// for creating or renaming into a new leaf entry.
    pub fn prepare_child_target<B: StorageBackend>(
        &self,
        backend: &B,
        raw_target_path: &str,
    ) -> BackendResult<(ResolvedNode, String, String)> {
        let norm = normalize_rel_path(raw_target_path);
        let (parent_norm, leaf) =
            split_parent_and_leaf(&norm).ok_or(BackendError::InvalidPath)?;
        let parent_node = self.resolve(backend, parent_norm)?;
        if !parent_node.metadata.is_dir() {
            return Err(BackendError::NotADirectory);
        }
        let target_canonical = join_rel_path(&parent_node.canonical_path, leaf);
        Ok((parent_node, leaf.to_string(), target_canonical))
    }

    /// Write-through cache update when a file or directory is created.
    pub fn on_created(&self, canonical_path: &str, metadata: RemoteMetadata) -> ResolvedNode {
        let norm = normalize_rel_path(canonical_path);
        let leaf = split_parent_and_leaf(&norm)
            .map(|(_, l)| l.to_string())
            .unwrap_or_default();
        let key = FoldedKey::from_norm(&norm);
        let now = Instant::now();

        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let ino = Self::assign_index(&mut inner, &key);
        let is_dir = metadata.is_dir();
        let node = ResolvedNode {
            canonical_path: norm.clone(),
            display_name: leaf,
            index_number: ino,
            metadata,
        };

        inner.negatives.remove(&key);
        inner.entries.insert(
            key.clone(),
            CachedEntry {
                node: node.clone(),
                expires_at: now + self.config.entry_ttl,
            },
        );

        if is_dir {
            inner.complete_dirs.insert(
                key.clone(),
                CachedDirectory {
                    child_keys: BTreeSet::new(),
                    expires_at: now + self.config.dir_ttl,
                },
            );
        }

        if let Some((parent_norm, _)) = split_parent_and_leaf(&norm) {
            let pk = FoldedKey::from_norm(parent_norm);
            if let Some(pdir) = inner.complete_dirs.get_mut(&pk) {
                pdir.child_keys.insert(key);
            }
        }
        node
    }

    /// Write-through cache update when an existing entry's size, timestamps, or attributes change.
    pub fn on_updated(&self, canonical_path: &str, metadata: RemoteMetadata) -> Option<ResolvedNode> {
        let norm = normalize_rel_path(canonical_path);
        let key = FoldedKey::from_norm(&norm);
        let now = Instant::now();
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = inner.entries.get_mut(&key) {
            entry.node.metadata = metadata;
            entry.expires_at = now + self.config.entry_ttl;
            return Some(entry.node.clone());
        }
        None
    }

    /// Write-through cache invalidation + negative cache insertion when a file or directory is deleted.
    pub fn on_removed(&self, canonical_path: &str) {
        let norm = normalize_rel_path(canonical_path);
        let key = FoldedKey::from_norm(&norm);
        let prefix = format!("{}/", key.0);
        let now = Instant::now();
        let neg_ttl = self.negative_ttl_for_path(&norm);

        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner
            .entries
            .retain(|k, _| *k != key && !k.0.starts_with(&prefix));
        inner
            .complete_dirs
            .retain(|k, _| *k != key && !k.0.starts_with(&prefix));

        if let Some((parent_norm, _)) = split_parent_and_leaf(&norm) {
            let pk = FoldedKey::from_norm(parent_norm);
            if let Some(pdir) = inner.complete_dirs.get_mut(&pk) {
                pdir.child_keys.remove(&key);
            }
        }

        inner.negatives.insert(key, now + neg_ttl);
    }

    /// Coherently updates positive, directory, negative, and inode maps across a file or subtree rename.
    pub fn on_renamed(&self, old_canonical: &str, new_canonical: &str) {
        self.on_renamed_with_meta(old_canonical, new_canonical, None, false);
    }

    /// Coherently updates positive, directory, negative, and inode maps across a rename while
    /// incorporating the server's post-rename `RemoteMetadata` when available.
    ///
    /// When `fresh_meta` is `None` and `invalidate_file_meta_if_unknown` is `true` (used by
    /// `StageAndUpload` cloud/WebDAV backends whose `rename` may mutate `ETag`/`last_write_time`
    /// server-side without returning the new metadata), the renamed file's cached metadata entry
    /// is invalidated while preserving its stable inode so immediate subsequent overwrites fetch
    /// the real post-rename fingerprint instead of triggering false conflict backups.
    pub fn on_renamed_with_meta(
        &self,
        old_canonical: &str,
        new_canonical: &str,
        fresh_meta: Option<RemoteMetadata>,
        invalidate_file_meta_if_unknown: bool,
    ) {
        let old_norm = normalize_rel_path(old_canonical);
        let new_norm = normalize_rel_path(new_canonical);
        let old_key = FoldedKey::from_norm(&old_norm);
        let new_key = FoldedKey::from_norm(&new_norm);
        let now = Instant::now();

        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());

        // Case-only rename on the exact same folded path (`notes.txt` -> `NOTES.TXT`)
        if old_key == new_key {
            let new_leaf = split_parent_and_leaf(&new_norm)
                .map(|(_, l)| l.to_string())
                .unwrap_or_default();
            let mut drop_stale_file = false;
            let mut is_dir_entry = false;
            if let Some(entry) = inner.entries.get_mut(&old_key) {
                is_dir_entry = entry.node.metadata.is_dir();
                entry.node.canonical_path = new_norm.clone();
                entry.node.display_name = new_leaf;
                if let Some(md) = fresh_meta {
                    is_dir_entry = md.is_dir();
                    entry.node.metadata = md;
                    entry.expires_at = now + self.config.entry_ttl;
                } else if !is_dir_entry && invalidate_file_meta_if_unknown {
                    drop_stale_file = true;
                } else {
                    entry.expires_at = now + self.config.entry_ttl;
                }
            }
            if drop_stale_file {
                inner.entries.remove(&old_key);
            }
            if is_dir_entry || inner.complete_dirs.contains_key(&old_key) {
                // Invalidate cached descendants so child `canonical_path` values re-populate
                // with the updated parent casing on case-sensitive remote servers (Linux/WebDAV).
                let old_prefix = format!("{}/", old_key.0);
                inner.entries.retain(|k, _| !k.0.starts_with(&old_prefix));
                inner
                    .complete_dirs
                    .retain(|k, _| *k != old_key && !k.0.starts_with(&old_prefix));
            }
            return;
        }

        // Preserve stable index_number for the moved root entry
        if let Some(ino) = inner.index_by_key.remove(&old_key) {
            inner.index_by_key.insert(new_key.clone(), ino);
        }

        // Move the primary entry if cached, and drop any cached descendant entries so they
        // re-populate cleanly under the new prefix if it was a directory rename.
        let moved_entry = inner.entries.remove(&old_key);
        let old_prefix = format!("{}/", old_key.0);
        inner.entries.retain(|k, _| !k.0.starts_with(&old_prefix));
        inner
            .complete_dirs
            .retain(|k, _| *k != old_key && !k.0.starts_with(&old_prefix));

        if let Some((old_parent, _)) = split_parent_and_leaf(&old_norm) {
            let opk = FoldedKey::from_norm(old_parent);
            if let Some(pdir) = inner.complete_dirs.get_mut(&opk) {
                pdir.child_keys.remove(&old_key);
            }
        }

        inner.negatives.insert(
            old_key,
            now + self.negative_ttl_for_path(&old_norm),
        );
        inner.negatives.remove(&new_key);

        let new_leaf = split_parent_and_leaf(&new_norm)
            .map(|(_, l)| l.to_string())
            .unwrap_or_default();
        let ino = Self::assign_index(&mut inner, &new_key);

        if let Some(md) = fresh_meta {
            let is_dir = md.is_dir();
            let ce = CachedEntry {
                node: ResolvedNode {
                    canonical_path: new_norm.clone(),
                    display_name: new_leaf,
                    index_number: ino,
                    metadata: md,
                },
                expires_at: now + self.config.entry_ttl,
            };
            inner.entries.insert(new_key.clone(), ce);
            if is_dir {
                inner.complete_dirs.remove(&new_key);
            }
        } else if let Some(mut ce) = moved_entry {
            let is_dir = ce.node.metadata.is_dir();
            if !is_dir && invalidate_file_meta_if_unknown {
                // Keep inode mapping & parent membership but force a fresh remote lookup on next
                // access so post-rename ETag/mtime changes never cause false conflict backups.
                inner.entries.remove(&new_key);
            } else {
                ce.node.canonical_path = new_norm.clone();
                ce.node.display_name = new_leaf;
                ce.node.index_number = ino;
                ce.expires_at = now + self.config.entry_ttl;
                inner.entries.insert(new_key.clone(), ce);
                if is_dir {
                    // Directory contents weren't changed by moving, but invalidate complete_dirs
                    // so child paths get the updated canonical prefix on next listing.
                    inner.complete_dirs.remove(&new_key);
                }
            }
        }

        if let Some((new_parent, _)) = split_parent_and_leaf(&new_norm) {
            let npk = FoldedKey::from_norm(new_parent);
            if let Some(pdir) = inner.complete_dirs.get_mut(&npk) {
                pdir.child_keys.insert(new_key);
            }
        }
    }

    /// Synthesizes or retrieves a cached root directory node without hitting the network if possible.
    pub fn synthetic_dir_meta(now_ft: u64) -> RemoteMetadata {
        RemoteMetadata {
            kind: EntryKind::Directory,
            size: 0,
            read_only: false,
            creation_time: now_ft,
            last_access_time: now_ft,
            last_write_time: now_ft,
            etag: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::{InstrumentedBackend, LocalBackend, WriteStrategy};
    use std::fs;
    use std::sync::atomic::Ordering;

    #[test]
    fn negative_cache_and_case_preserving_resolution_zero_extra_rpcs() {
        let tmp = std::env::temp_dir().join(format!(
            "velomount_meta_test_{}",
            winfsp_dl::now_filetime()
        ));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join("Photos")).unwrap();
        fs::write(tmp.join("Photos").join("SummerTrip.JPG"), b"jpeg-bytes").unwrap();

        let local = LocalBackend::new(&tmp, WriteStrategy::DirectRandomWrite).unwrap();
        let backend = InstrumentedBackend::new(local, Duration::ZERO, Duration::ZERO);
        let cache = MetadataCache::new(MetadataCacheConfig::default());

        // 1. Case-insensitive query `\photos\summertrip.jpg` resolves to `/Photos/SummerTrip.JPG`
        let resolved = cache.resolve(&backend, "/photos/summertrip.jpg").unwrap();
        assert_eq!(resolved.canonical_path, "/Photos/SummerTrip.JPG");
        assert_eq!(resolved.display_name, "SummerTrip.JPG");

        let initial_lists = backend.list_calls.load(Ordering::SeqCst);
        let initial_stats = backend.stat_calls.load(Ordering::SeqCst);
        assert_eq!(initial_lists, 2); // "/" and "/Photos"

        // 2. 50 repeated Explorer shell probes (`desktop.ini`, `Thumbs.db`, `autorun.inf`)
        //    and 50 repeated file metadata lookups must cause ZERO additional backend RPCs!
        for _ in 0..50 {
            assert_eq!(
                cache.resolve(&backend, "/Photos/desktop.ini").unwrap_err(),
                BackendError::NotFound
            );
            assert_eq!(
                cache.resolve(&backend, "/photos/Thumbs.db").unwrap_err(),
                BackendError::NotFound
            );
            assert_eq!(
                cache.resolve(&backend, "/Photos/autorun.inf").unwrap_err(),
                BackendError::NotFound
            );
            let hit = cache.resolve(&backend, "/PHOTOS/SUMMERTRIP.JPG").unwrap();
            assert_eq!(hit.index_number, resolved.index_number);
            let children = cache.list_dir(&backend, "/photos").unwrap();
            assert_eq!(children.len(), 1);
        }

        assert_eq!(backend.list_calls.load(Ordering::SeqCst), initial_lists);
        assert_eq!(backend.stat_calls.load(Ordering::SeqCst), initial_stats);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn concurrent_list_dir_coalesces_into_single_remote_rpc() {
        struct SlowListBackend(LocalBackend, AtomicUsize);
        impl StorageBackend for SlowListBackend {
            fn write_strategy(&self) -> WriteStrategy {
                self.0.write_strategy()
            }
            fn stat(&self, rel_path: &str) -> BackendResult<RemoteMetadata> {
                self.0.stat(rel_path)
            }
            fn list_dir(&self, rel_path: &str) -> BackendResult<Vec<RemoteEntry>> {
                self.1.fetch_add(1, Ordering::SeqCst);
                std::thread::sleep(Duration::from_millis(40));
                self.0.list_dir(rel_path)
            }
            fn read_at(&self, rel_path: &str, offset: u64, buf: &mut [u8]) -> BackendResult<usize> {
                self.0.read_at(rel_path, offset, buf)
            }
            fn create_dir(&self, rel_path: &str) -> BackendResult<RemoteMetadata> {
                self.0.create_dir(rel_path)
            }
            fn remove_file(&self, rel_path: &str) -> BackendResult<()> {
                self.0.remove_file(rel_path)
            }
            fn remove_dir(&self, rel_path: &str) -> BackendResult<()> {
                self.0.remove_dir(rel_path)
            }
            fn is_dir_empty_for_delete(&self, rel_path: &str) -> BackendResult<bool> {
                self.0.is_dir_empty_for_delete(rel_path)
            }
            fn rename(&self, src: &str, dst: &str, overwrite: bool) -> BackendResult<()> {
                self.0.rename(src, dst, overwrite)
            }
        }
        use std::sync::atomic::AtomicUsize;

        let tmp = std::env::temp_dir().join(format!(
            "velomount_meta_sf_{}",
            winfsp_dl::now_filetime()
        ));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join("Album")).unwrap();
        fs::write(tmp.join("Album").join("track1.flac"), b"audio").unwrap();

        let backend = Arc::new(SlowListBackend(
            LocalBackend::new(&tmp, WriteStrategy::DirectRandomWrite).unwrap(),
            AtomicUsize::new(0),
        ));
        let cache = Arc::new(MetadataCache::new(MetadataCacheConfig::default()));

        let mut threads = Vec::new();
        for _ in 0..16 {
            let b = backend.clone();
            let c = cache.clone();
            threads.push(std::thread::spawn(move || {
                let list = c.list_dir(&*b, "/Album").unwrap();
                assert_eq!(list.len(), 1);
                assert_eq!(list[0].display_name, "track1.flac");
            }));
        }
        for t in threads {
            t.join().unwrap();
        }

        assert_eq!(
            backend.1.load(Ordering::SeqCst),
            1,
            "16 concurrent list_dir calls on cold directory must coalesce into 1 remote RPC"
        );
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn clear_all_forces_fresh_remote_lookup_while_preserving_inodes() {
        let tmp = std::env::temp_dir().join(format!(
            "velomount_meta_clear_{}",
            winfsp_dl::now_filetime()
        ));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        fs::write(tmp.join("report.txt"), b"v1").unwrap();

        let backend = LocalBackend::new(&tmp, WriteStrategy::DirectRandomWrite).unwrap();
        let cache = MetadataCache::new(MetadataCacheConfig::default());

        let first = cache.resolve(&backend, "/report.txt").unwrap();
        assert_eq!(first.metadata.size, 2);
        assert_eq!(
            cache.resolve(&backend, "/added_later.txt").unwrap_err(),
            BackendError::NotFound
        );

        // Simulate out-of-band remote modification & newly uploaded file
        fs::write(tmp.join("report.txt"), b"updated-remote-payload").unwrap();
        fs::write(tmp.join("added_later.txt"), b"hello").unwrap();

        // Still cached before `clear_all()`
        assert_eq!(
            cache.resolve(&backend, "/added_later.txt").unwrap_err(),
            BackendError::NotFound
        );

        cache.clear_all();

        let refreshed = cache.resolve(&backend, "/report.txt").unwrap();
        assert_eq!(
            refreshed.index_number, first.index_number,
            "virtual inode must remain stable across clear_all()"
        );
        assert_eq!(refreshed.metadata.size, 22);
        assert_eq!(
            cache.resolve(&backend, "/added_later.txt").unwrap().metadata.size,
            5
        );

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn resolve_open_canonical_uses_single_stat_without_ancestor_list_dir_on_ttl_expiry() {
        let tmp = std::env::temp_dir().join(format!(
            "velomount_meta_open_canon_{}",
            winfsp_dl::now_filetime()
        ));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join("A").join("B").join("C")).unwrap();
        fs::write(tmp.join("A").join("B").join("C").join("video.mkv"), b"payload-v1").unwrap();

        let local = LocalBackend::new(&tmp, WriteStrategy::DirectRandomWrite).unwrap();
        let backend = InstrumentedBackend::new(local, Duration::ZERO, Duration::ZERO);
        let cache = MetadataCache::new(MetadataCacheConfig {
            entry_ttl: Duration::from_millis(20),
            dir_ttl: Duration::from_millis(20),
            ..MetadataCacheConfig::default()
        });

        let initial = cache.resolve(&backend, "/a/b/c/video.mkv").unwrap();
        assert_eq!(initial.canonical_path, "/A/B/C/video.mkv");

        // Wait for both entry and dir TTLs to expire
        std::thread::sleep(Duration::from_millis(40));
        let lists_before = backend.list_calls.load(Ordering::SeqCst);
        let stats_before = backend.stat_calls.load(Ordering::SeqCst);

        // Open-handle refresh with known canonical path must call stat once and 0 list_dir!
        let refreshed = cache
            .resolve_open_canonical(&backend, "/A/B/C/video.mkv")
            .unwrap();
        assert_eq!(refreshed.index_number, initial.index_number);
        assert_eq!(refreshed.metadata.size, 10);
        assert_eq!(
            backend.list_calls.load(Ordering::SeqCst),
            lists_before,
            "resolve_open_canonical must not trigger ancestor list_dir walks"
        );
        assert_eq!(
            backend.stat_calls.load(Ordering::SeqCst),
            stats_before + 1,
            "resolve_open_canonical must refresh via single direct stat"
        );

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn case_only_directory_rename_invalidates_stale_child_canonical_paths() {
        let tmp = std::env::temp_dir().join(format!(
            "velomount_meta_ci_dir_rename_{}",
            winfsp_dl::now_filetime()
        ));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join("Alpha")).unwrap();
        fs::write(tmp.join("Alpha").join("note.txt"), b"hello").unwrap();

        let backend = LocalBackend::new(&tmp, WriteStrategy::DirectRandomWrite).unwrap();
        let cache = MetadataCache::new(MetadataCacheConfig::default());

        let child = cache.resolve(&backend, "/alpha/note.txt").unwrap();
        assert_eq!(child.canonical_path, "/Alpha/note.txt");

        // Simulate remote case-only folder rename `/Alpha` -> `/alpha`
        cache.on_renamed("/Alpha", "/alpha");

        // Parent entry reflects new casing immediately; cached children were cleared so next
        // listing/resolve repopulates with the new parent prefix instead of stale `/Alpha/note.txt`.
        let inner = cache.inner.lock().unwrap();
        let dir_key = FoldedKey::from_norm("/alpha");
        let child_key = FoldedKey::from_norm("/alpha/note.txt");
        assert_eq!(inner.entries[&dir_key].node.canonical_path, "/alpha");
        assert!(!inner.entries.contains_key(&child_key));
        assert!(!inner.complete_dirs.contains_key(&dir_key));
        drop(inner);

        let _ = fs::remove_dir_all(&tmp);
    }
}
