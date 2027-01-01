// Copyright 2026 VeloMount Contributors
// SPDX-License-Identifier: Apache-2.0

//! Core `VeloVfs<B>` filesystem orchestrator implementing `winfsp_dl::FileSystem`
//! without any `unsafe` code (`#![forbid(unsafe_code)]`).

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use winfsp_dl::{
    now_filetime, BasicInfoUpdate, CleanupFlags, CreateRequest, DirBuffer, DirEntry,
    DirReadRequest, FileInfo, FileSystem, FspPath, FspResult, NtStatus, SecurityByName, VolumeInfo,
    WriteMode, FILE_ATTRIBUTE_ARCHIVE, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL,
    FILE_ATTRIBUTE_READONLY, FILE_DELETE_ON_CLOSE, FILE_DIRECTORY_FILE, FILE_NON_DIRECTORY_FILE,
};

use crate::backend::{
    BackendError, BackendResult, EntryKind, RemoteMetadata, StorageBackend, VolumeSpaceReport,
    WriteStrategy,
};
use crate::chunk_cache::{ChunkCache, ChunkCacheConfig, SeqReadTracker};
use crate::concurrency::IoSemaphore;
use crate::disk_cache::ContentFingerprint;
use crate::file_lock::{
    is_velolock_filename, should_skip_locking, FileLockConfig, FileLockManager,
    LockAcquireOutcome, LockSnapshotEntry,
};
use crate::metadata_cache::{
    is_app_lock_rel_path, is_windows_local_system_dir_path, join_rel_path, normalize_fsp_path,
    MetadataCache, MetadataCacheConfig, ResolvedNode,
};
use crate::staging::{ActiveUploadProgress, StagingConfig, StagingManager};

/// Lock-free transfer throughput and active upload snapshot for a mounted `VeloVfs`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VfsTransferSnapshot {
    /// Monotonic cumulative bytes read through this mounted VFS.
    pub total_read_bytes: u64,
    /// Monotonic cumulative bytes written or uploaded to the remote backend.
    pub total_write_bytes: u64,
    /// Number of staged files currently uploading or queued in `StagingManager`.
    pub pending_uploads: usize,
    /// Progress of the primary active background upload (when `pending_uploads > 0`).
    pub active_upload: Option<ActiveUploadProgress>,
}

const ALLOC_UNIT: u64 = 4096;

// Win32 / NT Desired/Granted Access masks for distinguishing read vs write opens
const ACCESS_FILE_READ_DATA: u32 = 0x0000_0001;
const ACCESS_FILE_WRITE_DATA: u32 = 0x0000_0002;
const ACCESS_FILE_APPEND_DATA: u32 = 0x0000_0004;
const ACCESS_GENERIC_READ: u32 = 0x8000_0000;
const ACCESS_GENERIC_WRITE: u32 = 0x4000_0000;
const ACCESS_GENERIC_ALL: u32 = 0x1000_0000;

#[inline]
const fn granted_wants_write(granted_access: u32) -> bool {
    (granted_access
        & (ACCESS_FILE_WRITE_DATA
            | ACCESS_FILE_APPEND_DATA
            | ACCESS_GENERIC_WRITE
            | ACCESS_GENERIC_ALL))
        != 0
}

#[inline]
const fn granted_wants_read_data(granted_access: u32) -> bool {
    (granted_access & (ACCESS_FILE_READ_DATA | ACCESS_GENERIC_READ | ACCESS_GENERIC_ALL)) != 0
}

#[inline]
fn round_up_alloc(size: u64) -> u64 {
    if size == 0 {
        0
    } else {
        size.div_ceil(ALLOC_UNIT) * ALLOC_UNIT
    }
}

/// Top-level configuration for `VeloVfs`.
#[derive(Clone, Debug)]
pub struct VeloVfsConfig {
    pub volume_label: String,
    /// Mount volume strictly read-only, rejecting all mutating callbacks with `STATUS_MEDIA_WRITE_PROTECTED`.
    pub read_only: bool,
    /// When `true` (used for `WinFsp.Disk` local-disk mounts), rejects creation or rename
    /// into root-level Windows OS metadata directories (`$RECYCLE.BIN`, `System Volume Information`,
    /// `RECYCLER`, `Recycled`) with `STATUS_ACCESS_DENIED` so Explorer does not pollute remote
    /// clouds/NAS volumes with hidden local Recycle Bin / indexing directories.
    pub block_windows_system_dirs: bool,
    /// Maximum concurrent remote chunk reads (Explorer thumbnail storm throttle; default: 8).
    pub max_concurrent_reads: usize,
    pub metadata_cache: MetadataCacheConfig,
    pub chunk_cache: ChunkCacheConfig,
    pub staging: StagingConfig,
    /// Multi-user collaborative file locking (RFC 4918 WebDAV LOCK + cooperative lockfile fallback).
    pub file_lock: FileLockConfig,
}

impl Default for VeloVfsConfig {
    fn default() -> Self {
        Self {
            volume_label: String::from("VeloDrive"),
            read_only: false,
            block_windows_system_dirs: false,
            max_concurrent_reads: 8,
            metadata_cache: MetadataCacheConfig::default(),
            chunk_cache: ChunkCacheConfig::default(),
            staging: StagingConfig::default(),
            file_lock: FileLockConfig::default(),
        }
    }
}

/// Sequential small-file write-through accumulator for `DirectRandomWrite` backends.
///
/// Accumulates contiguous writes starting from offset `0` on newly created or truncated files
/// up to `ChunkCache::effective_write_through_limit()`. Any non-contiguous write, size overflow,
/// concurrent invalidation, or backend error immediately disables accumulation and frees the buffer.
enum WriteThroughState {
    Active {
        buf: Vec<u8>,
        logical_size: u64,
        generation: u64,
        dirty: bool,
        last_md: Option<RemoteMetadata>,
    },
    Disabled,
}

/// Per-handle state managed by `VeloVfs`.
pub struct VfsHandle {
    file_id: u64,
    is_dir: bool,
    canonical_path: Mutex<String>,
    dir_buffer: DirBuffer,
    seq_tracker: SeqReadTracker,
    staged_counted: AtomicBool,
    staged_dirty_writer: AtomicBool,
    /// Tracks whether this handle created or mutated a file on a `DirectRandomWrite` backend
    /// so `flush` / `cleanup` / `close` can flush pipelined writes and close the remote handle.
    direct_write_active: AtomicBool,
    /// Canonical path currently locked in `FileLockManager` by this handle (if any).
    lock_held_path: Mutex<Option<String>>,
    /// Optional small-file write-through buffer populated strictly on verified remote flush/close.
    write_through: Mutex<WriteThroughState>,
}

impl VfsHandle {
    fn disable_write_through(&self) {
        *self
            .write_through
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = WriteThroughState::Disabled;
    }

    fn reset_write_through(&self, generation: u64, md: RemoteMetadata, max_wt: usize) {
        let next = if max_wt > 0 {
            WriteThroughState::Active {
                buf: Vec::new(),
                logical_size: 0,
                generation,
                dirty: false,
                last_md: Some(md),
            }
        } else {
            WriteThroughState::Disabled
        };
        *self
            .write_through
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = next;
    }

    fn record_write_through(
        &self,
        start: u64,
        data: &[u8],
        new_gen: u64,
        new_md: &RemoteMetadata,
        max_wt: usize,
    ) {
        if max_wt == 0 {
            return;
        }
        let mut guard = self
            .write_through
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        match &mut *guard {
            WriteThroughState::Active {
                buf,
                logical_size,
                generation,
                dirty,
                last_md,
            } => {
                let gen_continuous = generation.checked_add(1) == Some(new_gen);
                let contiguous = start == buf.len() as u64;
                let within_cap = buf
                    .len()
                    .checked_add(data.len())
                    .is_some_and(|end| end <= max_wt);
                if gen_continuous && contiguous && within_cap {
                    if !data.is_empty() {
                        buf.extend_from_slice(data);
                        *logical_size = (*logical_size).max(buf.len() as u64);
                        *dirty = true;
                    }
                    *generation = new_gen;
                    *last_md = Some(new_md.clone());
                } else {
                    *guard = WriteThroughState::Disabled;
                }
            }
            WriteThroughState::Disabled => {}
        }
    }

    fn record_write_through_resize(
        &self,
        new_size: u64,
        new_gen: u64,
        new_md: &RemoteMetadata,
        max_wt: usize,
    ) {
        let mut guard = self
            .write_through
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if new_size == 0 {
            *guard = if max_wt > 0 {
                WriteThroughState::Active {
                    buf: Vec::new(),
                    logical_size: 0,
                    generation: new_gen,
                    dirty: false,
                    last_md: Some(new_md.clone()),
                }
            } else {
                WriteThroughState::Disabled
            };
            return;
        }

        if max_wt == 0 || new_size > max_wt as u64 {
            *guard = WriteThroughState::Disabled;
            return;
        }

        match &mut *guard {
            WriteThroughState::Active {
                buf,
                logical_size,
                generation,
                dirty,
                last_md,
            } if generation.checked_add(1) == Some(new_gen) => {
                if (new_size as usize) <= buf.len() {
                    // Shrinking an already-accumulated contiguous buffer retains exact contents.
                    buf.truncate(new_size as usize);
                    *logical_size = new_size;
                    *generation = new_gen;
                    *dirty = !buf.is_empty();
                    *last_md = Some(new_md.clone());
                } else if buf.is_empty() {
                    // Windows Explorer `Create -> SetEndOfFile(N) -> Write(0..N)` pre-allocation:
                    // record target `logical_size`; publishing still requires `buf.len() == logical_size`.
                    *logical_size = new_size;
                    *generation = new_gen;
                    *dirty = true;
                    *last_md = Some(new_md.clone());
                } else {
                    *guard = WriteThroughState::Disabled;
                }
            }
            _ => {
                *guard = WriteThroughState::Disabled;
            }
        }
    }
}

/// Safe Virtual File System engine bridging `winfsp_dl::FileSystem` with any `StorageBackend`.
pub struct VeloVfs<B: StorageBackend> {
    backend: Arc<B>,
    read_only: bool,
    block_windows_system_dirs: bool,
    volume_label: Mutex<String>,
    read_semaphore: Arc<IoSemaphore>,
    meta_cache: Arc<MetadataCache>,
    chunk_cache: Arc<ChunkCache<B>>,
    staging: Option<StagingManager<B>>,
    file_lock: Arc<FileLockManager<B>>,
    /// In-memory attribute overrides (e.g. `FILE_ATTRIBUTE_READONLY`, `HIDDEN`) for backends
    /// whose remote metadata only exposes basic POSIX/Cloud properties.
    attr_overrides: Mutex<HashMap<u64, u32>>,
    /// Lock-free cumulative read byte counter (`Ordering::Relaxed`).
    total_read_bytes: AtomicU64,
    /// Lock-free cumulative write byte counter for `DirectRandomWrite` backends.
    total_direct_write_bytes: AtomicU64,
}

impl<B: StorageBackend> VeloVfs<B> {
    pub fn new(backend: Arc<B>, config: VeloVfsConfig) -> std::io::Result<Self> {
        let read_only = config.read_only;
        let block_windows_system_dirs = config.block_windows_system_dirs;
        let read_semaphore = Arc::new(IoSemaphore::new(config.max_concurrent_reads));
        let meta_cache = Arc::new(MetadataCache::new(config.metadata_cache));
        let chunk_cache = Arc::new(ChunkCache::new(
            backend.clone(),
            read_semaphore.clone(),
            config.chunk_cache,
        ));

        // Automatically invalidate stale RAM read chunks whenever `MetadataCache` observes
        // an out-of-band remote file change (modified `size`, `last_write_time`, or `etag`).
        {
            let cc_hook = chunk_cache.clone();
            meta_cache.set_on_remote_change(Arc::new(move |file_id, _path| {
                let _ = cc_hook.invalidate_file(file_id);
            }));
        }

        let lock_cfg = if read_only {
            FileLockConfig {
                mode: crate::file_lock::FileLockMode::Off,
                ..config.file_lock
            }
        } else {
            config.file_lock
        };
        let file_lock = Arc::new(FileLockManager::new(backend.clone(), lock_cfg));

        let staging = if read_only {
            None
        } else {
            match backend.write_strategy() {
                WriteStrategy::StageAndUpload => {
                    let st = StagingManager::new(
                        backend.clone(),
                        meta_cache.clone(),
                        chunk_cache.clone(),
                        config.staging,
                    )?;
                    if file_lock.is_enabled() {
                        let fl_tok = file_lock.clone();
                        st.set_lock_token_lookup(Arc::new(move |path| fl_tok.owned_token_for(path)));
                        let fl_fin = file_lock.clone();
                        st.set_on_upload_finished(Arc::new(move |path| fl_fin.on_upload_finished(path)));
                    }
                    Some(st)
                }
                WriteStrategy::DirectRandomWrite => None,
            }
        };

        Ok(Self {
            backend,
            read_only,
            block_windows_system_dirs,
            volume_label: Mutex::new(config.volume_label),
            read_semaphore,
            meta_cache,
            chunk_cache,
            staging,
            file_lock,
            attr_overrides: Mutex::new(HashMap::new()),
            total_read_bytes: AtomicU64::new(0),
            total_direct_write_bytes: AtomicU64::new(0),
        })
    }

    #[inline]
    pub const fn is_read_only(&self) -> bool {
        self.read_only
    }

    /// Clears all cached metadata, directory listings, negative lookups, read chunks,
    /// volume space discovery cache, and cached peer lock observations without disturbing
    /// in-progress staged uploads or owned locks.
    pub fn clear_caches(&self) {
        self.meta_cache.clear_all();
        self.chunk_cache.clear_all();
        self.file_lock.clear_peer_cache();
        self.backend.invalidate_space_cache();
    }

    /// Queries volume capacity and per-volume breakdown (optionally forcing a fresh discovery/probe).
    pub fn volume_space_report(&self, force_refresh: bool) -> BackendResult<VolumeSpaceReport> {
        if force_refresh {
            self.backend.invalidate_space_cache();
        }
        self.backend.volume_space_report()
    }

    pub fn backend(&self) -> &Arc<B> {
        &self.backend
    }

    pub fn chunk_cache(&self) -> &Arc<ChunkCache<B>> {
        &self.chunk_cache
    }

    pub fn metadata_cache(&self) -> &Arc<MetadataCache> {
        &self.meta_cache
    }

    pub fn read_semaphore(&self) -> &Arc<IoSemaphore> {
        &self.read_semaphore
    }

    pub fn file_lock(&self) -> &Arc<FileLockManager<B>> {
        &self.file_lock
    }

    /// Returns a snapshot of active locks (both owned by this mount and observed from peers).
    pub fn active_locks_snapshot(&self) -> Vec<LockSnapshotEntry> {
        self.file_lock.active_locks_snapshot()
    }

    /// Force-unlocks a path (owned or orphaned peer lock) and clears stale metadata cache.
    pub fn force_unlock(&self, canonical_path: &str) -> BackendResult<()> {
        let res = self.file_lock.force_unlock(canonical_path);
        self.meta_cache.invalidate_entry(canonical_path);
        res
    }

    /// Number of conflicting uploads preserved as sibling conflict backup copies.
    pub fn conflict_backup_count(&self) -> usize {
        match &self.staging {
            Some(st) => st.conflict_backup_count(),
            None => 0,
        }
    }

    /// Waits up to `timeout` for all background staged uploads to complete.
    pub fn flush_pending_uploads(&self, timeout: Duration) -> bool {
        match &self.staging {
            Some(st) => st.flush_all(timeout),
            None => true,
        }
    }

    /// Returns the number of staged files currently uploading or queued for background upload.
    pub fn pending_upload_count(&self) -> usize {
        match &self.staging {
            Some(st) => st.pending_upload_count(),
            None => 0,
        }
    }

    pub fn upload_stats(&self) -> (usize, usize) {
        match &self.staging {
            Some(st) => st.upload_stats(),
            None => (0, 0),
        }
    }

    /// Returns a lightweight lock-free transfer and upload progress snapshot for UI telemetry.
    pub fn transfer_snapshot(&self) -> VfsTransferSnapshot {
        let total_read_bytes = self.total_read_bytes.load(Ordering::Relaxed);
        let (total_write_bytes, pending_uploads, active_upload) = match &self.staging {
            Some(st) => (
                st.uploaded_wire_bytes(),
                st.pending_upload_count(),
                st.active_upload_progress(),
            ),
            None => (
                self.total_direct_write_bytes.load(Ordering::Relaxed),
                0,
                None,
            ),
        };
        VfsTransferSnapshot {
            total_read_bytes,
            total_write_bytes,
            pending_uploads,
            active_upload,
        }
    }

    fn effective_attributes(&self, file_id: u64, canonical_path: &str, base_md: &RemoteMetadata) -> u32 {
        let mut attrs = if let Some(&ov) = self
            .attr_overrides
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&file_id)
        {
            ov
        } else {
            base_md.to_file_attributes()
        };
        if self.read_only
            || (!base_md.is_dir() && self.file_lock.is_locked_by_other(canonical_path).is_some())
        {
            attrs = (attrs & !FILE_ATTRIBUTE_NORMAL) | FILE_ATTRIBUTE_READONLY;
        }
        attrs
    }

    fn effective_file_info(&self, node: &ResolvedNode) -> FileInfo {
        let attrs = self.effective_attributes(node.index_number, &node.canonical_path, &node.metadata);
        let (size, mtime) = if !node.metadata.is_dir() {
            if let Some(st) = &self.staging {
                if let Some((s_size, s_mtime)) = st.overlay_meta(node.index_number) {
                    (s_size, s_mtime)
                } else {
                    (node.metadata.size, node.metadata.last_write_time)
                }
            } else {
                (node.metadata.size, node.metadata.last_write_time)
            }
        } else {
            (0, node.metadata.last_write_time)
        };

        FileInfo {
            file_attributes: attrs,
            reparse_tag: 0,
            allocation_size: if node.metadata.is_dir() {
                0
            } else {
                round_up_alloc(size)
            },
            file_size: size,
            creation_time: node.metadata.creation_time,
            last_access_time: node.metadata.last_access_time,
            last_write_time: mtime,
            change_time: mtime,
            index_number: node.index_number,
            hard_links: 0,
            ea_size: 0,
        }
    }

    /// Publishes an accumulated small-file write-through buffer into `ChunkCache` after a
    /// verified remote `flush_file` or `close_file`. When `consume` is `true` (on handle close),
    /// moves the buffer with zero copy and disables further accumulation on `ctx`.
    fn try_publish_write_through(
        &self,
        ctx: &VfsHandle,
        canonical: &str,
        authoritative_md: Option<&RemoteMetadata>,
        consume: bool,
    ) {
        let verified_size = authoritative_md.map(|m| m.size);
        let max_wt = self.chunk_cache.effective_write_through_limit();
        if max_wt == 0 {
            if consume {
                ctx.disable_write_through();
            }
            return;
        }

        let to_publish: Option<(u64, Arc<Vec<u8>>, Option<RemoteMetadata>)> = if consume {
            let prev = std::mem::replace(
                &mut *ctx.write_through.lock().unwrap_or_else(|e| e.into_inner()),
                WriteThroughState::Disabled,
            );
            match prev {
                WriteThroughState::Active {
                    buf,
                    logical_size,
                    generation,
                    dirty,
                    last_md,
                } if dirty
                    && !buf.is_empty()
                    && buf.len() <= max_wt
                    && buf.len() as u64 == logical_size
                    && verified_size.is_none_or(|s| s == logical_size) =>
                {
                    Some((generation, Arc::new(buf), last_md))
                }
                _ => None,
            }
        } else {
            let guard = ctx.write_through.lock().unwrap_or_else(|e| e.into_inner());
            match &*guard {
                WriteThroughState::Active {
                    buf,
                    logical_size,
                    generation,
                    dirty,
                    last_md,
                } if *dirty
                    && !buf.is_empty()
                    && buf.len() <= max_wt
                    && buf.len() as u64 == *logical_size
                    && verified_size.is_none_or(|s| s == *logical_size) =>
                {
                    Some((*generation, Arc::new(buf.clone()), last_md.clone()))
                }
                _ => None,
            }
        };

        if let Some((expected_gen, payload, last_md)) = to_publish {
            if let Some(new_gen) =
                self.chunk_cache
                    .put_complete_small_file(ctx.file_id, expected_gen, payload.clone())
            {
                if !consume {
                    let mut guard = ctx.write_through.lock().unwrap_or_else(|e| e.into_inner());
                    if let WriteThroughState::Active {
                        generation,
                        dirty,
                        last_md: active_md,
                        ..
                    } = &mut *guard
                    {
                        if *generation == expected_gen {
                            *generation = new_gen;
                            *dirty = false;
                            if let Some(auth_md) = authoritative_md {
                                *active_md = Some(auth_md.clone());
                            }
                        }
                    }
                }
                // Prefer authoritative server metadata from `flush_file` when available so we
                // neither seed L2 SSD with a stale mtime nor overwrite fresh `meta_cache` entries.
                let effective_md = authoritative_md.cloned().or(last_md);
                if let Some(md) = effective_md {
                    if md.size == payload.len() as u64 {
                        let fp = ContentFingerprint::new(
                            md.size,
                            md.last_write_time,
                            md.etag.as_deref(),
                        );
                        self.chunk_cache.seed_l2_block(canonical, fp, 0, payload);
                    }
                    if authoritative_md.is_none() {
                        self.meta_cache.on_updated(canonical, md);
                    }
                }
            }
        }
    }

    /// Ensures the current handle owns a collaborative write lock before mutating an existing file.
    fn ensure_write_lock_for_handle(
        &self,
        context: &VfsHandle,
        canonical: &str,
    ) -> FspResult<()> {
        if !self.file_lock.is_enabled() || context.is_dir || should_skip_locking(canonical) {
            return Ok(());
        }
        if context
            .lock_held_path
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some()
        {
            return Ok(());
        }
        // Only lock files that already exist on remote (newly created staged files are not remote yet)
        if let Some(st) = &self.staging {
            if st.exists_on_remote(context.file_id) == Some(false) {
                return Ok(());
            }
        }
        match self.file_lock.acquire_write_lock(canonical) {
            Ok(LockAcquireOutcome::Acquired) => {
                *context
                    .lock_held_path
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()) = Some(canonical.to_string());
                Ok(())
            }
            Ok(LockAcquireOutcome::LockedByOther { .. }) => Err(NtStatus::SHARING_VIOLATION),
            Err(e) => Err(e.to_ntstatus()),
        }
    }

    fn release_handle_lock(&self, context: &VfsHandle, defer_if_uploading: bool) {
        let held = context
            .lock_held_path
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(path) = held {
            let pending = defer_if_uploading
                && self
                    .staging
                    .as_ref()
                    .is_some_and(|st| st.has_pending_upload(context.file_id));
            self.file_lock.release_write_lock(&path, pending);
        }
    }

    fn handle_path(ctx: &VfsHandle) -> String {
        ctx.canonical_path
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Resolves `raw_path` through `MetadataCache`, falling back to any active un-uploaded or
    /// mid-upload `StagingManager` entry if `MetadataCache` TTL expired or was cleared.
    fn resolve_node(&self, raw_path: &str) -> BackendResult<ResolvedNode> {
        match MetadataCache::resolve(&self.meta_cache, &*self.backend, raw_path) {
            Ok(node) => Ok(node),
            Err(BackendError::NotFound) => {
                if let Some(st) = &self.staging {
                    if let Some((canonical, md)) = st.lookup_active_by_path(raw_path) {
                        return Ok(self.meta_cache.on_created(&canonical, md));
                    }
                }
                Err(BackendError::NotFound)
            }
            Err(err) => Err(err),
        }
    }
}

impl<B: StorageBackend> FileSystem for VeloVfs<B> {
    type FileContext = VfsHandle;

    const SUPPORTS_GET_DIR_INFO_BY_NAME: bool = true;

    fn get_volume_info(&self) -> FspResult<VolumeInfo> {
        let space = self
            .backend
            .space_info()
            .map_err(|e| e.to_ntstatus())?;
        let label = self
            .volume_label
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        Ok(VolumeInfo {
            total_size: space.total_bytes,
            free_size: space.free_bytes,
            volume_label: label,
        })
    }

    fn set_volume_label(&self, label: &FspPath<'_>) -> FspResult<VolumeInfo> {
        if self.read_only {
            return Err(NtStatus::MEDIA_WRITE_PROTECTED);
        }
        let new_label = label.to_utf8()?;
        *self.volume_label.lock().unwrap_or_else(|e| e.into_inner()) = new_label;
        self.get_volume_info()
    }

    fn get_security_by_name(&self, path: &FspPath<'_>) -> FspResult<SecurityByName<'_>> {
        let norm = normalize_fsp_path(path).map_err(|e| e.to_ntstatus())?;
        let node = self
            .resolve_node(&norm)
            .map_err(|e| e.to_ntstatus())?;
        if !node.metadata.is_dir() {
            let _ = self.file_lock.recheck_cached_peer_lock(&node.canonical_path);
        }
        let attrs = self.effective_attributes(node.index_number, &node.canonical_path, &node.metadata);
        Ok(SecurityByName::permissive(attrs))
    }

    fn create(
        &self,
        path: &FspPath<'_>,
        req: CreateRequest<'_>,
    ) -> FspResult<(Self::FileContext, FileInfo)> {
        if self.read_only {
            return Err(NtStatus::MEDIA_WRITE_PROTECTED);
        }
        if path.is_root() {
            return Err(NtStatus::OBJECT_NAME_COLLISION);
        }

        let norm = normalize_fsp_path(path).map_err(|e| e.to_ntstatus())?;
        if self.block_windows_system_dirs && is_windows_local_system_dir_path(&norm) {
            return Err(NtStatus::ACCESS_DENIED);
        }
        if self.resolve_node(&norm).is_ok() {
            return Err(NtStatus::OBJECT_NAME_COLLISION);
        }

        let (_parent_node, _leaf, target_canonical) = self
            .meta_cache
            .prepare_child_target(&*self.backend, &norm)
            .map_err(|e| e.to_ntstatus())?;

        if req.is_directory() {
            let md = self
                .backend
                .create_dir(&target_canonical)
                .map_err(|e| e.to_ntstatus())?;
            let node = self.meta_cache.on_created(&target_canonical, md);
            if req.file_attributes != 0 {
                let dir_attrs =
                    (req.file_attributes & !FILE_ATTRIBUTE_NORMAL) | FILE_ATTRIBUTE_DIRECTORY;
                self.attr_overrides
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(node.index_number, dir_attrs);
            }
            let info = self.effective_file_info(&node);
            return Ok((
                VfsHandle {
                    file_id: node.index_number,
                    is_dir: true,
                    canonical_path: Mutex::new(node.canonical_path),
                    dir_buffer: DirBuffer::new(),
                    seq_tracker: SeqReadTracker::new(),
                    staged_counted: AtomicBool::new(false),
                    staged_dirty_writer: AtomicBool::new(false),
                    direct_write_active: AtomicBool::new(false),
                    lock_held_path: Mutex::new(None),
                    write_through: Mutex::new(WriteThroughState::Disabled),
                },
                info,
            ));
        }

        // Creating a regular file: verify per-volume free space upfront if caller pre-declares size
        if req.allocation_size > 0 {
            self.backend
                .check_write_space_for_path(&target_canonical, req.allocation_size)
                .map_err(|e| e.to_ntstatus())?;
        }
        let (node, staged_counted) = match &self.staging {
            None => {
                let md = self
                    .backend
                    .create_file(&target_canonical)
                    .map_err(|e| e.to_ntstatus())?;
                let node = self.meta_cache.on_created(&target_canonical, md);
                (node, false)
            }
            Some(staging) => {
                let now = now_filetime();
                let synth_md = RemoteMetadata {
                    kind: EntryKind::File,
                    size: 0,
                    read_only: (req.file_attributes & FILE_ATTRIBUTE_READONLY) != 0,
                    creation_time: now,
                    last_access_time: now,
                    last_write_time: now,
                    etag: None,
                };
                let node = self.meta_cache.on_created(&target_canonical, synth_md);
                staging
                    .create_new_staged(node.index_number, &node.canonical_path)
                    .map_err(|e| e.to_ntstatus())?;
                (node, true)
            }
        };

        if req.file_attributes != 0 {
            let file_attrs = req.file_attributes & !FILE_ATTRIBUTE_DIRECTORY;
            self.attr_overrides
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(node.index_number, file_attrs);
        }

        let info = self.effective_file_info(&node);
        self.chunk_cache.invalidate_l2_path(&node.canonical_path, false);
        let direct_write_active = self.staging.is_none();
        let initial_wt = if direct_write_active
            && self.chunk_cache.effective_write_through_limit() > 0
        {
            let gen = self.chunk_cache.invalidate_file(node.index_number);
            WriteThroughState::Active {
                buf: Vec::new(),
                logical_size: 0,
                generation: gen,
                dirty: false,
                last_md: Some(node.metadata.clone()),
            }
        } else {
            WriteThroughState::Disabled
        };
        Ok((
            VfsHandle {
                file_id: node.index_number,
                is_dir: false,
                canonical_path: Mutex::new(node.canonical_path),
                dir_buffer: DirBuffer::new(),
                seq_tracker: SeqReadTracker::new(),
                staged_counted: AtomicBool::new(staged_counted),
                staged_dirty_writer: AtomicBool::new(staged_counted),
                direct_write_active: AtomicBool::new(direct_write_active),
                lock_held_path: Mutex::new(None),
                write_through: Mutex::new(initial_wt),
            },
            info,
        ))
    }

    fn open(
        &self,
        path: &FspPath<'_>,
        create_options: u32,
        granted_access: u32,
    ) -> FspResult<(Self::FileContext, FileInfo)> {
        if self.read_only && (create_options & FILE_DELETE_ON_CLOSE) != 0 {
            return Err(NtStatus::MEDIA_WRITE_PROTECTED);
        }
        let norm = normalize_fsp_path(path).map_err(|e| e.to_ntstatus())?;
        let mut node = self
            .resolve_node(&norm)
            .map_err(|e| e.to_ntstatus())?;

        if (create_options & FILE_DIRECTORY_FILE) != 0 && !node.metadata.is_dir() {
            return Err(NtStatus::NOT_A_DIRECTORY);
        }
        if (create_options & FILE_NON_DIRECTORY_FILE) != 0 && node.metadata.is_dir() {
            return Err(NtStatus::FILE_IS_A_DIRECTORY);
        }

        let mut lock_held_path = None;
        if self.file_lock.is_enabled()
            && !node.metadata.is_dir()
            && !should_skip_locking(&node.canonical_path)
        {
            if granted_wants_write(granted_access) {
                match self.file_lock.acquire_write_lock(&node.canonical_path) {
                    Ok(LockAcquireOutcome::Acquired) => {
                        lock_held_path = Some(node.canonical_path.clone());
                        // Refresh remote metadata/ETag immediately upon acquiring write lock so
                        // edits always start against the latest remote version (and drop stale chunks).
                        if let Ok(fresh) = self
                            .meta_cache
                            .resolve_fresh(&*self.backend, &node.canonical_path)
                        {
                            node = fresh;
                        }
                    }
                    Ok(LockAcquireOutcome::LockedByOther { .. }) => {
                        // Returning `STATUS_SHARING_VIOLATION` causes MS Office, Hancom, LibreOffice,
                        // AutoCAD, etc. to re-open with read-only access and display read-only mode.
                        return Err(NtStatus::SHARING_VIOLATION);
                    }
                    Err(e) => {
                        return Err(e.to_ntstatus());
                    }
                }
            } else if granted_wants_read_data(granted_access) {
                // On a data read open, check whether another user holds a lock so `FileInfo`
                // accurately exposes `FILE_ATTRIBUTE_READONLY` and notifies the user who is editing.
                let peer_owner = self
                    .file_lock
                    .is_locked_by_other(&node.canonical_path)
                    .or_else(|| self.file_lock.check_locked_by_other_fresh(&node.canonical_path));
                if let Some(owner) = peer_owner {
                    self.file_lock
                        .notify_locked_by_other(&node.canonical_path, &owner);
                }
            }
        }

        let staged_counted = if !node.metadata.is_dir() {
            self.staging
                .as_ref()
                .is_some_and(|st| st.on_open_if_staged(node.index_number))
        } else {
            false
        };

        let info = self.effective_file_info(&node);
        Ok((
            VfsHandle {
                file_id: node.index_number,
                is_dir: node.metadata.is_dir(),
                canonical_path: Mutex::new(node.canonical_path),
                dir_buffer: DirBuffer::new(),
                seq_tracker: SeqReadTracker::new(),
                staged_counted: AtomicBool::new(staged_counted),
                staged_dirty_writer: AtomicBool::new(false),
                direct_write_active: AtomicBool::new(false),
                lock_held_path: Mutex::new(lock_held_path),
                write_through: Mutex::new(WriteThroughState::Disabled),
            },
            info,
        ))
    }

    fn overwrite(
        &self,
        context: &Self::FileContext,
        file_attributes: u32,
        replace_file_attributes: bool,
        allocation_size: u64,
    ) -> FspResult<FileInfo> {
        if self.read_only {
            return Err(NtStatus::MEDIA_WRITE_PROTECTED);
        }
        if context.is_dir {
            return Err(NtStatus::FILE_IS_A_DIRECTORY);
        }
        let canonical = Self::handle_path(context);
        let current_node = self
            .resolve_node(&canonical)
            .map_err(|e| e.to_ntstatus())?;

        let cur_attrs = self.effective_attributes(context.file_id, &canonical, &current_node.metadata);
        if (cur_attrs & FILE_ATTRIBUTE_READONLY) != 0 {
            return Err(NtStatus::ACCESS_DENIED);
        }
        let extra_alloc = allocation_size.saturating_sub(current_node.metadata.size);
        if extra_alloc > 0 {
            self.backend
                .check_write_space_for_path(&canonical, extra_alloc)
                .map_err(|e| e.to_ntstatus())?;
        }
        self.ensure_write_lock_for_handle(context, &canonical)?;

        let inv_gen = self.chunk_cache.invalidate_file(context.file_id);
        self.chunk_cache.invalidate_l2_path(&canonical, false);

        let updated_md = match &self.staging {
            None => {
                context.direct_write_active.store(true, Ordering::Release);
                match self.backend.set_len(&canonical, 0) {
                    Ok(md) => {
                        context.reset_write_through(
                            inv_gen,
                            md.clone(),
                            self.chunk_cache.effective_write_through_limit(),
                        );
                        md
                    }
                    Err(e) => {
                        context.disable_write_through();
                        return Err(e.to_ntstatus());
                    }
                }
            }
            Some(staging) => {
                let already = context.staged_counted.load(Ordering::Acquire);
                let (now, newly_counted) = staging
                    .overwrite_staged(
                        context.file_id,
                        &canonical,
                        Some(&current_node.metadata),
                        already,
                    )
                    .map_err(|e| e.to_ntstatus())?;
                if newly_counted {
                    context.staged_counted.store(true, Ordering::Release);
                }
                if !context.staged_dirty_writer.swap(true, Ordering::AcqRel) {
                    staging.mark_writer_handle(context.file_id);
                    self.chunk_cache.invalidate_l2_path(&canonical, false);
                }
                RemoteMetadata {
                    size: 0,
                    last_write_time: now,
                    last_access_time: now,
                    ..current_node.metadata.clone()
                }
            }
        };

        let clean_new = file_attributes & !FILE_ATTRIBUTE_DIRECTORY;
        let final_attrs = if replace_file_attributes {
            if clean_new == 0 {
                FILE_ATTRIBUTE_ARCHIVE
            } else {
                clean_new
            }
        } else {
            cur_attrs | clean_new | FILE_ATTRIBUTE_ARCHIVE
        };
        self.attr_overrides
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(context.file_id, final_attrs);

        let refreshed = self
            .meta_cache
            .on_updated(&canonical, updated_md)
            .unwrap_or(ResolvedNode {
                metadata: RemoteMetadata {
                    size: 0,
                    ..current_node.metadata
                },
                ..current_node
            });
        Ok(self.effective_file_info(&refreshed))
    }

    fn cleanup(
        &self,
        context: &Self::FileContext,
        _file_name: Option<&FspPath<'_>>,
        flags: CleanupFlags,
    ) {
        let canonical = Self::handle_path(context);
        if flags.contains(CleanupFlags::DELETE) {
            if self.read_only || canonical == "/" {
                return;
            }
            let existed_remote = match &self.staging {
                Some(st) if !context.is_dir => st.discard(context.file_id),
                _ => true,
            };
            context.staged_counted.store(false, Ordering::Release);
            context.staged_dirty_writer.store(false, Ordering::Release);
            context.disable_write_through();
            if !context.is_dir && context.direct_write_active.swap(false, Ordering::AcqRel) {
                let _ = self.backend.close_file(&canonical);
            }

            let lock_token = self.file_lock.owned_token_for(&canonical);
            let rm_ok = if context.is_dir {
                self.backend.remove_dir(&canonical).is_ok()
            } else if existed_remote {
                matches!(
                    self.backend
                        .remove_file_with_lock(&canonical, lock_token.as_deref()),
                    Ok(()) | Err(BackendError::NotFound)
                )
            } else {
                true
            };

            if rm_ok {
                *context
                    .lock_held_path
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()) = None;
                self.file_lock.on_deleted(&canonical);
                self.chunk_cache.invalidate_file(context.file_id);
                self.chunk_cache.invalidate_l2_path(&canonical, context.is_dir);
                self.meta_cache.on_removed(&canonical);
                self.attr_overrides
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&context.file_id);
            } else {
                self.release_handle_lock(context, false);
            }
            return;
        }

        // For non-deleted staged files, release the handle reference on Cleanup so background
        // upload begins promptly as soon as the writer calls `CloseHandle` (even if a background
        // reader such as Windows Defender still holds a read handle open)!
        let was_counted = context.staged_counted.swap(false, Ordering::AcqRel);
        let was_writer = context.staged_dirty_writer.swap(false, Ordering::AcqRel);
        if !context.is_dir && (was_counted || was_writer) {
            if let Some(st) = &self.staging {
                st.on_handle_closed_ex(context.file_id, was_counted, was_writer);
            }
        }
        // For DirectRandomWrite backends (e.g. pipelined SFTP / SMB / NFS), flush pending write
        // ACKs and release the retained remote write handle when the handle closes. Only when the
        // remote flush/close succeeds do we populate the small-file Write-Through chunk cache.
        if !context.is_dir && context.direct_write_active.swap(false, Ordering::AcqRel) {
            match self.backend.close_file(&canonical) {
                Ok(()) => {
                    self.try_publish_write_through(context, &canonical, None, true);
                }
                Err(_) => {
                    context.disable_write_through();
                    let _ = self.chunk_cache.invalidate_file(context.file_id);
                }
            }
        }
        // Release any held collaborative write lock (deferring unlock until background staged upload finishes).
        self.release_handle_lock(context, true);
    }

    fn close(&self, context: Self::FileContext) {
        let was_counted = context.staged_counted.swap(false, Ordering::AcqRel);
        let was_writer = context.staged_dirty_writer.swap(false, Ordering::AcqRel);
        if !context.is_dir && (was_counted || was_writer) {
            if let Some(st) = &self.staging {
                st.on_handle_closed_ex(context.file_id, was_counted, was_writer);
            }
        }
        if !context.is_dir && context.direct_write_active.swap(false, Ordering::AcqRel) {
            let canonical = Self::handle_path(&context);
            match self.backend.close_file(&canonical) {
                Ok(()) => {
                    self.try_publish_write_through(&context, &canonical, None, true);
                }
                Err(_) => {
                    context.disable_write_through();
                    let _ = self.chunk_cache.invalidate_file(context.file_id);
                }
            }
        }
        self.release_handle_lock(&context, true);
    }

    fn read(&self, context: &Self::FileContext, offset: u64, buf: &mut [u8]) -> FspResult<usize> {
        if context.is_dir {
            return Err(NtStatus::FILE_IS_A_DIRECTORY);
        }

        // 1. Check pinned local staging copy first (linearizable Read-After-Write!)
        if let Some(staging) = &self.staging {
            if let Some(res) = staging.read_at(context.file_id, offset, buf) {
                let n = res.map_err(|e| e.to_ntstatus())?;
                if n > 0 {
                    self.total_read_bytes.fetch_add(n as u64, Ordering::Relaxed);
                }
                return Ok(n);
            }
        }

        // 2. Serve through L1 RAM -> L2 SSD -> Remote ChunkCache (+ Singleflight & Read-ahead).
        // Use O(1) `resolve_open_canonical` on the already-open verified handle so 15s TTL expiry
        // mid-stream runs a single `stat(canonical)` rather than cascading ancestor `list_dir`s.
        let canonical = Self::handle_path(context);
        let node = self
            .meta_cache
            .resolve_open_canonical(&*self.backend, &canonical)
            .map_err(|e| e.to_ntstatus())?;
        let fp = ContentFingerprint::new(
            node.metadata.size,
            node.metadata.last_write_time,
            node.metadata.etag.as_deref(),
        );
        let n = self
            .chunk_cache
            .read_at_fingerprinted(
                context.file_id,
                &node.canonical_path,
                node.metadata.size,
                Some(fp),
                offset,
                buf,
                &context.seq_tracker,
            )
            .map_err(|e| e.to_ntstatus())?;
        if n > 0 {
            self.total_read_bytes.fetch_add(n as u64, Ordering::Relaxed);
        }
        Ok(n)
    }

    fn write(
        &self,
        context: &Self::FileContext,
        mode: WriteMode,
        buf: &[u8],
    ) -> FspResult<(usize, FileInfo)> {
        if self.read_only {
            return Err(NtStatus::MEDIA_WRITE_PROTECTED);
        }
        if context.is_dir {
            return Err(NtStatus::FILE_IS_A_DIRECTORY);
        }

        let canonical = Self::handle_path(context);
        let current_node = self
            .resolve_node(&canonical)
            .map_err(|e| e.to_ntstatus())?;
        self.ensure_write_lock_for_handle(context, &canonical)?;

        match &self.staging {
            None => {
                let cur_size = current_node.metadata.size;
                let start = if mode.write_to_eof {
                    cur_size
                } else {
                    mode.offset
                };
                let write_len = if mode.constrained_io {
                    if start >= cur_size {
                        return Ok((0, self.effective_file_info(&current_node)));
                    }
                    buf.len().min((cur_size - start) as usize)
                } else {
                    buf.len()
                };

                if !context.direct_write_active.swap(true, Ordering::AcqRel) {
                    self.chunk_cache.invalidate_l2_path(&canonical, false);
                }
                let new_md = match self.backend.write_at(&canonical, start, &buf[..write_len]) {
                    Ok(md) => md,
                    Err(e) => {
                        context.disable_write_through();
                        let _ = self.chunk_cache.invalidate_file(context.file_id);
                        return Err(e.to_ntstatus());
                    }
                };
                if write_len > 0 {
                    self.total_direct_write_bytes
                        .fetch_add(write_len as u64, Ordering::Relaxed);
                }
                let new_gen = self.chunk_cache.invalidate_file(context.file_id);
                context.record_write_through(
                    start,
                    &buf[..write_len],
                    new_gen,
                    &new_md,
                    self.chunk_cache.effective_write_through_limit(),
                );
                let updated = self
                    .meta_cache
                    .on_updated(&canonical, new_md)
                    .unwrap_or(current_node);
                Ok((write_len, self.effective_file_info(&updated)))
            }
            Some(staging) => {
                let already = context.staged_counted.load(Ordering::Acquire);
                let (written, new_size, now, newly_tracked) = staging
                    .write_at(
                        context.file_id,
                        &canonical,
                        &current_node.metadata,
                        mode.offset,
                        mode.write_to_eof,
                        mode.constrained_io,
                        buf,
                        already,
                    )
                    .map_err(|e| e.to_ntstatus())?;
                if newly_tracked {
                    context.staged_counted.store(true, Ordering::Release);
                }
                if !context.staged_dirty_writer.swap(true, Ordering::AcqRel) {
                    staging.mark_writer_handle(context.file_id);
                    self.chunk_cache.invalidate_l2_path(&canonical, false);
                }
                // App companion lock files (`~$*`, `.~lock.*#`, `*.dwl*`) often stay open while
                // the document is edited; push them promptly so sibling PCs observe them right away.
                if is_app_lock_rel_path(&canonical) {
                    staging.schedule_immediate_upload(context.file_id);
                }
                self.chunk_cache.invalidate_file(context.file_id);
                let new_md = RemoteMetadata {
                    size: new_size,
                    last_write_time: now,
                    ..current_node.metadata.clone()
                };
                let updated = self
                    .meta_cache
                    .on_updated(&canonical, new_md)
                    .unwrap_or(current_node);
                Ok((written, self.effective_file_info(&updated)))
            }
        }
    }

    fn flush(&self, context: Option<&Self::FileContext>) -> FspResult<Option<FileInfo>> {
        match context {
            Some(ctx) => {
                if ctx.is_dir {
                    return Ok(Some(self.get_file_info(ctx)?));
                }
                if self.staging.is_none() && ctx.direct_write_active.load(Ordering::Acquire) {
                    let canonical = Self::handle_path(ctx);
                    match self.backend.flush_file(&canonical) {
                        Ok(opt_md) => {
                            if let Some(ref md) = opt_md {
                                self.meta_cache.on_updated(&canonical, md.clone());
                            }
                            self.try_publish_write_through(ctx, &canonical, opt_md.as_ref(), false);
                        }
                        Err(e) => {
                            ctx.disable_write_through();
                            let _ = self.chunk_cache.invalidate_file(ctx.file_id);
                            return Err(e.to_ntstatus());
                        }
                    }
                }
                if let Some(st) = &self.staging {
                    let canonical = Self::handle_path(ctx);
                    if is_app_lock_rel_path(&canonical) {
                        let _ = st.sync_file_now(ctx.file_id);
                    }
                }
                Ok(Some(self.get_file_info(ctx)?))
            }
            None => {
                let _ = self.flush_pending_uploads(Duration::from_secs(30));
                Ok(None)
            }
        }
    }

    fn get_file_info(&self, context: &Self::FileContext) -> FspResult<FileInfo> {
        let canonical = Self::handle_path(context);
        let node = self
            .resolve_node(&canonical)
            .map_err(|e| e.to_ntstatus())?;
        Ok(self.effective_file_info(&node))
    }

    fn set_basic_info(
        &self,
        context: &Self::FileContext,
        update: BasicInfoUpdate,
    ) -> FspResult<FileInfo> {
        if self.read_only {
            return Err(NtStatus::MEDIA_WRITE_PROTECTED);
        }
        let canonical = Self::handle_path(context);
        let mut node = self
            .resolve_node(&canonical)
            .map_err(|e| e.to_ntstatus())?;

        if let Some(attrs) = update.file_attributes {
            let normalized_attrs = if context.is_dir {
                (attrs & !FILE_ATTRIBUTE_NORMAL) | FILE_ATTRIBUTE_DIRECTORY
            } else {
                attrs & !FILE_ATTRIBUTE_DIRECTORY
            };
            node.metadata.read_only = (normalized_attrs & FILE_ATTRIBUTE_READONLY) != 0;
            self.attr_overrides
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(context.file_id, normalized_attrs);
        }

        if let Some(t) = update.creation_time {
            node.metadata.creation_time = t;
        }
        if let Some(t) = update.last_access_time {
            node.metadata.last_access_time = t;
        }
        if let Some(t) = update.last_write_time {
            node.metadata.last_write_time = t;
        }

        let refreshed = self
            .meta_cache
            .on_updated(&canonical, node.metadata.clone())
            .unwrap_or(node);
        Ok(self.effective_file_info(&refreshed))
    }

    fn set_file_size(
        &self,
        context: &Self::FileContext,
        new_size: u64,
        set_allocation_size: bool,
    ) -> FspResult<FileInfo> {
        if self.read_only {
            return Err(NtStatus::MEDIA_WRITE_PROTECTED);
        }
        if context.is_dir {
            return Err(NtStatus::FILE_IS_A_DIRECTORY);
        }

        let canonical = Self::handle_path(context);
        let current_node = self
            .resolve_node(&canonical)
            .map_err(|e| e.to_ntstatus())?;
        let current_info = self.effective_file_info(&current_node);

        // Pre-validate per-volume free space on size growth BEFORE skipping allocation-only
        // no-ops so Windows Explorer's `SetAllocationSize` / `SetEndOfFile` blocks oversized
        // single-file copies at 0 bytes on multi-volume NAS mounts.
        if new_size > current_info.file_size {
            let extra = new_size - current_info.file_size;
            self.backend
                .check_write_space_for_path(&canonical, extra)
                .map_err(|e| e.to_ntstatus())?;
        }

        // Allocation-only growth does not change logical EOF (`file_size`), and setting
        // `file_size` to its already-current value is a pure no-op (avoids redundant remote
        // `fsetstat`/`setstat` pipeline drains and unnecessary ChunkCache invalidations).
        if new_size == current_info.file_size
            || (set_allocation_size && new_size > current_info.file_size)
        {
            return Ok(current_info);
        }
        self.ensure_write_lock_for_handle(context, &canonical)?;

        let inv_gen = self.chunk_cache.invalidate_file(context.file_id);
        self.chunk_cache.invalidate_l2_path(&canonical, false);

        match &self.staging {
            None => {
                context.direct_write_active.store(true, Ordering::Release);
                let new_md = match self.backend.set_len(&canonical, new_size) {
                    Ok(md) => md,
                    Err(e) => {
                        context.disable_write_through();
                        return Err(e.to_ntstatus());
                    }
                };
                context.record_write_through_resize(
                    new_size,
                    inv_gen,
                    &new_md,
                    self.chunk_cache.effective_write_through_limit(),
                );
                let updated = self
                    .meta_cache
                    .on_updated(&canonical, new_md)
                    .unwrap_or(current_node);
                Ok(self.effective_file_info(&updated))
            }
            Some(staging) => {
                let already = context.staged_counted.load(Ordering::Acquire);
                let (sz, now, newly_tracked) = staging
                    .set_len(
                        context.file_id,
                        &canonical,
                        &current_node.metadata,
                        new_size,
                        already,
                    )
                    .map_err(|e| e.to_ntstatus())?;
                if newly_tracked {
                    context.staged_counted.store(true, Ordering::Release);
                }
                if !context.staged_dirty_writer.swap(true, Ordering::AcqRel) {
                    staging.mark_writer_handle(context.file_id);
                    self.chunk_cache.invalidate_l2_path(&canonical, false);
                }
                let new_md = RemoteMetadata {
                    size: sz,
                    last_write_time: now,
                    ..current_node.metadata.clone()
                };
                let updated = self
                    .meta_cache
                    .on_updated(&canonical, new_md)
                    .unwrap_or(current_node);
                Ok(self.effective_file_info(&updated))
            }
        }
    }

    fn can_delete(&self, context: &Self::FileContext, _path: &FspPath<'_>) -> FspResult<()> {
        if self.read_only {
            return Err(NtStatus::MEDIA_WRITE_PROTECTED);
        }
        let canonical = Self::handle_path(context);
        if canonical == "/" {
            return Err(NtStatus::ACCESS_DENIED);
        }

        let node = self
            .resolve_node(&canonical)
            .map_err(|e| e.to_ntstatus())?;
        if !context.is_dir && self.file_lock.check_locked_by_other_fresh(&canonical).is_some() {
            return Err(NtStatus::SHARING_VIOLATION);
        }
        let attrs = self.effective_attributes(context.file_id, &canonical, &node.metadata);
        if (attrs & FILE_ATTRIBUTE_READONLY) != 0 {
            return Err(NtStatus::CANNOT_DELETE);
        }

        if context.is_dir {
            let children = self
                .meta_cache
                .list_dir(&*self.backend, &node.canonical_path)
                .map_err(|e| e.to_ntstatus())?;
            if !children.is_empty() {
                return Err(NtStatus::DIRECTORY_NOT_EMPTY);
            }
            // Double-check unfiltered remote children so hidden/unsupported remote items
            // (e.g. OneNote packages, Dropbox `.paper`, macOS `:`/`Icon\r`) are never wiped
            // by recursive-delete cloud/WebDAV backends!
            let raw_empty = self
                .backend
                .is_dir_empty_for_delete(&node.canonical_path)
                .map_err(|e| e.to_ntstatus())?;
            if !raw_empty {
                eprintln!(
                    "[velomount-vfs] blocked deleting directory {:?}: hidden or Windows-unsupported remote items exist",
                    node.canonical_path
                );
                return Err(NtStatus::DIRECTORY_NOT_EMPTY);
            }
        }

        Ok(())
    }

    fn rename(
        &self,
        context: &Self::FileContext,
        old_path: &FspPath<'_>,
        new_path: &FspPath<'_>,
        replace_if_exists: bool,
    ) -> FspResult<()> {
        if self.read_only {
            return Err(NtStatus::MEDIA_WRITE_PROTECTED);
        }
        if old_path.is_root() || new_path.is_root() {
            return Err(NtStatus::ACCESS_DENIED);
        }

        let old_norm = normalize_fsp_path(old_path).map_err(|e| e.to_ntstatus())?;
        let new_norm = normalize_fsp_path(new_path).map_err(|e| e.to_ntstatus())?;
        if self.block_windows_system_dirs && is_windows_local_system_dir_path(&new_norm) {
            return Err(NtStatus::ACCESS_DENIED);
        }

        let src_node = self
            .resolve_node(&old_norm)
            .map_err(|e| e.to_ntstatus())?;
        let (_dst_parent, _dst_leaf, dst_canonical) = self
            .meta_cache
            .prepare_child_target(&*self.backend, &new_norm)
            .map_err(|e| e.to_ntstatus())?;

        // Prevent moving a directory into itself or its own descendant
        if src_node.metadata.is_dir() {
            let src_upper = src_node.canonical_path.to_uppercase();
            let dst_upper = dst_canonical.to_uppercase();
            if dst_upper == src_upper && dst_canonical == src_node.canonical_path {
                return Ok(());
            }
            if dst_upper.starts_with(&format!("{src_upper}/")) {
                return Err(NtStatus::INVALID_PARAMETER);
            }
        }

        if !src_node.metadata.is_dir()
            && self
                .file_lock
                .check_locked_by_other_fresh(&src_node.canonical_path)
                .is_some()
        {
            return Err(NtStatus::SHARING_VIOLATION);
        }

        let same_ci = src_node.canonical_path.to_uppercase() == dst_canonical.to_uppercase();
        if !same_ci {
            if let Ok(existing_dst) = self.resolve_node(&dst_canonical) {
                if !replace_if_exists {
                    return Err(NtStatus::OBJECT_NAME_COLLISION);
                }
                if !existing_dst.metadata.is_dir()
                    && self
                        .file_lock
                        .check_locked_by_other_fresh(&dst_canonical)
                        .is_some()
                {
                    return Err(NtStatus::SHARING_VIOLATION);
                }
                let dst_attrs = self.effective_attributes(
                    existing_dst.index_number,
                    &existing_dst.canonical_path,
                    &existing_dst.metadata,
                );
                if src_node.metadata.is_dir()
                    || existing_dst.metadata.is_dir()
                    || (dst_attrs & FILE_ATTRIBUTE_READONLY) != 0
                {
                    return Err(NtStatus::ACCESS_DENIED);
                }
                if let Some(st) = &self.staging {
                    let _ = st.discard(existing_dst.index_number);
                }
                self.chunk_cache.invalidate_file(existing_dst.index_number);
            }
        }

        // If `src` is staged on a `StageAndUpload` backend, materialize it onto remote before `backend.rename`
        if let Some(staging) = &self.staging {
            if !src_node.metadata.is_dir() {
                staging
                    .sync_file_now(src_node.index_number)
                    .map_err(|e| e.to_ntstatus())?;
            }
        }

        // If `src` has an active direct-write handle, flush & close it before rename.
        context.disable_write_through();
        if self.staging.is_none()
            && !src_node.metadata.is_dir()
            && context.direct_write_active.swap(false, Ordering::AcqRel)
        {
            self.backend
                .close_file(&src_node.canonical_path)
                .map_err(|e| e.to_ntstatus())?;
        }

        let src_token = self.file_lock.owned_token_for(&src_node.canonical_path);
        let dst_token = self.file_lock.owned_token_for(&dst_canonical);
        let fresh_md = self
            .backend
            .rename_with_lock_returning_meta(
                &src_node.canonical_path,
                &dst_canonical,
                replace_if_exists,
                src_token.as_deref(),
                dst_token.as_deref(),
            )
            .map_err(|e| e.to_ntstatus())?;

        if let Some(staging) = &self.staging {
            if !src_node.metadata.is_dir() {
                staging.on_renamed_with_meta(
                    src_node.index_number,
                    &dst_canonical,
                    fresh_md.as_ref(),
                );
            }
        }

        self.file_lock
            .on_renamed(&src_node.canonical_path, &dst_canonical);
        {
            let mut held = context
                .lock_held_path
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if held.is_some() {
                *held = Some(dst_canonical.clone());
            }
        }
        self.chunk_cache.invalidate_file(src_node.index_number);
        self.chunk_cache
            .invalidate_l2_path(&src_node.canonical_path, src_node.metadata.is_dir());
        self.chunk_cache
            .invalidate_l2_path(&dst_canonical, src_node.metadata.is_dir());
        self.meta_cache.on_renamed_with_meta(
            &src_node.canonical_path,
            &dst_canonical,
            fresh_md,
            self.staging.is_some(),
        );
        *context
            .canonical_path
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = dst_canonical;

        Ok(())
    }

    fn set_security(
        &self,
        _context: &Self::FileContext,
        _security_information: u32,
        _modification_descriptor: &[u8],
    ) -> FspResult<()> {
        if self.read_only {
            return Err(NtStatus::MEDIA_WRITE_PROTECTED);
        }
        Ok(())
    }

    fn read_directory(
        &self,
        context: &Self::FileContext,
        req: &mut DirReadRequest<'_>,
    ) -> FspResult<u32> {
        if !context.is_dir {
            return Err(NtStatus::NOT_A_DIRECTORY);
        }

        let dir_canonical = Self::handle_path(context);
        context.dir_buffer.serve(req, |writer| {
            let dir_node = self
                .resolve_node(&dir_canonical)
                .map_err(|e| e.to_ntstatus())?;
            let mut children = self
                .meta_cache
                .list_dir(&*self.backend, &dir_node.canonical_path)
                .map_err(|e| e.to_ntstatus())?;

            if let Some(st) = &self.staging {
                let mut added_staged = false;
                for (staged_path, staged_md) in st.list_active_children(&dir_node.canonical_path) {
                    let exists_ci = children
                        .iter()
                        .any(|c| c.canonical_path.eq_ignore_ascii_case(&staged_path));
                    if !exists_ci {
                        children.push(self.meta_cache.on_created(&staged_path, staged_md));
                        added_staged = true;
                    }
                }
                if added_staged {
                    children.sort_by_cached_key(|c| c.display_name.to_uppercase());
                }
            }

            if self.file_lock.is_enabled() {
                let mut observed_lockfiles = Vec::new();
                children.retain(|c| {
                    if !c.metadata.is_dir() && is_velolock_filename(&c.display_name) {
                        observed_lockfiles.push(c.display_name.clone());
                        false
                    } else {
                        true
                    }
                });
                self.file_lock
                    .observe_dir_listing(&dir_node.canonical_path, &observed_lockfiles);
            }

            if dir_node.canonical_path != "/" {
                let self_info = self.effective_file_info(&dir_node);
                if !writer.push_str(".", &self_info)? {
                    return Ok(());
                }
                if !writer.push_str("..", &self_info)? {
                    return Ok(());
                }
            }

            for child in &children {
                let info = self.effective_file_info(child);
                if !writer.push_str(&child.display_name, &info)? {
                    break;
                }
            }
            Ok(())
        })
    }

    fn get_dir_info_by_name(
        &self,
        parent_context: &Self::FileContext,
        child_name: &FspPath<'_>,
    ) -> FspResult<DirEntry> {
        if !parent_context.is_dir {
            return Err(NtStatus::NOT_A_DIRECTORY);
        }
        let leaf = child_name.to_utf8()?;
        let parent_canonical = Self::handle_path(parent_context);
        let child_query_path = join_rel_path(&parent_canonical, &leaf);

        let child_node = self
            .resolve_node(&child_query_path)
            .map_err(|e| e.to_ntstatus())?;
        Ok(DirEntry::new(
            &child_node.display_name,
            self.effective_file_info(&child_node),
        ))
    }

    fn on_dispatcher_stopped(&self, _normally: bool) {
        let _ = self.flush_pending_uploads(Duration::from_secs(5));
        self.file_lock.release_all_owned();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::LocalBackend;
    use std::fs;

    fn wide_path(s: &str) -> Vec<u16> {
        s.encode_utf16().collect()
    }

    #[test]
    fn read_only_vfs_allows_reads_and_blocks_all_mutations_with_write_protected() {
        let tmp = std::env::temp_dir().join(format!("velomount_ro_vfs_{}", now_filetime()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        fs::write(tmp.join("hello.txt"), b"immutable-payload").unwrap();

        let backend = Arc::new(LocalBackend::new(&tmp, WriteStrategy::StageAndUpload).unwrap());
        let vfs = VeloVfs::new(
            backend,
            VeloVfsConfig {
                read_only: true,
                ..VeloVfsConfig::default()
            },
        )
        .unwrap();
        assert!(vfs.is_read_only());

        let w_hello = wide_path(r"\hello.txt");
        let p_hello = FspPath::from_u16_slice(&w_hello);
        let sec = vfs.get_security_by_name(&p_hello).unwrap();
        assert_ne!(
            sec.file_attributes & FILE_ATTRIBUTE_READONLY,
            0,
            "read-only VFS must report FILE_ATTRIBUTE_READONLY"
        );

        // Open and read must succeed
        let (ctx, info) = vfs.open(&p_hello, 0, 0).unwrap();
        assert_ne!(info.file_attributes & FILE_ATTRIBUTE_READONLY, 0);
        let mut buf = [0u8; 17];
        let n = vfs.read(&ctx, 0, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"immutable-payload");

        // Open with FILE_DELETE_ON_CLOSE must fail
        assert_eq!(
            vfs.open(&p_hello, FILE_DELETE_ON_CLOSE, 0).err(),
            Some(NtStatus::MEDIA_WRITE_PROTECTED)
        );

        // All mutating operations must return MEDIA_WRITE_PROTECTED
        let w_new = wide_path(r"\created.txt");
        let p_new = FspPath::from_u16_slice(&w_new);
        assert_eq!(
            vfs.create(
                &p_new,
                CreateRequest {
                    create_options: 0,
                    granted_access: 0,
                    file_attributes: 0,
                    allocation_size: 0,
                    security_descriptor: None,
                },
            )
            .err(),
            Some(NtStatus::MEDIA_WRITE_PROTECTED)
        );
        assert_eq!(
            vfs.write(
                &ctx,
                WriteMode {
                    offset: 0,
                    write_to_eof: false,
                    constrained_io: false,
                },
                b"nope",
            )
            .err(),
            Some(NtStatus::MEDIA_WRITE_PROTECTED)
        );
        assert_eq!(
            vfs.overwrite(&ctx, 0, false, 0).err(),
            Some(NtStatus::MEDIA_WRITE_PROTECTED)
        );
        assert_eq!(
            vfs.set_file_size(&ctx, 0, false).err(),
            Some(NtStatus::MEDIA_WRITE_PROTECTED)
        );
        assert_eq!(
            vfs.set_basic_info(&ctx, BasicInfoUpdate::default()).err(),
            Some(NtStatus::MEDIA_WRITE_PROTECTED)
        );
        assert_eq!(
            vfs.can_delete(&ctx, &p_hello).err(),
            Some(NtStatus::MEDIA_WRITE_PROTECTED)
        );
        assert_eq!(
            vfs.rename(&ctx, &p_hello, &p_new, false).err(),
            Some(NtStatus::MEDIA_WRITE_PROTECTED)
        );
        assert_eq!(
            vfs.set_volume_label(&p_new).err(),
            Some(NtStatus::MEDIA_WRITE_PROTECTED)
        );

        // Defensive cleanup(DELETE) must NOT delete underlying file
        vfs.cleanup(&ctx, Some(&p_hello), CleanupFlags::DELETE);
        vfs.close(ctx);
        assert!(tmp.join("hello.txt").is_file());

        // Also verify clear_caches() reflects external modifications immediately
        fs::write(tmp.join("hello.txt"), b"externally-updated-remote").unwrap();
        vfs.clear_caches();
        let (ctx2, info2) = vfs.open(&p_hello, 0, 0).unwrap();
        assert_eq!(info2.file_size, 25);
        let mut buf2 = [0u8; 25];
        let n2 = vfs.read(&ctx2, 0, &mut buf2).unwrap();
        assert_eq!(&buf2[..n2], b"externally-updated-remote");
        vfs.close(ctx2);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn staged_file_remains_visible_across_cache_clear_and_uploads_despite_concurrent_reader() {
        let tmp = std::env::temp_dir().join(format!("velomount_staged_vis_{}", now_filetime()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let backend = Arc::new(LocalBackend::new(&tmp, WriteStrategy::StageAndUpload).unwrap());
        let vfs = VeloVfs::new(backend, VeloVfsConfig::default()).unwrap();

        let w_file = wide_path(r"\payload.bin");
        let p_file = FspPath::from_u16_slice(&w_file);
        let (w_ctx, _) = vfs
            .create(
                &p_file,
                CreateRequest {
                    create_options: FILE_NON_DIRECTORY_FILE,
                    granted_access: 0,
                    file_attributes: FILE_ATTRIBUTE_NORMAL,
                    allocation_size: 0,
                    security_descriptor: None,
                },
            )
            .unwrap();
        let data = b"staged-defender-concurrency-check";
        let (written, _) = vfs
            .write(
                &w_ctx,
                WriteMode {
                    offset: 0,
                    write_to_eof: false,
                    constrained_io: false,
                },
                data,
            )
            .unwrap();
        assert_eq!(written, data.len());

        // Simulate Windows Defender opening a concurrent read-only handle BEFORE writer closes,
        // AND clearing MetadataCache while the file is not yet on the remote backend!
        let (r_ctx, r_info) = vfs.open(&p_file, FILE_NON_DIRECTORY_FILE, 0).unwrap();
        assert_eq!(r_info.file_size, data.len() as u64);
        vfs.clear_caches();

        // Even with MetadataCache cleared and remote file not uploaded yet, `get_security_by_name`
        // and `open` must still resolve the active staged entry seamlessly!
        assert!(vfs.get_security_by_name(&p_file).is_ok());

        // Closing the WRITER handle while the READER handle remains open must immediately upload!
        vfs.cleanup(&w_ctx, None, CleanupFlags::NONE);
        vfs.close(w_ctx);
        assert!(vfs.flush_pending_uploads(Duration::from_secs(5)));
        assert_eq!(fs::read(tmp.join("payload.bin")).unwrap(), data);

        // Closing the concurrent reader handle finishes clean eviction
        vfs.cleanup(&r_ctx, None, CleanupFlags::NONE);
        vfs.close(r_ctx);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn small_file_write_through_serves_immediate_read_with_zero_remote_reads() {
        use crate::backend::InstrumentedBackend;

        let tmp = std::env::temp_dir().join(format!("velomount_wt_direct_{}", now_filetime()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let local = LocalBackend::new(&tmp, WriteStrategy::DirectRandomWrite).unwrap();
        let backend = Arc::new(InstrumentedBackend::new(local, Duration::ZERO, Duration::ZERO));
        let vfs = VeloVfs::new(
            backend.clone(),
            VeloVfsConfig {
                chunk_cache: ChunkCacheConfig {
                    chunk_size: 256 * 1024,
                    sub_chunk_size: 32 * 1024,
                    max_write_through_bytes: 128 * 1024,
                    max_cache_bytes: 1024 * 1024,
                    ..ChunkCacheConfig::default()
                },
                ..VeloVfsConfig::default()
            },
        )
        .unwrap();

        let mk_create = || CreateRequest {
            create_options: FILE_NON_DIRECTORY_FILE,
            granted_access: 0,
            file_attributes: FILE_ATTRIBUTE_NORMAL,
            allocation_size: 0,
            security_descriptor: None,
        };
        let mk_write = |offset| WriteMode {
            offset,
            write_to_eof: false,
            constrained_io: false,
        };

        // 1. Standard sequential Create -> Write(0..32K) -> Cleanup -> Immediate Read => 0 remote reads!
        let w_small = wide_path(r"\small_32k.bin");
        let p_small = FspPath::from_u16_slice(&w_small);
        let payload_32k: Vec<u8> = (0..32 * 1024).map(|i| ((i * 13 + 5) & 0xFF) as u8).collect();
        let (ctx, _) = vfs.create(&p_small, mk_create()).unwrap();
        vfs.write(&ctx, mk_write(0), &payload_32k[..16 * 1024]).unwrap();
        vfs.write(&ctx, mk_write(16 * 1024), &payload_32k[16 * 1024..])
            .unwrap();
        vfs.cleanup(&ctx, None, CleanupFlags::NONE);
        vfs.close(ctx);

        backend.reset_counters();
        let (r_ctx, r_info) = vfs.open(&p_small, FILE_NON_DIRECTORY_FILE, 0).unwrap();
        assert_eq!(r_info.file_size, payload_32k.len() as u64);
        let mut got = vec![0u8; payload_32k.len()];
        let n = vfs.read(&r_ctx, 0, &mut got).unwrap();
        assert_eq!(n, payload_32k.len());
        assert_eq!(got, payload_32k);
        assert_eq!(
            backend.read_calls.load(Ordering::SeqCst),
            0,
            "write-through must serve small file immediately from ChunkCache with 0 remote reads"
        );
        vfs.cleanup(&r_ctx, None, CleanupFlags::NONE);
        vfs.close(r_ctx);

        // 2. Windows Explorer CopyFile pattern: Create -> SetFileSize(N) -> Write(0..N) -> Cleanup
        let w_copy = wide_path(r"\explorer_copy.bin");
        let p_copy = FspPath::from_u16_slice(&w_copy);
        let payload_48k: Vec<u8> = (0..48 * 1024).map(|i| ((i * 19 + 1) & 0xFF) as u8).collect();
        let (ctx, _) = vfs.create(&p_copy, mk_create()).unwrap();
        vfs.set_file_size(&ctx, payload_48k.len() as u64, false)
            .unwrap();
        vfs.write(&ctx, mk_write(0), &payload_48k).unwrap();
        vfs.cleanup(&ctx, None, CleanupFlags::NONE);
        vfs.close(ctx);

        backend.reset_counters();
        let (r_ctx, _) = vfs.open(&p_copy, FILE_NON_DIRECTORY_FILE, 0).unwrap();
        let mut got48 = vec![0u8; payload_48k.len()];
        let n = vfs.read(&r_ctx, 0, &mut got48).unwrap();
        assert_eq!(n, payload_48k.len());
        assert_eq!(got48, payload_48k);
        assert_eq!(
            backend.read_calls.load(Ordering::SeqCst),
            0,
            "Explorer SetEndOfFile + sequential write must also hit Write-Through cache"
        );
        vfs.cleanup(&r_ctx, None, CleanupFlags::NONE);
        vfs.close(r_ctx);

        // 3. Overwrite existing file -> 0 remote reads on immediate read-back
        let (ov_ctx, _) = vfs.open(&p_small, FILE_NON_DIRECTORY_FILE, 0).unwrap();
        vfs.overwrite(&ov_ctx, FILE_ATTRIBUTE_NORMAL, true, 0).unwrap();
        let new_bytes = b"overwritten-small-payload";
        vfs.write(&ov_ctx, mk_write(0), new_bytes).unwrap();
        vfs.cleanup(&ov_ctx, None, CleanupFlags::NONE);
        vfs.close(ov_ctx);

        backend.reset_counters();
        let (r_ctx, _) = vfs.open(&p_small, FILE_NON_DIRECTORY_FILE, 0).unwrap();
        let mut got_ov = vec![0u8; new_bytes.len()];
        let n = vfs.read(&r_ctx, 0, &mut got_ov).unwrap();
        assert_eq!(&got_ov[..n], new_bytes);
        assert_eq!(backend.read_calls.load(Ordering::SeqCst), 0);
        vfs.cleanup(&r_ctx, None, CleanupFlags::NONE);
        vfs.close(r_ctx);

        // 4. Non-contiguous random write must disable Write-Through and fall back to backend read!
        let w_rand = wide_path(r"\random_patch.bin");
        let p_rand = FspPath::from_u16_slice(&w_rand);
        let (ctx, _) = vfs.create(&p_rand, mk_create()).unwrap();
        vfs.write(&ctx, mk_write(0), b"AAAA_BBBB_CCCC").unwrap();
        vfs.write(&ctx, mk_write(5), b"ZZZZ").unwrap(); // non-contiguous!
        vfs.cleanup(&ctx, None, CleanupFlags::NONE);
        vfs.close(ctx);

        backend.reset_counters();
        let (r_ctx, _) = vfs.open(&p_rand, FILE_NON_DIRECTORY_FILE, 0).unwrap();
        let mut got_rand = vec![0u8; 14];
        let n = vfs.read(&r_ctx, 0, &mut got_rand).unwrap();
        assert_eq!(&got_rand[..n], b"AAAA_ZZZZ_CCCC");
        assert_eq!(
            backend.read_calls.load(Ordering::SeqCst),
            1,
            "non-contiguous random write must fall back cleanly to remote read"
        );
        vfs.cleanup(&r_ctx, None, CleanupFlags::NONE);
        vfs.close(r_ctx);

        // 5. Oversized file (> max_write_through_bytes = 128 KiB) must drop buffer & read from remote
        let w_big = wide_path(r"\big_160k.bin");
        let p_big = FspPath::from_u16_slice(&w_big);
        let payload_160k = vec![0x7Au8; 160 * 1024];
        let (ctx, _) = vfs.create(&p_big, mk_create()).unwrap();
        vfs.write(&ctx, mk_write(0), &payload_160k).unwrap();
        vfs.cleanup(&ctx, None, CleanupFlags::NONE);
        vfs.close(ctx);

        backend.reset_counters();
        let (r_ctx, _) = vfs.open(&p_big, FILE_NON_DIRECTORY_FILE, 0).unwrap();
        let mut got_big = vec![0u8; payload_160k.len()];
        let n = vfs.read(&r_ctx, 0, &mut got_big).unwrap();
        assert_eq!(n, payload_160k.len());
        assert_eq!(got_big, payload_160k);
        assert!(
            backend.read_calls.load(Ordering::SeqCst) >= 1,
            "files larger than max_write_through_bytes must not bypass remote read"
        );
        vfs.cleanup(&r_ctx, None, CleanupFlags::NONE);
        vfs.close(r_ctx);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn write_through_never_caches_when_remote_flush_or_close_fails_or_raced() {
        use std::sync::atomic::AtomicUsize;

        struct FaultyFlushBackend {
            inner: LocalBackend,
            fail_flush: AtomicBool,
            fail_close: AtomicBool,
            read_calls: AtomicUsize,
        }

        impl StorageBackend for FaultyFlushBackend {
            fn write_strategy(&self) -> WriteStrategy {
                WriteStrategy::DirectRandomWrite
            }
            fn stat(&self, rel_path: &str) -> BackendResult<RemoteMetadata> {
                self.inner.stat(rel_path)
            }
            fn list_dir(&self, rel_path: &str) -> BackendResult<Vec<crate::backend::RemoteEntry>> {
                self.inner.list_dir(rel_path)
            }
            fn read_at(&self, rel_path: &str, offset: u64, buf: &mut [u8]) -> BackendResult<usize> {
                self.read_calls.fetch_add(1, Ordering::SeqCst);
                self.inner.read_at(rel_path, offset, buf)
            }
            fn create_dir(&self, rel_path: &str) -> BackendResult<RemoteMetadata> {
                self.inner.create_dir(rel_path)
            }
            fn remove_file(&self, rel_path: &str) -> BackendResult<()> {
                self.inner.remove_file(rel_path)
            }
            fn remove_dir(&self, rel_path: &str) -> BackendResult<()> {
                self.inner.remove_dir(rel_path)
            }
            fn is_dir_empty_for_delete(&self, rel_path: &str) -> BackendResult<bool> {
                self.inner.is_dir_empty_for_delete(rel_path)
            }
            fn rename(&self, src: &str, dst: &str, overwrite: bool) -> BackendResult<()> {
                self.inner.rename(src, dst, overwrite)
            }
            fn create_file(&self, rel_path: &str) -> BackendResult<RemoteMetadata> {
                self.inner.create_file(rel_path)
            }
            fn write_at(
                &self,
                rel_path: &str,
                offset: u64,
                data: &[u8],
            ) -> BackendResult<RemoteMetadata> {
                self.inner.write_at(rel_path, offset, data)
            }
            fn set_len(&self, rel_path: &str, new_size: u64) -> BackendResult<RemoteMetadata> {
                self.inner.set_len(rel_path, new_size)
            }
            fn flush_file(&self, _rel_path: &str) -> BackendResult<Option<RemoteMetadata>> {
                if self.fail_flush.load(Ordering::SeqCst) {
                    Err(BackendError::Io(String::from("simulated flush failure")))
                } else {
                    Ok(None)
                }
            }
            fn close_file(&self, _rel_path: &str) -> BackendResult<()> {
                if self.fail_close.load(Ordering::SeqCst) {
                    Err(BackendError::Io(String::from("simulated close failure")))
                } else {
                    Ok(())
                }
            }
        }

        let tmp = std::env::temp_dir().join(format!("velomount_wt_fault_{}", now_filetime()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let backend = Arc::new(FaultyFlushBackend {
            inner: LocalBackend::new(&tmp, WriteStrategy::DirectRandomWrite).unwrap(),
            fail_flush: AtomicBool::new(false),
            fail_close: AtomicBool::new(true),
            read_calls: AtomicUsize::new(0),
        });
        let vfs = VeloVfs::new(backend.clone(), VeloVfsConfig::default()).unwrap();

        let mk_create = || CreateRequest {
            create_options: FILE_NON_DIRECTORY_FILE,
            granted_access: 0,
            file_attributes: FILE_ATTRIBUTE_NORMAL,
            allocation_size: 0,
            security_descriptor: None,
        };
        let mk_write = |offset| WriteMode {
            offset,
            write_to_eof: false,
            constrained_io: false,
        };

        // 1. Failing `close_file` MUST NOT populate ChunkCache!
        let w_fail = wide_path(r"\close_fail.txt");
        let p_fail = FspPath::from_u16_slice(&w_fail);
        let (ctx, _) = vfs.create(&p_fail, mk_create()).unwrap();
        vfs.write(&ctx, mk_write(0), b"must-not-cache").unwrap();
        vfs.cleanup(&ctx, None, CleanupFlags::NONE);
        vfs.close(ctx);
        assert_eq!(
            vfs.chunk_cache().current_cached_bytes(),
            0,
            "failed remote close_file must never insert into ChunkCache"
        );

        // 2. Failing `flush_file` MUST disable Write-Through and never cache even if close succeeds!
        backend.fail_flush.store(true, Ordering::SeqCst);
        backend.fail_close.store(false, Ordering::SeqCst);
        let w_ff = wide_path(r"\flush_fail.txt");
        let p_ff = FspPath::from_u16_slice(&w_ff);
        let (ctx, _) = vfs.create(&p_ff, mk_create()).unwrap();
        vfs.write(&ctx, mk_write(0), b"flush-err-payload").unwrap();
        assert!(vfs.flush(Some(&ctx)).is_err());
        vfs.cleanup(&ctx, None, CleanupFlags::NONE);
        vfs.close(ctx);
        assert_eq!(
            vfs.chunk_cache().current_cached_bytes(),
            0,
            "failed remote flush_file must disable Write-Through caching"
        );

        // 3. Concurrent second handle mutating the same file must invalidate Handle 1's stale WT!
        backend.fail_flush.store(false, Ordering::SeqCst);
        backend.fail_close.store(false, Ordering::SeqCst);
        let w_race = wide_path(r"\raced.txt");
        let p_race = FspPath::from_u16_slice(&w_race);
        let (h1, _) = vfs.create(&p_race, mk_create()).unwrap();
        vfs.write(&h1, mk_write(0), b"HANDLE_1_OLD").unwrap();

        // Handle 2 concurrently overwrites bytes in the same file before Handle 1 closes!
        let (h2, _) = vfs.open(&p_race, FILE_NON_DIRECTORY_FILE, 0).unwrap();
        vfs.write(&h2, mk_write(0), b"HANDLE_2_NEW").unwrap();
        vfs.cleanup(&h2, None, CleanupFlags::NONE);
        vfs.close(h2);

        // Handle 1 now closes: its stale generation MUST be rejected so Handle 2's data wins!
        vfs.cleanup(&h1, None, CleanupFlags::NONE);
        vfs.close(h1);

        backend.read_calls.store(0, Ordering::SeqCst);
        let (r_ctx, _) = vfs.open(&p_race, FILE_NON_DIRECTORY_FILE, 0).unwrap();
        let mut out = [0u8; 12];
        let n = vfs.read(&r_ctx, 0, &mut out).unwrap();
        assert_eq!(&out[..n], b"HANDLE_2_NEW");
        assert_eq!(
            backend.read_calls.load(Ordering::SeqCst),
            1,
            "raced writer's stale buffer must be rejected so fresh remote bytes are read"
        );
        vfs.cleanup(&r_ctx, None, CleanupFlags::NONE);
        vfs.close(r_ctx);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn staged_small_file_populates_chunk_cache_after_verified_background_upload() {
        use crate::backend::InstrumentedBackend;

        let tmp = std::env::temp_dir().join(format!("velomount_wt_staged_{}", now_filetime()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let local = LocalBackend::new(&tmp, WriteStrategy::StageAndUpload).unwrap();
        let backend = Arc::new(InstrumentedBackend::new(local, Duration::ZERO, Duration::ZERO));
        let vfs = VeloVfs::new(backend.clone(), VeloVfsConfig::default()).unwrap();

        let w_file = wide_path(r"\staged_small.txt");
        let p_file = FspPath::from_u16_slice(&w_file);
        let payload = b"staged-small-write-through-verification";
        let (ctx, _) = vfs
            .create(
                &p_file,
                CreateRequest {
                    create_options: FILE_NON_DIRECTORY_FILE,
                    granted_access: 0,
                    file_attributes: FILE_ATTRIBUTE_NORMAL,
                    allocation_size: 0,
                    security_descriptor: None,
                },
            )
            .unwrap();
        vfs.write(
            &ctx,
            WriteMode {
                offset: 0,
                write_to_eof: false,
                constrained_io: false,
            },
            payload,
        )
        .unwrap();
        vfs.cleanup(&ctx, None, CleanupFlags::NONE);
        vfs.close(ctx);

        // Wait for background upload to complete and evict local staging copy
        assert!(vfs.flush_pending_uploads(Duration::from_secs(5)));
        assert_eq!(vfs.upload_stats(), (1, 0));

        // Now open & read AFTER local staging eviction: must hit ChunkCache with 0 remote reads!
        backend.reset_counters();
        let (r_ctx, _) = vfs.open(&p_file, FILE_NON_DIRECTORY_FILE, 0).unwrap();
        let mut got = vec![0u8; payload.len()];
        let n = vfs.read(&r_ctx, 0, &mut got).unwrap();
        assert_eq!(&got[..n], payload);
        assert_eq!(
            backend.read_calls.load(Ordering::SeqCst),
            0,
            "post-upload small staged file must be served from ChunkCache with 0 remote reads"
        );
        vfs.cleanup(&r_ctx, None, CleanupFlags::NONE);
        vfs.close(r_ctx);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn remote_change_automatically_invalidates_stale_chunk_cache() {
        let tmp = std::env::temp_dir().join(format!("velomount_stale_chunk_{}", now_filetime()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        fs::write(tmp.join("shared.txt"), b"version-one-content").unwrap();

        let backend = Arc::new(LocalBackend::new(&tmp, WriteStrategy::StageAndUpload).unwrap());
        let vfs = VeloVfs::new(
            backend,
            VeloVfsConfig {
                metadata_cache: MetadataCacheConfig {
                    entry_ttl: Duration::from_millis(20),
                    dir_ttl: Duration::from_millis(20),
                    ..MetadataCacheConfig::default()
                },
                ..VeloVfsConfig::default()
            },
        )
        .unwrap();

        let w_file = wide_path(r"\shared.txt");
        let p_file = FspPath::from_u16_slice(&w_file);

        // 1. Read v1 into ChunkCache
        let (c1, _) = vfs.open(&p_file, FILE_NON_DIRECTORY_FILE, ACCESS_FILE_READ_DATA).unwrap();
        let mut b1 = vec![0u8; 64];
        let n1 = vfs.read(&c1, 0, &mut b1).unwrap();
        assert_eq!(&b1[..n1], b"version-one-content");
        vfs.close(c1);

        // 2. External user modifies remote file out-of-band; wait for MetadataCache TTL
        std::thread::sleep(Duration::from_millis(40));
        fs::write(tmp.join("shared.txt"), b"version-TWO-updated-by-peer!!").unwrap();

        // 3. Without any manual clear_caches(), next open & read must see v2!
        let (c2, info2) = vfs
            .open(&p_file, FILE_NON_DIRECTORY_FILE, ACCESS_FILE_READ_DATA)
            .unwrap();
        assert_eq!(info2.file_size, 29);
        let mut b2 = vec![0u8; 64];
        let n2 = vfs.read(&c2, 0, &mut b2).unwrap();
        assert_eq!(&b2[..n2], b"version-TWO-updated-by-peer!!");
        vfs.close(c2);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn staged_conflict_preserves_backup_copy_instead_of_overwriting() {
        let tmp = std::env::temp_dir().join(format!("velomount_conflict_copy_{}", now_filetime()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        fs::write(tmp.join("plan.txt"), b"initial-v1").unwrap();

        let conflicts: Arc<Mutex<Vec<(String, String, String)>>> =
            Arc::new(Mutex::new(Vec::new()));
        let conflicts_cb = conflicts.clone();

        let backend = Arc::new(LocalBackend::new(&tmp, WriteStrategy::StageAndUpload).unwrap());
        let vfs = VeloVfs::new(
            backend,
            VeloVfsConfig {
                staging: StagingConfig {
                    conflict_protection: true,
                    conflict_host_tag: String::from("PC-BOB"),
                    on_upload_conflict: Some(Arc::new(move |orig, bak, reason| {
                        conflicts_cb.lock().unwrap().push((
                            orig.to_string(),
                            bak.to_string(),
                            reason.to_string(),
                        ));
                    })),
                    ..StagingConfig::default()
                },
                ..VeloVfsConfig::default()
            },
        )
        .unwrap();

        let w_file = wide_path(r"\plan.txt");
        let p_file = FspPath::from_u16_slice(&w_file);

        // Bob opens and edits while file is still v1
        let (ctx, _) = vfs
            .open(&p_file, FILE_NON_DIRECTORY_FILE, ACCESS_FILE_WRITE_DATA)
            .unwrap();
        vfs.overwrite(&ctx, FILE_ATTRIBUTE_ARCHIVE, false, 0).unwrap();
        vfs.write(
            &ctx,
            WriteMode {
                offset: 0,
                write_to_eof: false,
                constrained_io: false,
            },
            b"bobs-offline-edits",
        )
        .unwrap();

        // Meanwhile, Alice updates the remote file out-of-band before Bob closes!
        std::thread::sleep(Duration::from_millis(25));
        fs::write(tmp.join("plan.txt"), b"alices-newer-saved-version").unwrap();

        // Bob closes -> background upload detects remote change and writes conflict backup copy
        vfs.cleanup(&ctx, None, CleanupFlags::NONE);
        vfs.close(ctx);
        assert!(vfs.flush_pending_uploads(Duration::from_secs(5)));

        // Alice's original file MUST remain intact!
        assert_eq!(
            fs::read_to_string(tmp.join("plan.txt")).unwrap(),
            "alices-newer-saved-version"
        );
        assert_eq!(vfs.conflict_backup_count(), 1);
        let events = conflicts.lock().unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].0, "/plan.txt");
        let backup_name = events[0].1.trim_start_matches('/');
        assert!(backup_name.contains("conflict - PC-BOB"));
        assert!(backup_name.ends_with(".txt"));
        assert_eq!(
            fs::read_to_string(tmp.join(backup_name)).unwrap(),
            "bobs-offline-edits"
        );

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn file_lock_denies_second_writer_marks_readonly_and_releases_after_upload() {
        use crate::file_lock::FileLockMode;

        let tmp = std::env::temp_dir().join(format!("velomount_vfs_lock_{}", now_filetime()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        fs::write(tmp.join("Budget.xlsx"), b"initial-sheet").unwrap();

        let bob_notices: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));
        let bob_notices_cb = bob_notices.clone();

        let backend = Arc::new(LocalBackend::new(&tmp, WriteStrategy::StageAndUpload).unwrap());
        let vfs_alice = VeloVfs::new(
            backend.clone(),
            VeloVfsConfig {
                metadata_cache: MetadataCacheConfig {
                    entry_ttl: Duration::from_millis(20),
                    dir_ttl: Duration::from_millis(20),
                    ..MetadataCacheConfig::default()
                },
                file_lock: FileLockConfig {
                    mode: FileLockMode::LockfileOnly,
                    owner_label: String::from("Alice@PC-A"),
                    client_id: String::from("alice-id"),
                    lease_ttl_secs: 60,
                    ..FileLockConfig::default()
                },
                ..VeloVfsConfig::default()
            },
        )
        .unwrap();

        let vfs_bob = VeloVfs::new(
            backend,
            VeloVfsConfig {
                metadata_cache: MetadataCacheConfig {
                    entry_ttl: Duration::from_millis(20),
                    dir_ttl: Duration::from_millis(20),
                    ..MetadataCacheConfig::default()
                },
                file_lock: FileLockConfig {
                    mode: FileLockMode::LockfileOnly,
                    owner_label: String::from("Bob@PC-B"),
                    client_id: String::from("bob-id"),
                    lease_ttl_secs: 60,
                    on_locked_by_other: Some(Arc::new(move |path, owner| {
                        bob_notices_cb
                            .lock()
                            .unwrap()
                            .push((path.to_string(), owner.to_string()));
                    })),
                    ..FileLockConfig::default()
                },
                ..VeloVfsConfig::default()
            },
        )
        .unwrap();

        let w_file = wide_path(r"\Budget.xlsx");
        let p_file = FspPath::from_u16_slice(&w_file);

        // 1. Alice opens for read+write -> acquires lock cleanly
        let (a_ctx, a_info) = vfs_alice
            .open(
                &p_file,
                FILE_NON_DIRECTORY_FILE,
                ACCESS_FILE_READ_DATA | ACCESS_FILE_WRITE_DATA,
            )
            .unwrap();
        assert_eq!(a_info.file_attributes & FILE_ATTRIBUTE_READONLY, 0);
        assert!(tmp.join(".velolock.Budget.xlsx").is_file());

        // 2. Bob tries to open for write -> SHARING_VIOLATION + notified of Alice
        let bob_write_err = vfs_bob
            .open(
                &p_file,
                FILE_NON_DIRECTORY_FILE,
                ACCESS_FILE_READ_DATA | ACCESS_FILE_WRITE_DATA,
            )
            .err();
        assert_eq!(bob_write_err, Some(NtStatus::SHARING_VIOLATION));
        assert!(
            bob_notices
                .lock()
                .unwrap()
                .iter()
                .any(|(p, o)| p == "/Budget.xlsx" && o == "Alice@PC-A"),
            "Bob must be notified that Alice@PC-A owns the lock"
        );

        // 3. Bob opens read-only -> succeeds AND dynamically receives FILE_ATTRIBUTE_READONLY!
        let (b_ctx, b_info) = vfs_bob
            .open(&p_file, FILE_NON_DIRECTORY_FILE, ACCESS_FILE_READ_DATA)
            .unwrap();
        assert_ne!(
            b_info.file_attributes & FILE_ATTRIBUTE_READONLY,
            0,
            "second user must see FILE_ATTRIBUTE_READONLY while Alice holds lock"
        );
        // Bob cannot delete Alice's locked file
        assert_eq!(
            vfs_bob.can_delete(&b_ctx, &p_file).err(),
            Some(NtStatus::SHARING_VIOLATION)
        );
        vfs_bob.close(b_ctx);

        // 4. Alice saves edits and closes -> upload completes -> lock is automatically released
        vfs_alice
            .overwrite(&a_ctx, FILE_ATTRIBUTE_ARCHIVE, false, 0)
            .unwrap();
        vfs_alice
            .write(
                &a_ctx,
                WriteMode {
                    offset: 0,
                    write_to_eof: false,
                    constrained_io: false,
                },
                b"alice-final-sheet",
            )
            .unwrap();
        vfs_alice.cleanup(&a_ctx, None, CleanupFlags::NONE);
        vfs_alice.close(a_ctx);
        assert!(vfs_alice.flush_pending_uploads(Duration::from_secs(5)));
        // Give the upload worker a tiny moment to run `on_upload_finished` unlock callback
        for _ in 0..20 {
            if !tmp.join(".velolock.Budget.xlsx").exists() {
                break;
            }
            std::thread::sleep(Duration::from_millis(15));
        }
        assert!(
            !tmp.join(".velolock.Budget.xlsx").exists(),
            "lockfile must be removed once Alice's upload completes"
        );

        // 5. Bob can now acquire write access and reads Alice's latest content (not stale!)
        std::thread::sleep(Duration::from_millis(30));
        let (b_ctx2, b_info2) = vfs_bob
            .open(
                &p_file,
                FILE_NON_DIRECTORY_FILE,
                ACCESS_FILE_READ_DATA | ACCESS_FILE_WRITE_DATA,
            )
            .unwrap();
        assert_eq!(b_info2.file_attributes & FILE_ATTRIBUTE_READONLY, 0);
        let mut got = vec![0u8; 64];
        let n = vfs_bob.read(&b_ctx2, 0, &mut got).unwrap();
        assert_eq!(&got[..n], b"alice-final-sheet");
        vfs_bob.cleanup(&b_ctx2, None, CleanupFlags::NONE);
        vfs_bob.close(b_ctx2);

        drop(vfs_alice);
        drop(vfs_bob);
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn transfer_snapshot_tracks_read_write_counters_and_upload_success_hook() {
        let tmp = std::env::temp_dir().join(format!("velomount_telem_vfs_{}", now_filetime()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let uploaded_log: Arc<Mutex<Vec<(String, u64)>>> = Arc::new(Mutex::new(Vec::new()));
        let log_clone = uploaded_log.clone();
        let backend = Arc::new(LocalBackend::new(&tmp, WriteStrategy::StageAndUpload).unwrap());
        let vfs = VeloVfs::new(
            backend,
            VeloVfsConfig {
                staging: StagingConfig {
                    on_upload_success: Some(Arc::new(move |p, sz| {
                        log_clone
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .push((p.to_string(), sz));
                    })),
                    ..StagingConfig::default()
                },
                ..VeloVfsConfig::default()
            },
        )
        .unwrap();

        let w_file = wide_path(r"\video.bin");
        let p_file = FspPath::from_u16_slice(&w_file);
        let (ctx, _) = vfs
            .create(
                &p_file,
                CreateRequest {
                    create_options: FILE_NON_DIRECTORY_FILE,
                    file_attributes: FILE_ATTRIBUTE_ARCHIVE,
                    security_descriptor: None,
                    allocation_size: 0,
                    granted_access: ACCESS_FILE_READ_DATA | ACCESS_FILE_WRITE_DATA,
                },
            )
            .unwrap();
        let payload = vec![0x5Au8; 600 * 1024]; // 600 KiB > 256 KiB chunk loop
        vfs.write(
            &ctx,
            WriteMode {
                offset: 0,
                write_to_eof: false,
                constrained_io: false,
            },
            &payload,
        )
        .unwrap();
        vfs.cleanup(&ctx, None, CleanupFlags::NONE);
        vfs.close(ctx);
        assert!(vfs.flush_pending_uploads(Duration::from_secs(5)));

        let snap_after_write = vfs.transfer_snapshot();
        assert_eq!(snap_after_write.total_write_bytes, payload.len() as u64);
        assert_eq!(snap_after_write.pending_uploads, 0);
        assert_eq!(
            *uploaded_log.lock().unwrap(),
            vec![(String::from("/video.bin"), payload.len() as u64)]
        );

        let (rctx, _) = vfs
            .open(&p_file, FILE_NON_DIRECTORY_FILE, ACCESS_FILE_READ_DATA)
            .unwrap();
        let mut rbuf = vec![0u8; 128 * 1024];
        let rn = vfs.read(&rctx, 0, &mut rbuf).unwrap();
        assert_eq!(rn, rbuf.len());
        vfs.cleanup(&rctx, None, CleanupFlags::NONE);
        vfs.close(rctx);

        let snap_after_read = vfs.transfer_snapshot();
        assert_eq!(snap_after_read.total_read_bytes, rbuf.len() as u64);

        drop(vfs);
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn overwrite_immediately_after_rename_does_not_false_conflict_when_remote_mutates_etag_and_mtime() {
        use std::collections::HashMap;
        use std::sync::atomic::AtomicU64;

        type MockFileMap = HashMap<String, (Vec<u8>, u64, u64)>;

        struct SharePointLikeBackend {
            files: Mutex<MockFileMap>,
            ver: AtomicU64,
            return_meta_on_rename: bool,
        }
        impl SharePointLikeBackend {
            fn new(return_meta_on_rename: bool) -> Self {
                Self {
                    files: Mutex::new(HashMap::new()),
                    ver: AtomicU64::new(1),
                    return_meta_on_rename,
                }
            }
            fn make_md(size: u64, ver: u64, mtime: u64) -> RemoteMetadata {
                RemoteMetadata {
                    kind: EntryKind::File,
                    size,
                    read_only: false,
                    creation_time: mtime,
                    last_access_time: mtime,
                    last_write_time: mtime,
                    etag: Some(format!("\"{{GUID}},{ver}\"")),
                }
            }
        }
        impl StorageBackend for SharePointLikeBackend {
            fn write_strategy(&self) -> WriteStrategy {
                WriteStrategy::StageAndUpload
            }
            fn stat(&self, rel_path: &str) -> BackendResult<RemoteMetadata> {
                if rel_path == "/" {
                    return Ok(RemoteMetadata {
                        kind: EntryKind::Directory,
                        size: 0,
                        read_only: false,
                        creation_time: 100,
                        last_access_time: 100,
                        last_write_time: 100,
                        etag: None,
                    });
                }
                let guard = self.files.lock().unwrap();
                guard
                    .get(rel_path)
                    .map(|(d, v, m)| Self::make_md(d.len() as u64, *v, *m))
                    .ok_or(BackendError::NotFound)
            }
            fn list_dir(&self, rel_path: &str) -> BackendResult<Vec<crate::backend::RemoteEntry>> {
                if rel_path != "/" {
                    return Err(BackendError::NotFound);
                }
                let guard = self.files.lock().unwrap();
                Ok(guard
                    .iter()
                    .map(|(k, (d, v, m))| crate::backend::RemoteEntry {
                        name: k.trim_start_matches('/').to_string(),
                        metadata: Self::make_md(d.len() as u64, *v, *m),
                    })
                    .collect())
            }
            fn read_at(&self, rel_path: &str, offset: u64, buf: &mut [u8]) -> BackendResult<usize> {
                let guard = self.files.lock().unwrap();
                let (data, _, _) = guard.get(rel_path).ok_or(BackendError::NotFound)?;
                let start = (offset as usize).min(data.len());
                let n = (data.len() - start).min(buf.len());
                buf[..n].copy_from_slice(&data[start..start + n]);
                Ok(n)
            }
            fn create_dir(&self, _rel_path: &str) -> BackendResult<RemoteMetadata> {
                Err(BackendError::Unsupported)
            }
            fn remove_file(&self, rel_path: &str) -> BackendResult<()> {
                self.files.lock().unwrap().remove(rel_path);
                Ok(())
            }
            fn remove_dir(&self, _rel_path: &str) -> BackendResult<()> {
                Err(BackendError::Unsupported)
            }
            fn is_dir_empty_for_delete(&self, _rel_path: &str) -> BackendResult<bool> {
                Ok(true)
            }
            fn rename(&self, src_path: &str, dst_path: &str, _overwrite: bool) -> BackendResult<()> {
                let mut guard = self.files.lock().unwrap();
                let (data, _, _) = guard.remove(src_path).ok_or(BackendError::NotFound)?;
                // Simulate SharePoint / S3 bumping BOTH ETag version and mtime on rename!
                let new_ver = self.ver.fetch_add(1, Ordering::SeqCst) + 1;
                let new_mtime = 10_000 + new_ver * 1000;
                guard.insert(dst_path.to_string(), (data, new_ver, new_mtime));
                Ok(())
            }
            fn rename_with_lock_returning_meta(
                &self,
                src_path: &str,
                dst_path: &str,
                overwrite: bool,
                _src_token: Option<&str>,
                _dst_token: Option<&str>,
            ) -> BackendResult<Option<RemoteMetadata>> {
                self.rename(src_path, dst_path, overwrite)?;
                if self.return_meta_on_rename {
                    Ok(Some(self.stat(dst_path)?))
                } else {
                    Ok(None)
                }
            }
            fn put_staged_file(
                &self,
                rel_path: &str,
                staged_path: &std::path::Path,
                _expected_size: u64,
            ) -> BackendResult<RemoteMetadata> {
                let bytes = fs::read(staged_path).map_err(|e| BackendError::Io(e.to_string()))?;
                let new_ver = self.ver.fetch_add(1, Ordering::SeqCst) + 1;
                let new_mtime = 10_000 + new_ver * 1000;
                let md = Self::make_md(bytes.len() as u64, new_ver, new_mtime);
                self.files
                    .lock()
                    .unwrap()
                    .insert(rel_path.to_string(), (bytes, new_ver, new_mtime));
                Ok(md)
            }
        }

        // Test BOTH modes: backend returning fresh meta on rename (OneDrive) AND backend returning None (S3/WebDAV/GDrive)
        for return_meta in [true, false] {
            let conflicts = Arc::new(Mutex::new(Vec::<String>::new()));
            let conf_cb = conflicts.clone();
            let backend = Arc::new(SharePointLikeBackend::new(return_meta));
            let vfs = VeloVfs::new(
                backend.clone(),
                VeloVfsConfig {
                    staging: StagingConfig {
                        conflict_protection: true,
                        on_upload_conflict: Some(Arc::new(move |orig, backup, reason| {
                            conf_cb
                                .lock()
                                .unwrap()
                                .push(format!("{orig} -> {backup}: {reason}"));
                        })),
                        ..StagingConfig::default()
                    },
                    ..VeloVfsConfig::default()
                },
            )
            .unwrap();

            // 1. Create a.tmp (128 KiB), close, immediately rename a.tmp -> a.bin
            let w_tmp = wide_path(r"\a.tmp");
            let p_tmp = FspPath::from_u16_slice(&w_tmp);
            let w_bin = wide_path(r"\a.bin");
            let p_bin = FspPath::from_u16_slice(&w_bin);
            let (ctx, _) = vfs
                .create(
                    &p_tmp,
                    CreateRequest {
                        create_options: FILE_NON_DIRECTORY_FILE,
                        file_attributes: FILE_ATTRIBUTE_ARCHIVE,
                        security_descriptor: None,
                        allocation_size: 0,
                        granted_access: ACCESS_FILE_READ_DATA | ACCESS_FILE_WRITE_DATA,
                    },
                )
                .unwrap();
            let v1 = vec![0xAAu8; 128 * 1024];
            vfs.write(
                &ctx,
                WriteMode {
                    offset: 0,
                    write_to_eof: false,
                    constrained_io: false,
                },
                &v1,
            )
            .unwrap();
            vfs.cleanup(&ctx, None, CleanupFlags::NONE);
            vfs.close(ctx);

            let (rctx, _) = vfs
                .open(&p_tmp, FILE_NON_DIRECTORY_FILE, ACCESS_FILE_WRITE_DATA)
                .unwrap();
            vfs.rename(&rctx, &p_tmp, &p_bin, true).unwrap();
            vfs.cleanup(&rctx, None, CleanupFlags::NONE);
            vfs.close(rctx);

            // 2. Immediately overwrite a.bin with v2 (64 KiB) within MetadataCache TTL!
            let (octx, _) = vfs
                .open(&p_bin, FILE_NON_DIRECTORY_FILE, ACCESS_FILE_WRITE_DATA)
                .unwrap();
            vfs.overwrite(&octx, FILE_ATTRIBUTE_ARCHIVE, true, 0)
                .unwrap();
            let v2 = vec![0xBBu8; 64 * 1024];
            vfs.write(
                &octx,
                WriteMode {
                    offset: 0,
                    write_to_eof: false,
                    constrained_io: false,
                },
                &v2,
            )
            .unwrap();
            vfs.cleanup(&octx, None, CleanupFlags::NONE);
            vfs.close(octx);
            assert!(vfs.flush_pending_uploads(Duration::from_secs(5)));

            // Must NOT create any conflict copy, and remote `/a.bin` MUST hold v2 (64 KiB)!
            assert!(
                conflicts.lock().unwrap().is_empty(),
                "return_meta={return_meta}: unexpected false conflicts: {:?}",
                *conflicts.lock().unwrap()
            );
            let remote_files = backend.files.lock().unwrap();
            assert_eq!(remote_files.len(), 1);
            assert_eq!(remote_files.get("/a.bin").unwrap().0, v2);
        }
    }

    #[test]
    fn local_disk_mode_blocks_windows_system_dir_creation_and_recycle_bin_moves() {
        let tmp = std::env::temp_dir().join(format!(
            "velomount_sysdir_guard_{}",
            now_filetime()
        ));
        std::fs::create_dir_all(&tmp).unwrap();
        let backend = Arc::new(
            crate::backend::LocalBackend::new(&tmp, WriteStrategy::DirectRandomWrite).unwrap(),
        );
        let vfs = VeloVfs::new(
            backend,
            VeloVfsConfig {
                block_windows_system_dirs: true,
                ..VeloVfsConfig::default()
            },
        )
        .unwrap();

        for blocked in [
            r"\$RECYCLE.BIN",
            r"\$Recycle.Bin\S-1-5-21",
            r"\System Volume Information",
            r"\System Volume Information\WPSettings.dat",
            r"\RECYCLER",
            r"\Recycled",
        ] {
            let w = wide_path(blocked);
            let p = FspPath::from_u16_slice(&w);
            let err = vfs
                .create(
                    &p,
                    CreateRequest {
                        create_options: FILE_DIRECTORY_FILE,
                        file_attributes: FILE_ATTRIBUTE_DIRECTORY,
                        security_descriptor: None,
                        allocation_size: 0,
                        granted_access: ACCESS_FILE_WRITE_DATA,
                    },
                )
                .err()
                .expect("system dir creation must be rejected");
            assert_eq!(err, NtStatus::ACCESS_DENIED, "path={blocked}");
        }

        // Normal file creation succeeds, while moving it into \$RECYCLE.BIN is rejected cleanly
        let w_ok = wide_path(r"\report.txt");
        let p_ok = FspPath::from_u16_slice(&w_ok);
        let (ctx, _) = vfs
            .create(
                &p_ok,
                CreateRequest {
                    create_options: FILE_NON_DIRECTORY_FILE,
                    file_attributes: FILE_ATTRIBUTE_ARCHIVE,
                    security_descriptor: None,
                    allocation_size: 0,
                    granted_access: ACCESS_FILE_READ_DATA | ACCESS_FILE_WRITE_DATA,
                },
            )
            .unwrap();
        let w_trash = wide_path(r"\$RECYCLE.BIN\$R12345.txt");
        let p_trash = FspPath::from_u16_slice(&w_trash);
        let rename_err = vfs.rename(&ctx, &p_ok, &p_trash, true).unwrap_err();
        assert_eq!(rename_err, NtStatus::ACCESS_DENIED);
        vfs.cleanup(&ctx, None, CleanupFlags::NONE);
        vfs.close(ctx);

        assert!(!tmp.join("$RECYCLE.BIN").exists());
        assert!(!tmp.join("System Volume Information").exists());
        assert!(tmp.join("report.txt").is_file());
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
