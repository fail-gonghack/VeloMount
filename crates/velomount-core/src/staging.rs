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
use std::time::{Duration, Instant};

use winfsp_dl::now_filetime;

use crate::backend::{BackendError, BackendResult, EntryKind, RemoteMetadata, StorageBackend};
use crate::chunk_cache::ChunkCache;
use crate::metadata_cache::{normalize_rel_path, split_parent_and_leaf, MetadataCache};

const HYDRATE_BUF_SIZE: usize = 1024 * 1024; // 1 MiB streaming buffer

static INSTANCE_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Callback invoked when a background staged upload fails (`(remote_rel_path, error)`).
pub type UploadErrorHook = Arc<dyn Fn(&str, &BackendError) + Send + Sync>;

/// Configuration for `StagingManager`.
#[derive(Clone)]
pub struct StagingConfig {
    /// Directory for temporary staged write files (defaults to `%TEMP%\velomount-stage-*`).
    pub staging_dir: Option<PathBuf>,
    /// Number of background upload worker threads (default: 2).
    pub upload_workers: usize,
    /// Hard upper bound on total concurrent staged bytes on local disk (default: 2 GiB).
    pub max_staging_bytes: u64,
    /// Optional hook invoked whenever a background staged upload fails (e.g. for tray notifications).
    pub on_upload_error: Option<UploadErrorHook>,
}

impl fmt::Debug for StagingConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StagingConfig")
            .field("staging_dir", &self.staging_dir)
            .field("upload_workers", &self.upload_workers)
            .field("max_staging_bytes", &self.max_staging_bytes)
            .field("has_upload_error_hook", &self.on_upload_error.is_some())
            .finish()
    }
}

impl Default for StagingConfig {
    fn default() -> Self {
        Self {
            staging_dir: None,
            upload_workers: 2,
            max_staging_bytes: 2 * 1024 * 1024 * 1024, // 2 GiB ceiling
            on_upload_error: None,
        }
    }
}

struct StagedState {
    canonical_path: String,
    local_path: PathBuf,
    size: u64,
    last_write_time: u64,
    open_handles: usize,
    write_handles: usize,
    dirty_generation: u64,
    uploaded_generation: u64,
    exists_on_remote: bool,
    uploading: bool,
    deleted: bool,
}

struct StagedEntry {
    state: Mutex<StagedState>,
}

struct UploadTask {
    file_id: u64,
}

struct StagingCore<B: StorageBackend> {
    backend: Arc<B>,
    meta_cache: Arc<MetadataCache>,
    chunk_cache: Arc<ChunkCache<B>>,
    staging_dir: PathBuf,
    max_staging_bytes: u64,
    total_staged_bytes: AtomicU64,
    entries: Mutex<HashMap<u64, Arc<StagedEntry>>>,
    active_or_queued_uploads: Mutex<usize>,
    idle_cvar: Condvar,
    upload_tx: Mutex<Option<Sender<UploadTask>>>,
    on_upload_error: Option<UploadErrorHook>,
    completed_uploads: AtomicUsize,
    failed_uploads: AtomicUsize,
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
        let staging_dir = match config.staging_dir {
            Some(dir) => dir,
            None => {
                let id = INSTANCE_COUNTER.fetch_add(1, Ordering::Relaxed);
                std::env::temp_dir().join(format!(
                    "velomount-stage-{}-{id}",
                    std::process::id()
                ))
            }
        };
        fs::create_dir_all(&staging_dir)?;

        let worker_count = config.upload_workers.max(1);
        let (tx, rx) = mpsc::channel::<UploadTask>();
        let shared_rx = Arc::new(Mutex::new(rx));

        let core = Arc::new(StagingCore {
            backend,
            meta_cache,
            chunk_cache,
            staging_dir,
            max_staging_bytes: config.max_staging_bytes.max(1024 * 1024),
            total_staged_bytes: AtomicU64::new(0),
            entries: Mutex::new(HashMap::new()),
            active_or_queued_uploads: Mutex::new(0),
            idle_cvar: Condvar::new(),
            upload_tx: Mutex::new(Some(tx)),
            on_upload_error: config.on_upload_error,
            completed_uploads: AtomicUsize::new(0),
            failed_uploads: AtomicUsize::new(0),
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
                        },
                    ));
                }
            }
        }
        out
    }

    /// Stages a brand-new 0-byte file on `Create` without blocking on network upload.
    pub fn create_new_staged(&self, file_id: u64, canonical_path: &str) -> BackendResult<()> {
        let local_path = self.core.staging_dir.join(format!("stage_{file_id}.bin"));
        File::create(&local_path).map_err(|e| BackendError::Io(e.to_string()))?;

        let now = now_filetime();
        let entry = Arc::new(StagedEntry {
            state: Mutex::new(StagedState {
                canonical_path: canonical_path.to_string(),
                local_path,
                size: 0,
                last_write_time: now,
                open_handles: 1,
                write_handles: 1,
                dirty_generation: 1,
                uploaded_generation: 0,
                exists_on_remote: false,
                uploading: false,
                deleted: false,
            }),
        });

        self.core
            .entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(file_id, entry);
        Ok(())
    }

    /// Truncates or creates an empty local staged file for `Overwrite`.
    pub fn overwrite_staged(
        &self,
        file_id: u64,
        canonical_path: &str,
        opened_already_counted: bool,
    ) -> BackendResult<u64> {
        let entry = self.get_or_init_hydrated(
            file_id,
            canonical_path,
            0,
            true,
            opened_already_counted,
        )?;
        let now = now_filetime();
        let mut st = entry.state.lock().unwrap_or_else(|e| e.into_inner());
        File::create(&st.local_path).map_err(|e| BackendError::Io(e.to_string()))?;
        self.adjust_staged_bytes(st.size, 0)?;
        st.size = 0;
        st.last_write_time = now;
        st.dirty_generation += 1;
        Ok(now)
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

        let st = entry.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.deleted {
            return Some(Err(BackendError::NotFound));
        }
        if offset >= st.size || dst.is_empty() {
            return Some(Ok(0));
        }

        let res = (|| -> BackendResult<usize> {
            let mut f = File::open(&st.local_path).map_err(|e| BackendError::Io(e.to_string()))?;
            f.seek(SeekFrom::Start(offset))
                .map_err(|e| BackendError::Io(e.to_string()))?;
            let max_to_read = (st.size - offset).min(dst.len() as u64) as usize;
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
        remote_size: u64,
        offset: u64,
        write_to_eof: bool,
        constrained_io: bool,
        data: &[u8],
        opened_already_counted: bool,
    ) -> BackendResult<(usize, u64, u64, bool)> {
        let existed_before = self
            .core
            .entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains_key(&file_id);
        let entry = self.get_or_init_hydrated(
            file_id,
            canonical_path,
            remote_size,
            false,
            opened_already_counted,
        )?;
        let newly_tracked = !existed_before && !opened_already_counted;

        let mut st = entry.state.lock().unwrap_or_else(|e| e.into_inner());
        let start = if write_to_eof { st.size } else { offset };
        let write_len = if constrained_io {
            if start >= st.size {
                return Ok((0, st.size, st.last_write_time, newly_tracked));
            }
            data.len().min((st.size - start) as usize)
        } else {
            data.len()
        };

        let new_end = start
            .checked_add(write_len as u64)
            .ok_or(BackendError::DiskFull)?;
        let new_size = st.size.max(new_end);
        self.adjust_staged_bytes(st.size, new_size)?;

        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&st.local_path)
            .map_err(|e| BackendError::Io(e.to_string()))?;
        if start > st.size {
            f.set_len(start)
                .map_err(|e| BackendError::Io(e.to_string()))?;
        }
        f.seek(SeekFrom::Start(start))
            .map_err(|e| BackendError::Io(e.to_string()))?;
        f.write_all(&data[..write_len])
            .map_err(|e| BackendError::Io(e.to_string()))?;

        let now = now_filetime();
        st.size = new_size;
        st.last_write_time = now;
        st.dirty_generation += 1;
        Ok((write_len, new_size, now, newly_tracked))
    }

    /// Resizes a staged file (hydrating from remote first if not yet staged).
    /// Returns `(new_size, new_last_write_time, newly_registered_handle)`.
    pub fn set_len(
        &self,
        file_id: u64,
        canonical_path: &str,
        remote_size: u64,
        new_size: u64,
        opened_already_counted: bool,
    ) -> BackendResult<(u64, u64, bool)> {
        let existed_before = self
            .core
            .entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains_key(&file_id);
        let entry = self.get_or_init_hydrated(
            file_id,
            canonical_path,
            remote_size,
            false,
            opened_already_counted,
        )?;
        let newly_tracked = !existed_before && !opened_already_counted;

        let mut st = entry.state.lock().unwrap_or_else(|e| e.into_inner());
        self.adjust_staged_bytes(st.size, new_size)?;
        let f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .open(&st.local_path)
            .map_err(|e| BackendError::Io(e.to_string()))?;
        f.set_len(new_size)
            .map_err(|e| BackendError::Io(e.to_string()))?;

        let now = now_filetime();
        st.size = new_size;
        st.last_write_time = now;
        st.dirty_generation += 1;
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
        let should_enqueue = {
            let mut st = entry.state.lock().unwrap_or_else(|e| e.into_inner());
            if was_counted {
                st.open_handles = st.open_handles.saturating_sub(1);
            }
            if was_writer {
                st.write_handles = st.write_handles.saturating_sub(1);
            }
            if st.deleted {
                if st.open_handles == 0 && st.write_handles == 0 && !st.uploading {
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

        if should_enqueue {
            self.enqueue_upload(file_id, &entry);
        } else if evict_clean {
            let mut map = self.core.entries.lock().unwrap_or_else(|e| e.into_inner());
            let st = entry.state.lock().unwrap_or_else(|e| e.into_inner());
            if (st.deleted
                || (st.open_handles == 0
                    && st.write_handles == 0
                    && st.exists_on_remote
                    && st.dirty_generation == st.uploaded_generation))
                && !st.uploading
            {
                self.core
                    .total_staged_bytes
                    .fetch_sub(st.size, Ordering::SeqCst);
                let _ = fs::remove_file(&st.local_path);
                drop(st);
                map.remove(&file_id);
            }
        }
    }

    /// Synchronously uploads a dirty staged file right now (used before `backend.rename` or on explicit volume flush).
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

        let (gen_to_upload, remote_path, snap_path, snap_size) = {
            let st = entry.state.lock().unwrap_or_else(|e| e.into_inner());
            if st.deleted || st.dirty_generation <= st.uploaded_generation {
                return Ok(());
            }
            let snap = self
                .core
                .staging_dir
                .join(format!("sync_{file_id}_gen{}.tmp", st.dirty_generation));
            fs::copy(&st.local_path, &snap).map_err(|e| BackendError::Io(e.to_string()))?;
            (
                st.dirty_generation,
                st.canonical_path.clone(),
                snap,
                st.size,
            )
        };

        let res = self
            .core
            .backend
            .put_staged_file(&remote_path, &snap_path, snap_size);
        let _ = fs::remove_file(&snap_path);
        let md = res?;

        {
            let mut st = entry.state.lock().unwrap_or_else(|e| e.into_inner());
            st.exists_on_remote = true;
            if gen_to_upload > st.uploaded_generation {
                st.uploaded_generation = gen_to_upload;
            }
        }
        self.core.chunk_cache.invalidate_file(file_id);
        self.core.meta_cache.on_updated(&remote_path, md);
        Ok(())
    }

    /// Updates `canonical_path` on a staged entry when the file is renamed.
    pub fn on_renamed(&self, file_id: u64, new_canonical_path: &str) {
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
        }
    }

    /// Cancels and deletes any staged data for `file_id` (called on 2-phase `CleanupFlags::DELETE`).
    /// Returns `exists_on_remote` so the caller knows whether `backend.remove_file` is needed.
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
        let existed_remote = st.exists_on_remote;
        let _ = self.adjust_staged_bytes(st.size, 0);
        st.size = 0;
        let _ = fs::remove_file(&st.local_path);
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
                if !st.deleted && st.dirty_generation > st.uploaded_generation && !st.uploading {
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
            .is_some_and(|tx| tx.send(UploadTask { file_id }).is_ok());

        if !sent {
            let mut st = entry.state.lock().unwrap_or_else(|e| e.into_inner());
            st.uploading = false;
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

    fn adjust_staged_bytes(&self, old_size: u64, new_size: u64) -> BackendResult<()> {
        if new_size > old_size {
            let delta = new_size - old_size;
            let prev = self
                .core
                .total_staged_bytes
                .fetch_add(delta, Ordering::SeqCst);
            if prev.saturating_add(delta) > self.core.max_staging_bytes {
                self.core
                    .total_staged_bytes
                    .fetch_sub(delta, Ordering::SeqCst);
                return Err(BackendError::DiskFull);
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
        remote_size: u64,
        skip_hydrate: bool,
        opened_already_counted: bool,
    ) -> BackendResult<Arc<StagedEntry>> {
        if let Some(existing) = self
            .core
            .entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&file_id)
            .cloned()
        {
            return Ok(existing);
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
            drop(map);
            let _ = fs::remove_file(&tmp_hydrate);
            let _ = self.adjust_staged_bytes(actual_len, 0);
            if !opened_already_counted {
                let mut st = raced.state.lock().unwrap_or_else(|e| e.into_inner());
                st.open_handles += 1;
            }
            return Ok(raced);
        }

        let final_path = self.core.staging_dir.join(format!("stage_{file_id}.bin"));
        fs::rename(&tmp_hydrate, &final_path).map_err(|e| {
            let _ = fs::remove_file(&tmp_hydrate);
            let _ = self.adjust_staged_bytes(actual_len, 0);
            BackendError::Io(e.to_string())
        })?;

        let entry = Arc::new(StagedEntry {
            state: Mutex::new(StagedState {
                canonical_path: canonical_path.to_string(),
                local_path: final_path,
                size: actual_len,
                last_write_time: now_filetime(),
                open_handles: 1,
                write_handles: 0,
                dirty_generation: 0,
                uploaded_generation: 0,
                exists_on_remote: true,
                uploading: false,
                deleted: false,
            }),
        });
        map.insert(file_id, entry.clone());
        Ok(entry)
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

            let opt_entry = core
                .entries
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&task.file_id)
                .cloned();
            let Some(entry) = opt_entry else {
                continue;
            };

            // Snapshot current dirty generation so foreground reads/writes remain unblocked during upload
            let snapshot_info = {
                let mut st = entry.state.lock().unwrap_or_else(|e| e.into_inner());
                if st.deleted || st.dirty_generation <= st.uploaded_generation {
                    st.uploading = false;
                    None
                } else {
                    let snap = core
                        .staging_dir
                        .join(format!("upload_{}_gen{}.tmp", task.file_id, st.dirty_generation));
                    match fs::copy(&st.local_path, &snap) {
                        Ok(_) => Some((
                            st.dirty_generation,
                            st.canonical_path.clone(),
                            snap,
                            st.size,
                        )),
                        Err(copy_err) => {
                            let path_for_err = st.canonical_path.clone();
                            st.uploading = false;
                            drop(st);
                            core.failed_uploads.fetch_add(1, Ordering::Relaxed);
                            if let Some(hook) = &core.on_upload_error {
                                hook(&path_for_err, &BackendError::Io(copy_err.to_string()));
                            }
                            None
                        }
                    }
                }
            };

            let Some((gen_uploaded, remote_path, snap_path, snap_size)) = snapshot_info else {
                continue;
            };

            let upload_res = core
                .backend
                .put_staged_file(&remote_path, &snap_path, snap_size);
            // Read small-file snapshot (still hot in OS page cache) before deletion so immediate
            // post-upload reads hit `ChunkCache` with 0 remote round-trips.
            let small_wt_bytes: Option<Vec<u8>> = if upload_res.is_ok()
                && snap_size > 0
                && snap_size <= core.chunk_cache.effective_write_through_limit() as u64
            {
                fs::read(&snap_path)
                    .ok()
                    .filter(|b| b.len() as u64 == snap_size)
            } else {
                None
            };
            let _ = fs::remove_file(&snap_path);

            let mut need_requeue = false;
            let mut evict_clean = false;

            match upload_res {
                Ok(remote_md) => {
                    core.completed_uploads.fetch_add(1, Ordering::Relaxed);
                    core.meta_cache.on_updated(&remote_path, remote_md);

                    let mut st = entry.state.lock().unwrap_or_else(|e| e.into_inner());
                    st.exists_on_remote = true;
                    if gen_uploaded > st.uploaded_generation {
                        st.uploaded_generation = gen_uploaded;
                    }

                    let inv_gen = core.chunk_cache.invalidate_file(task.file_id);
                    if !st.deleted && st.dirty_generation == gen_uploaded {
                        if let Some(bytes) = small_wt_bytes {
                            let _ = core.chunk_cache.put_complete_small_file(
                                task.file_id,
                                inv_gen,
                                Arc::new(bytes),
                            );
                        }
                    }

                    if st.deleted {
                        st.uploading = false;
                        evict_clean = true;
                    } else if st.dirty_generation > st.uploaded_generation {
                        // A newer write arrived while we were uploading!
                        if st.write_handles == 0 {
                            need_requeue = true;
                        } else {
                            st.uploading = false;
                        }
                    } else if st.open_handles == 0 && st.write_handles == 0 {
                        st.uploading = false;
                        evict_clean = true;
                    } else {
                        st.uploading = false;
                    }
                }
                Err(err) => {
                    core.failed_uploads.fetch_add(1, Ordering::Relaxed);
                    {
                        let mut st = entry.state.lock().unwrap_or_else(|e| e.into_inner());
                        st.uploading = false;
                    }
                    if let Some(hook) = &core.on_upload_error {
                        hook(&remote_path, &err);
                    }
                }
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
                    .is_some_and(|tx| tx.send(UploadTask { file_id: task.file_id }).is_ok());
                if !requeued {
                    let mut st = entry.state.lock().unwrap_or_else(|e| e.into_inner());
                    st.uploading = false;
                    let mut cnt2 = core
                        .active_or_queued_uploads
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    *cnt2 = cnt2.saturating_sub(1);
                }
            } else if evict_clean {
                // Re-verify under map + entry locks before deleting the staged file so a concurrent
                // `open` or `write` cannot race with cleanup.
                let mut map = core.entries.lock().unwrap_or_else(|e| e.into_inner());
                let st = entry.state.lock().unwrap_or_else(|e| e.into_inner());
                if (st.deleted
                    || (st.open_handles == 0
                        && st.write_handles == 0
                        && st.dirty_generation == st.uploaded_generation))
                    && !st.uploading
                {
                    core.total_staged_bytes.fetch_sub(st.size, Ordering::SeqCst);
                    let _ = fs::remove_file(&st.local_path);
                    drop(st);
                    map.remove(&task.file_id);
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
        let _ = fs::remove_dir_all(&self.core.staging_dir);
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
            },
        )
        .unwrap();

        mgr.create_new_staged(10, "/report.txt").unwrap();
        mgr.write_at(10, "/report.txt", 0, 0, false, false, b"hello-staged", true)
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
            },
        )
        .unwrap();

        mgr.create_new_staged(42, "/failed_upload.bin").unwrap();
        mgr.write_at(42, "/failed_upload.bin", 0, 0, false, false, b"data", true)
            .unwrap();
        mgr.on_handle_closed(42);
        assert!(mgr.flush_all(Duration::from_secs(3)));

        assert_eq!(mgr.upload_stats(), (0, 1));
        let errs = captured.lock().unwrap();
        assert_eq!(errs.len(), 1);
        assert_eq!(errs[0].0, "/failed_upload.bin");
        assert_eq!(errs[0].1, BackendError::PermissionDenied);
    }
}
