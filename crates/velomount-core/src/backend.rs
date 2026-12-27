// Copyright 2026 VeloMount Contributors
// SPDX-License-Identifier: Apache-2.0

//! Storage backend abstraction supporting both direct random-offset I/O (SFTP, Local)
//! and staged whole-object uploads (Cloud / WebDAV / OpenDAL).

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use winfsp_dl::{
    now_filetime, NtStatus, FILE_ATTRIBUTE_ARCHIVE, FILE_ATTRIBUTE_DIRECTORY,
    FILE_ATTRIBUTE_READONLY,
};

/// Difference between 1601-01-01 (Windows FILETIME epoch) and 1970-01-01 (Unix epoch)
/// in 100-nanosecond intervals.
const EPOCH_DIFF_100NS: u64 = 116_444_736_000_000_000;

/// Converts a `SystemTime` into a Windows `FILETIME` (`u64`).
pub fn system_time_to_filetime(time: SystemTime) -> u64 {
    match time.duration_since(UNIX_EPOCH) {
        Ok(dur) => {
            let ticks = dur
                .as_secs()
                .saturating_mul(10_000_000)
                .saturating_add(u64::from(dur.subsec_nanos()) / 100);
            EPOCH_DIFF_100NS.saturating_add(ticks)
        }
        Err(_) => now_filetime(),
    }
}

/// Write execution model supported by a `StorageBackend`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WriteStrategy {
    /// Backend natively supports random-offset writes and truncation (e.g., SFTP via `russh-sftp`).
    DirectRandomWrite,
    /// Backend requires whole-file / stream uploads; writes are staged locally and uploaded
    /// asynchronously on handle cleanup/flush (e.g., Google Drive, WebDAV, S3 via OpenDAL).
    StageAndUpload,
}

/// Kind of remote entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryKind {
    File,
    Directory,
}

/// Normalized metadata returned by a `StorageBackend`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemoteMetadata {
    pub kind: EntryKind,
    pub size: u64,
    pub read_only: bool,
    pub creation_time: u64,
    pub last_access_time: u64,
    pub last_write_time: u64,
    /// Optional server-provided entity tag (e.g. WebDAV / S3 / HTTP `ETag`) used for
    /// stale-cache invalidation and optimistic `If-Match` conflict detection.
    pub etag: Option<String>,
}

impl RemoteMetadata {
    #[inline]
    pub const fn is_dir(&self) -> bool {
        matches!(self.kind, EntryKind::Directory)
    }

    /// Maps backend metadata to standard Windows file attribute bits.
    #[inline]
    pub const fn to_file_attributes(&self) -> u32 {
        let mut attrs = match self.kind {
            EntryKind::Directory => FILE_ATTRIBUTE_DIRECTORY,
            EntryKind::File => FILE_ATTRIBUTE_ARCHIVE,
        };
        if self.read_only {
            attrs |= FILE_ATTRIBUTE_READONLY;
        }
        attrs
    }

    /// Returns `true` if `other` represents different remote file content than `self`
    /// (changed kind, size, modification timestamp, or entity tag).
    pub fn content_fingerprint_changed(&self, other: &Self) -> bool {
        if self.kind != other.kind || self.size != other.size {
            return true;
        }
        if self.last_write_time != other.last_write_time {
            return true;
        }
        match (&self.etag, &other.etag) {
            (Some(a), Some(b)) => a != b,
            _ => false,
        }
    }
}

/// A named directory child entry returned by `StorageBackend::list_dir`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemoteEntry {
    /// Exact case-preserved single-component entry name on the remote server (never `"."` or `".."`).
    pub name: String,
    pub metadata: RemoteMetadata,
}

/// Volume capacity reported by a `StorageBackend`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BackendSpace {
    pub total_bytes: u64,
    pub free_bytes: u64,
}

impl Default for BackendSpace {
    fn default() -> Self {
        // Default virtual quota (1 PiB total, 1 PiB free) for remotes that do not report space
        // so Windows Explorer does not falsely block large transfers before starting.
        const ONE_PIB: u64 = 1u64 << 50;
        Self {
            total_bytes: ONE_PIB,
            free_bytes: ONE_PIB,
        }
    }
}

/// Capacity snapshot for an individual mounted storage volume or share group discovered
/// under a backend root (for example, distinct RAID volumes on a multi-bay SFTP NAS).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VolumeSpaceEntry {
    /// Representative VFS-relative path(s) mapped to this physical volume (e.g. `["/Media", "/Backup"]`).
    pub paths: Vec<String>,
    pub total_bytes: u64,
    pub free_bytes: u64,
}

/// Aggregated volume capacity alongside per-volume breakdown (when supported by the backend).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VolumeSpaceReport {
    pub summary: BackendSpace,
    /// Distinct physical volumes contributing to `summary`. Empty when only a virtual fallback quota is used.
    pub volumes: Vec<VolumeSpaceEntry>,
}

/// Categorized reason why a server TLS certificate failed verification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TlsRejectKind {
    /// Unpinned self-signed or unknown-CA certificate under `InteractiveTofu` — safe for GUI
    /// to prompt the user with the SHA-256 fingerprint before trusting.
    UntrustedNew,
    /// Host previously succeeded via trusted OS public roots (`WEBPKI` marker), but now presented
    /// a different untrusted/self-signed certificate (strong MITM downgrade indicator).
    WebPkiDowngrade,
    /// Host previously succeeded via trusted OS public roots (`WEBPKI` marker with recorded leaf
    /// digest), and just presented the **exact same leaf certificate** which has now expired
    /// (e.g. failed Let's Encrypt auto-renewal on a NAS) — distinct from a MITM downgrade.
    WebPkiCertExpired,
    /// Server leaf certificate SHA-256 fingerprint changed from a previously pinned value.
    FingerprintChanged { expected_sha256: String },
    /// Strict `SystemRoots` mode rejected the certificate.
    SystemRootsRejected,
    /// Explicit `PinSha256` configuration did not match the server certificate.
    PinMismatch { expected_sha256: String },
}

/// Structured TLS certificate rejection details captured before any credentials are transmitted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TlsCertRejection {
    pub host: String,
    pub port: u16,
    pub actual_sha256: String,
    pub is_private_network: bool,
    pub kind: TlsRejectKind,
}

/// Categorized error returned by a `StorageBackend`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BackendError {
    NotFound,
    AlreadyExists,
    NotADirectory,
    IsADirectory,
    DirectoryNotEmpty,
    PermissionDenied,
    ReadOnly,
    DiskFull,
    InvalidPath,
    Timeout,
    Unsupported,
    /// Conditional write failed because the remote file was modified by another client
    /// (e.g. HTTP `412 Precondition Failed` on `If-Match`).
    Conflict(String),
    /// Remote resource is actively locked by another client (e.g. HTTP `423 Locked`).
    Locked { owner: Option<String> },
    /// TLS server certificate failed policy verification prior to sending credentials.
    TlsUntrusted(TlsCertRejection),
    Io(String),
}

impl BackendError {
    /// Maps a backend error into the exact Windows `NtStatus` expected by WinFsp & Explorer.
    pub const fn to_ntstatus(&self) -> NtStatus {
        match self {
            Self::NotFound => NtStatus::OBJECT_NAME_NOT_FOUND,
            Self::AlreadyExists => NtStatus::OBJECT_NAME_COLLISION,
            Self::NotADirectory => NtStatus::NOT_A_DIRECTORY,
            Self::IsADirectory => NtStatus::FILE_IS_A_DIRECTORY,
            Self::DirectoryNotEmpty => NtStatus::DIRECTORY_NOT_EMPTY,
            Self::PermissionDenied => NtStatus::ACCESS_DENIED,
            Self::ReadOnly => NtStatus::MEDIA_WRITE_PROTECTED,
            Self::DiskFull => NtStatus::DISK_FULL,
            Self::InvalidPath => NtStatus::OBJECT_NAME_INVALID,
            Self::Timeout => NtStatus::IO_TIMEOUT,
            Self::Unsupported => NtStatus::NOT_SUPPORTED,
            Self::Conflict(_) | Self::Locked { .. } => NtStatus::SHARING_VIOLATION,
            Self::TlsUntrusted(_) => NtStatus::ACCESS_DENIED,
            Self::Io(_) => NtStatus::UNSUCCESSFUL,
        }
    }
}

impl fmt::Display for BackendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Conflict(msg) => write!(f, "remote conflict: {msg}"),
            Self::Locked { owner: Some(o) } => write!(f, "locked by {o}"),
            Self::Locked { owner: None } => write!(f, "locked by another user"),
            Self::TlsUntrusted(rej) => match &rej.kind {
                TlsRejectKind::UntrustedNew => write!(
                    f,
                    "untrusted TLS certificate for {}:{} ({})",
                    rej.host, rej.port, rej.actual_sha256
                ),
                TlsRejectKind::WebPkiDowngrade => write!(
                    f,
                    "TLS downgrade blocked for {}:{} — host previously used a trusted public CA certificate, got {}",
                    rej.host, rej.port, rej.actual_sha256
                ),
                TlsRejectKind::WebPkiCertExpired => write!(
                    f,
                    "TLS certificate expired for {}:{} — previously verified public CA certificate ({}) has expired",
                    rej.host, rej.port, rej.actual_sha256
                ),
                TlsRejectKind::FingerprintChanged { expected_sha256 } => write!(
                    f,
                    "TLS certificate changed for {}:{} (expected {}, got {})",
                    rej.host, rej.port, expected_sha256, rej.actual_sha256
                ),
                TlsRejectKind::SystemRootsRejected => write!(
                    f,
                    "TLS certificate for {}:{} is not trusted by system roots ({})",
                    rej.host, rej.port, rej.actual_sha256
                ),
                TlsRejectKind::PinMismatch { expected_sha256 } => write!(
                    f,
                    "TLS certificate pin mismatch for {}:{} (expected {}, got {})",
                    rej.host, rej.port, expected_sha256, rej.actual_sha256
                ),
            },
            Self::Io(msg) => write!(f, "backend I/O error: {msg}"),
            other => write!(f, "{other:?}"),
        }
    }
}

/// Active remote lock descriptor returned by RFC 4918 WebDAV `LOCK`/`PROPFIND` or lockfiles.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemoteLockInfo {
    /// Server-issued lock token (e.g. `"opaquelocktoken:..."`), present when owned or reported.
    pub token: Option<String>,
    /// Human-readable owner label (e.g. `"alice@DESKTOP-1"`).
    pub owner: String,
    /// Unique VeloMount client instance ID if parsed from owner metadata.
    pub client_id: Option<String>,
    /// Lock lease duration in seconds.
    pub timeout_secs: u64,
}

/// Result of attempting a native protocol lock (e.g. RFC 4918 WebDAV `LOCK`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NativeLockOutcome {
    /// Exclusive write lock acquired for this client.
    Acquired(RemoteLockInfo),
    /// Resource is already locked by another client (even under the same server account).
    AlreadyLockedByOther(RemoteLockInfo),
    /// Server does not support native locking (e.g. Class-1 WebDAV / Nginx `405`, SFTP, S3).
    Unsupported,
}

impl std::error::Error for BackendError {}

pub type BackendResult<T> = Result<T, BackendError>;

/// Unified synchronous remote storage interface invoked by `VeloVfs` worker threads.
///
/// All `rel_path` arguments are normalized forward-slash paths starting with `"/"`
/// (e.g. `"/"` for root, `"/Docs/Readme.txt"` for nested entries) with the remote server's
/// case-preserved component names whenever resolved through `MetadataCache`.
pub trait StorageBackend: Send + Sync + 'static {
    /// Selects whether writes go directly to random offsets or through local staging + upload queue.
    fn write_strategy(&self) -> WriteStrategy;

    /// Queries volume capacity and available space.
    fn space_info(&self) -> BackendResult<BackendSpace> {
        Ok(BackendSpace::default())
    }

    /// Queries volume capacity along with per-volume breakdown for multi-volume roots
    /// (such as SFTP NAS roots containing multiple mounted RAID volumes).
    fn volume_space_report(&self) -> BackendResult<VolumeSpaceReport> {
        let summary = self.space_info()?;
        let default_space = BackendSpace::default();
        let volumes = if summary == default_space {
            Vec::new()
        } else {
            vec![VolumeSpaceEntry {
                paths: vec![String::from("/")],
                total_bytes: summary.total_bytes,
                free_bytes: summary.free_bytes,
            }]
        };
        Ok(VolumeSpaceReport { summary, volumes })
    }

    /// Optional pre-allocation check verifying whether the specific underlying volume hosting
    /// `rel_path` has enough free space for `additional_bytes` before any file payload is sent.
    ///
    /// Returns `Err(BackendError::DiskFull)` if the target volume definitely lacks space.
    fn check_write_space_for_path(
        &self,
        _rel_path: &str,
        _additional_bytes: u64,
    ) -> BackendResult<()> {
        Ok(())
    }

    /// Clears any cached volume space / sub-mount discovery state (e.g. on user cache refresh).
    fn invalidate_space_cache(&self) {}

    /// Queries metadata for a single path (`"/"` for root).
    fn stat(&self, rel_path: &str) -> BackendResult<RemoteMetadata>;

    /// Lists all immediate children of a directory (`rel_path`), excluding `"."` and `".."`.
    fn list_dir(&self, rel_path: &str) -> BackendResult<Vec<RemoteEntry>>;

    /// Reads up to `buf.len()` bytes starting at `offset` (range read).
    /// Returns `Ok(0)` at or past EOF.
    fn read_at(&self, rel_path: &str, offset: u64, buf: &mut [u8]) -> BackendResult<usize>;

    /// Creates a new empty directory at `rel_path`.
    fn create_dir(&self, rel_path: &str) -> BackendResult<RemoteMetadata>;

    /// Removes a file at `rel_path`.
    fn remove_file(&self, rel_path: &str) -> BackendResult<()>;

    /// Removes an empty directory at `rel_path`.
    fn remove_dir(&self, rel_path: &str) -> BackendResult<()>;

    /// Returns `true` only if `rel_path` contains zero remote children **before** Windows
    /// filename/type filtering (protecting recursive-delete backends like WebDAV, Google Drive,
    /// OneDrive, and Dropbox from deleting hidden/unsupported items such as OneNote packages,
    /// Dropbox Paper stubs, or macOS `:`/`Icon\r` files).
    ///
    /// Deliberately has NO default implementation so every new backend is forced at compile time
    /// to make an explicit safety decision.
    fn is_dir_empty_for_delete(&self, rel_path: &str) -> BackendResult<bool>;

    /// Atomically renames or moves `src_path` to `dst_path`.
    fn rename(&self, src_path: &str, dst_path: &str, overwrite: bool) -> BackendResult<()>;

    // ─── DirectRandomWrite Operations (SFTP / Local) ─────────────────────
    fn create_file(&self, _rel_path: &str) -> BackendResult<RemoteMetadata> {
        Err(BackendError::Unsupported)
    }

    /// Writes `data` at `offset` and returns updated `RemoteMetadata`.
    fn write_at(
        &self,
        _rel_path: &str,
        _offset: u64,
        _data: &[u8],
    ) -> BackendResult<RemoteMetadata> {
        Err(BackendError::Unsupported)
    }

    /// Truncates or extends `rel_path` to `new_size` and returns updated `RemoteMetadata`.
    fn set_len(&self, _rel_path: &str, _new_size: u64) -> BackendResult<RemoteMetadata> {
        Err(BackendError::Unsupported)
    }

    /// Flushes any buffered or pipelined in-flight writes for `rel_path` on a
    /// `DirectRandomWrite` backend (e.g. awaiting pending SFTP `SSH_FXP_WRITE` ACKs).
    /// Returns `Ok(Some(metadata))` if the backend has fresher metadata after flush.
    fn flush_file(&self, _rel_path: &str) -> BackendResult<Option<RemoteMetadata>> {
        Ok(None)
    }

    /// Flushes and releases any retained remote write handle for `rel_path` when the
    /// foreground VFS handle closes (`Cleanup` / `Close`).
    fn close_file(&self, _rel_path: &str) -> BackendResult<()> {
        Ok(())
    }

    // ─── StageAndUpload Operations (OpenDAL Cloud / WebDAV) ──────────────
    /// Uploads the local file at `staged_path` (`expected_size` bytes) to `rel_path`,
    /// atomically replacing any previous object at `rel_path`.
    fn put_staged_file(
        &self,
        _rel_path: &str,
        _staged_path: &Path,
        _expected_size: u64,
    ) -> BackendResult<RemoteMetadata> {
        Err(BackendError::Unsupported)
    }

    /// Uploads `staged_path` to `rel_path` with optional `If-Match` ETag precondition and/or
    /// active protocol `lock_token` (e.g. WebDAV `If: (<token>)`).
    ///
    /// Backends that support server-enforced preconditions return `Err(BackendError::Conflict)`
    /// on HTTP `412` or `Err(BackendError::Locked)` on HTTP `423`.
    fn put_staged_file_conditional(
        &self,
        rel_path: &str,
        staged_path: &Path,
        expected_size: u64,
        expected_etag: Option<&str>,
        lock_token: Option<&str>,
    ) -> BackendResult<RemoteMetadata> {
        let _ = (expected_etag, lock_token);
        self.put_staged_file(rel_path, staged_path, expected_size)
    }

    /// Uploads `staged_path` to `rel_path` while reporting cumulative `bytes_sent_so_far`
    /// (`0..=expected_size`) within the current attempt via `on_progress`.
    fn put_staged_file_with_progress(
        &self,
        rel_path: &str,
        staged_path: &Path,
        expected_size: u64,
        expected_etag: Option<&str>,
        lock_token: Option<&str>,
        on_progress: &(dyn Fn(u64) + Send + Sync),
    ) -> BackendResult<RemoteMetadata> {
        let md = self.put_staged_file_conditional(
            rel_path,
            staged_path,
            expected_size,
            expected_etag,
            lock_token,
        )?;
        if expected_size > 0 {
            on_progress(expected_size);
        }
        Ok(md)
    }

    /// Returns `true` if `put_staged_file_conditional` enforces `If-Match` server-side.
    fn supports_conditional_put(&self) -> bool {
        false
    }

    // ─── Optional Native Protocol Locking (RFC 4918 WebDAV Class 2) ──────
    /// Returns `true` when the remote server natively supports RFC 4918 `LOCK`/`UNLOCK`.
    fn supports_native_lock(&self) -> bool {
        false
    }

    /// Acquires an exclusive write lock on `rel_path` for `(owner, client_id)` with `ttl_secs`.
    fn native_lock(
        &self,
        _rel_path: &str,
        _owner: &str,
        _client_id: &str,
        _ttl_secs: u64,
    ) -> BackendResult<NativeLockOutcome> {
        Ok(NativeLockOutcome::Unsupported)
    }

    /// Refreshes an active native lock lease identified by `token`.
    fn native_refresh_lock(
        &self,
        _rel_path: &str,
        _token: &str,
        _ttl_secs: u64,
    ) -> BackendResult<()> {
        Err(BackendError::Unsupported)
    }

    /// Releases an active native lock identified by `token`.
    fn native_unlock(&self, _rel_path: &str, _token: &str) -> BackendResult<()> {
        Err(BackendError::Unsupported)
    }

    /// Queries whether `rel_path` currently has an active native lock on the remote server.
    fn native_query_lock(&self, _rel_path: &str) -> BackendResult<Option<RemoteLockInfo>> {
        Ok(None)
    }

    /// Lists active native locks discovered on immediate children of `dir_rel_path`
    /// (e.g. from a single WebDAV `PROPFIND Depth: 1` `<D:lockdiscovery>` response).
    fn native_list_dir_locks(&self, _dir_rel_path: &str) -> BackendResult<Vec<(String, RemoteLockInfo)>> {
        Ok(Vec::new())
    }

    /// Atomically renames `src_path` to `dst_path`, attaching any caller-owned lock tokens
    /// so atomic-save editors (e.g. Office temp-file -> MOVE replacement) succeed against locked targets.
    fn rename_with_lock(
        &self,
        src_path: &str,
        dst_path: &str,
        overwrite: bool,
        src_token: Option<&str>,
        dst_token: Option<&str>,
    ) -> BackendResult<()> {
        let _ = (src_token, dst_token);
        self.rename(src_path, dst_path, overwrite)
    }

    /// Atomically renames `src_path` to `dst_path` and optionally returns the server's
    /// post-rename `RemoteMetadata` when the protocol returns it in the same response
    /// (e.g. Microsoft Graph `PATCH` returning the updated `cTag`/`eTag` and `lastModifiedDateTime`
    /// with 0 extra round-trips).
    fn rename_with_lock_returning_meta(
        &self,
        src_path: &str,
        dst_path: &str,
        overwrite: bool,
        src_token: Option<&str>,
        dst_token: Option<&str>,
    ) -> BackendResult<Option<RemoteMetadata>> {
        self.rename_with_lock(src_path, dst_path, overwrite, src_token, dst_token)?;
        Ok(None)
    }

    /// Removes `rel_path`, attaching the caller-owned lock token when present.
    fn remove_file_with_lock(
        &self,
        rel_path: &str,
        lock_token: Option<&str>,
    ) -> BackendResult<()> {
        let _ = lock_token;
        self.remove_file(rel_path)
    }
}

// ─── Built-in Local Directory Passthrough Backend (supports BOTH WriteStrategies!) ───

/// Local filesystem-backed `StorageBackend` useful for local folder testing, benchmarking,
/// and exercising both `DirectRandomWrite` and `StageAndUpload` VFS pipelines end-to-end.
pub struct LocalBackend {
    root: PathBuf,
    strategy: WriteStrategy,
}

impl LocalBackend {
    pub fn new(root: impl Into<PathBuf>, strategy: WriteStrategy) -> std::io::Result<Self> {
        let root = root.into();
        fs::create_dir_all(&root)?;
        Ok(Self { root, strategy })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    fn map_path(&self, rel_path: &str) -> BackendResult<PathBuf> {
        if rel_path.is_empty() || !rel_path.starts_with('/') {
            return Err(BackendError::InvalidPath);
        }
        let mut full = self.root.clone();
        for seg in rel_path.split('/').filter(|s| !s.is_empty()) {
            if seg == "." || seg == ".." || seg.contains('\\') || seg.contains(':') {
                return Err(BackendError::InvalidPath);
            }
            full.push(seg);
        }
        Ok(full)
    }

    fn map_io_err(err: std::io::Error) -> BackendError {
        if let Some(code) = err.raw_os_error() {
            match code {
                2 | 3 => return BackendError::NotFound,
                5 => return BackendError::PermissionDenied,
                19 => return BackendError::ReadOnly,
                80 | 183 => return BackendError::AlreadyExists,
                112 => return BackendError::DiskFull,
                123 => return BackendError::InvalidPath,
                145 => return BackendError::DirectoryNotEmpty,
                267 => return BackendError::NotADirectory,
                _ => {}
            }
        }
        use std::io::ErrorKind;
        match err.kind() {
            ErrorKind::NotFound => BackendError::NotFound,
            ErrorKind::AlreadyExists => BackendError::AlreadyExists,
            ErrorKind::PermissionDenied => BackendError::PermissionDenied,
            ErrorKind::InvalidInput => BackendError::InvalidPath,
            ErrorKind::TimedOut => BackendError::Timeout,
            _ => BackendError::Io(err.to_string()),
        }
    }

    fn meta_from_std(md: &fs::Metadata) -> RemoteMetadata {
        let kind = if md.is_dir() {
            EntryKind::Directory
        } else {
            EntryKind::File
        };
        RemoteMetadata {
            kind,
            size: if md.is_dir() { 0 } else { md.file_size() },
            read_only: md.permissions().readonly(),
            creation_time: md.creation_time(),
            last_access_time: md.last_access_time(),
            last_write_time: md.last_write_time(),
            etag: None,
        }
    }
}

impl StorageBackend for LocalBackend {
    fn write_strategy(&self) -> WriteStrategy {
        self.strategy
    }

    fn stat(&self, rel_path: &str) -> BackendResult<RemoteMetadata> {
        let p = self.map_path(rel_path)?;
        let md = fs::metadata(&p).map_err(Self::map_io_err)?;
        Ok(Self::meta_from_std(&md))
    }

    fn list_dir(&self, rel_path: &str) -> BackendResult<Vec<RemoteEntry>> {
        let p = self.map_path(rel_path)?;
        let md = fs::metadata(&p).map_err(Self::map_io_err)?;
        if !md.is_dir() {
            return Err(BackendError::NotADirectory);
        }

        let mut out = Vec::new();
        for item in fs::read_dir(&p).map_err(Self::map_io_err)? {
            let entry = item.map_err(Self::map_io_err)?;
            let Ok(name) = entry.file_name().into_string() else {
                continue;
            };
            let child_md = entry.metadata().map_err(Self::map_io_err)?;
            out.push(RemoteEntry {
                name,
                metadata: Self::meta_from_std(&child_md),
            });
        }
        Ok(out)
    }

    fn read_at(&self, rel_path: &str, offset: u64, buf: &mut [u8]) -> BackendResult<usize> {
        let p = self.map_path(rel_path)?;
        let mut f = File::open(&p).map_err(Self::map_io_err)?;
        let md = f.metadata().map_err(Self::map_io_err)?;
        if md.is_dir() {
            return Err(BackendError::IsADirectory);
        }
        if offset >= md.len() || buf.is_empty() {
            return Ok(0);
        }
        f.seek(SeekFrom::Start(offset)).map_err(Self::map_io_err)?;
        let mut total = 0usize;
        while total < buf.len() {
            match f.read(&mut buf[total..]) {
                Ok(0) => break,
                Ok(n) => total += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(Self::map_io_err(e)),
            }
        }
        Ok(total)
    }

    fn create_dir(&self, rel_path: &str) -> BackendResult<RemoteMetadata> {
        let p = self.map_path(rel_path)?;
        fs::create_dir(&p).map_err(Self::map_io_err)?;
        let md = fs::metadata(&p).map_err(Self::map_io_err)?;
        Ok(Self::meta_from_std(&md))
    }

    fn remove_file(&self, rel_path: &str) -> BackendResult<()> {
        let p = self.map_path(rel_path)?;
        let md = fs::metadata(&p).map_err(Self::map_io_err)?;
        if md.is_dir() {
            return Err(BackendError::IsADirectory);
        }
        fs::remove_file(&p).map_err(Self::map_io_err)
    }

    fn remove_dir(&self, rel_path: &str) -> BackendResult<()> {
        let p = self.map_path(rel_path)?;
        let md = fs::metadata(&p).map_err(Self::map_io_err)?;
        if !md.is_dir() {
            return Err(BackendError::NotADirectory);
        }
        fs::remove_dir(&p).map_err(Self::map_io_err)
    }

    fn is_dir_empty_for_delete(&self, rel_path: &str) -> BackendResult<bool> {
        let p = self.map_path(rel_path)?;
        Ok(fs::read_dir(&p)
            .map_err(Self::map_io_err)?
            .next()
            .is_none())
    }

    fn rename(&self, src_path: &str, dst_path: &str, overwrite: bool) -> BackendResult<()> {
        let src = self.map_path(src_path)?;
        let dst = self.map_path(dst_path)?;
        if !src.exists() {
            return Err(BackendError::NotFound);
        }
        // Handle case-only rename on Windows (`foo.txt` -> `FOO.TXT` in same parent)
        let same_ci = src_path.eq_ignore_ascii_case(dst_path) || src_path.to_uppercase() == dst_path.to_uppercase();
        if !same_ci && dst.exists() {
            if !overwrite {
                return Err(BackendError::AlreadyExists);
            }
            let src_md = fs::metadata(&src).map_err(Self::map_io_err)?;
            let dst_md = fs::metadata(&dst).map_err(Self::map_io_err)?;
            if src_md.is_dir() || dst_md.is_dir() || dst_md.permissions().readonly() {
                return Err(BackendError::PermissionDenied);
            }
            fs::remove_file(&dst).map_err(Self::map_io_err)?;
        }
        fs::rename(&src, &dst).map_err(Self::map_io_err)
    }

    fn create_file(&self, rel_path: &str) -> BackendResult<RemoteMetadata> {
        let p = self.map_path(rel_path)?;
        let f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&p)
            .map_err(Self::map_io_err)?;
        let md = f.metadata().map_err(Self::map_io_err)?;
        Ok(Self::meta_from_std(&md))
    }

    fn write_at(
        &self,
        rel_path: &str,
        offset: u64,
        data: &[u8],
    ) -> BackendResult<RemoteMetadata> {
        let p = self.map_path(rel_path)?;
        let mut f = OpenOptions::new()
            .write(true)
            .open(&p)
            .map_err(Self::map_io_err)?;
        f.seek(SeekFrom::Start(offset)).map_err(Self::map_io_err)?;
        f.write_all(data).map_err(Self::map_io_err)?;
        let md = f.metadata().map_err(Self::map_io_err)?;
        Ok(Self::meta_from_std(&md))
    }

    fn set_len(&self, rel_path: &str, new_size: u64) -> BackendResult<RemoteMetadata> {
        let p = self.map_path(rel_path)?;
        let f = OpenOptions::new()
            .write(true)
            .open(&p)
            .map_err(Self::map_io_err)?;
        f.set_len(new_size).map_err(Self::map_io_err)?;
        let md = f.metadata().map_err(Self::map_io_err)?;
        Ok(Self::meta_from_std(&md))
    }

    fn put_staged_file(
        &self,
        rel_path: &str,
        staged_path: &Path,
        expected_size: u64,
    ) -> BackendResult<RemoteMetadata> {
        let dst = self.map_path(rel_path)?;
        if let Some(parent) = dst.parent() {
            if !parent.exists() {
                return Err(BackendError::NotFound);
            }
        }
        let copied = fs::copy(staged_path, &dst).map_err(Self::map_io_err)?;
        if copied != expected_size {
            return Err(BackendError::Io(format!(
                "staged copy size mismatch: expected {expected_size}, copied {copied}"
            )));
        }
        let md = fs::metadata(&dst).map_err(Self::map_io_err)?;
        Ok(Self::meta_from_std(&md))
    }

    fn put_staged_file_with_progress(
        &self,
        rel_path: &str,
        staged_path: &Path,
        expected_size: u64,
        _expected_etag: Option<&str>,
        _lock_token: Option<&str>,
        on_progress: &(dyn Fn(u64) + Send + Sync),
    ) -> BackendResult<RemoteMetadata> {
        let dst = self.map_path(rel_path)?;
        if let Some(parent) = dst.parent() {
            if !parent.exists() {
                return Err(BackendError::NotFound);
            }
        }
        let mut src = fs::File::open(staged_path).map_err(Self::map_io_err)?;
        let mut out = fs::File::create(&dst).map_err(Self::map_io_err)?;
        let mut buf = vec![0u8; 256 * 1024];
        let mut copied = 0u64;
        loop {
            let n = src.read(&mut buf).map_err(Self::map_io_err)?;
            if n == 0 {
                break;
            }
            out.write_all(&buf[..n]).map_err(Self::map_io_err)?;
            copied += n as u64;
            on_progress(copied);
        }
        out.flush().map_err(Self::map_io_err)?;
        drop(out);
        if copied != expected_size {
            return Err(BackendError::Io(format!(
                "staged copy size mismatch: expected {expected_size}, copied {copied}"
            )));
        }
        let md = fs::metadata(&dst).map_err(Self::map_io_err)?;
        Ok(Self::meta_from_std(&md))
    }
}

/// Telemetry & artificial-latency wrapper around any `StorageBackend` for testing
/// cache hit rates, concurrency limits, and background upload queuing.
pub struct InstrumentedBackend<B: StorageBackend> {
    inner: B,
    read_delay: Duration,
    upload_delay: Duration,
    pub stat_calls: AtomicUsize,
    pub list_calls: AtomicUsize,
    pub read_calls: AtomicUsize,
    pub read_bytes: AtomicU64,
    pub upload_calls: AtomicUsize,
    active_reads: AtomicUsize,
    pub peak_active_reads: AtomicUsize,
}

impl<B: StorageBackend> InstrumentedBackend<B> {
    pub fn new(inner: B, read_delay: Duration, upload_delay: Duration) -> Self {
        Self {
            inner,
            read_delay,
            upload_delay,
            stat_calls: AtomicUsize::new(0),
            list_calls: AtomicUsize::new(0),
            read_calls: AtomicUsize::new(0),
            read_bytes: AtomicU64::new(0),
            upload_calls: AtomicUsize::new(0),
            active_reads: AtomicUsize::new(0),
            peak_active_reads: AtomicUsize::new(0),
        }
    }

    pub fn inner(&self) -> &B {
        &self.inner
    }

    pub fn reset_counters(&self) {
        self.stat_calls.store(0, Ordering::SeqCst);
        self.list_calls.store(0, Ordering::SeqCst);
        self.read_calls.store(0, Ordering::SeqCst);
        self.read_bytes.store(0, Ordering::SeqCst);
        self.upload_calls.store(0, Ordering::SeqCst);
        self.peak_active_reads.store(0, Ordering::SeqCst);
    }
}

impl<B: StorageBackend> StorageBackend for InstrumentedBackend<B> {
    fn write_strategy(&self) -> WriteStrategy {
        self.inner.write_strategy()
    }

    fn space_info(&self) -> BackendResult<BackendSpace> {
        self.inner.space_info()
    }

    fn volume_space_report(&self) -> BackendResult<VolumeSpaceReport> {
        self.inner.volume_space_report()
    }

    fn check_write_space_for_path(
        &self,
        rel_path: &str,
        additional_bytes: u64,
    ) -> BackendResult<()> {
        self.inner
            .check_write_space_for_path(rel_path, additional_bytes)
    }

    fn invalidate_space_cache(&self) {
        self.inner.invalidate_space_cache();
    }

    fn stat(&self, rel_path: &str) -> BackendResult<RemoteMetadata> {
        self.stat_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.stat(rel_path)
    }

    fn list_dir(&self, rel_path: &str) -> BackendResult<Vec<RemoteEntry>> {
        self.list_calls.fetch_add(1, Ordering::SeqCst);
        self.inner.list_dir(rel_path)
    }

    fn read_at(&self, rel_path: &str, offset: u64, buf: &mut [u8]) -> BackendResult<usize> {
        self.read_calls.fetch_add(1, Ordering::SeqCst);
        let cur = self.active_reads.fetch_add(1, Ordering::SeqCst) + 1;
        self.peak_active_reads.fetch_max(cur, Ordering::SeqCst);

        struct ActiveGuard<'a>(&'a AtomicUsize);
        impl Drop for ActiveGuard<'_> {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::SeqCst);
            }
        }
        let _guard = ActiveGuard(&self.active_reads);

        if !self.read_delay.is_zero() {
            std::thread::sleep(self.read_delay);
        }
        let res = self.inner.read_at(rel_path, offset, buf);
        if let Ok(n) = res {
            self.read_bytes.fetch_add(n as u64, Ordering::SeqCst);
        }
        res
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

    fn rename(&self, src_path: &str, dst_path: &str, overwrite: bool) -> BackendResult<()> {
        self.inner.rename(src_path, dst_path, overwrite)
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

    fn flush_file(&self, rel_path: &str) -> BackendResult<Option<RemoteMetadata>> {
        self.inner.flush_file(rel_path)
    }

    fn close_file(&self, rel_path: &str) -> BackendResult<()> {
        self.inner.close_file(rel_path)
    }

    fn put_staged_file(
        &self,
        rel_path: &str,
        staged_path: &Path,
        expected_size: u64,
    ) -> BackendResult<RemoteMetadata> {
        self.upload_calls.fetch_add(1, Ordering::SeqCst);
        if !self.upload_delay.is_zero() {
            std::thread::sleep(self.upload_delay);
        }
        self.inner.put_staged_file(rel_path, staged_path, expected_size)
    }

    fn put_staged_file_conditional(
        &self,
        rel_path: &str,
        staged_path: &Path,
        expected_size: u64,
        expected_etag: Option<&str>,
        lock_token: Option<&str>,
    ) -> BackendResult<RemoteMetadata> {
        self.upload_calls.fetch_add(1, Ordering::SeqCst);
        if !self.upload_delay.is_zero() {
            std::thread::sleep(self.upload_delay);
        }
        self.inner.put_staged_file_conditional(
            rel_path,
            staged_path,
            expected_size,
            expected_etag,
            lock_token,
        )
    }

    fn put_staged_file_with_progress(
        &self,
        rel_path: &str,
        staged_path: &Path,
        expected_size: u64,
        expected_etag: Option<&str>,
        lock_token: Option<&str>,
        on_progress: &(dyn Fn(u64) + Send + Sync),
    ) -> BackendResult<RemoteMetadata> {
        self.upload_calls.fetch_add(1, Ordering::SeqCst);
        if !self.upload_delay.is_zero() {
            std::thread::sleep(self.upload_delay);
        }
        self.inner.put_staged_file_with_progress(
            rel_path,
            staged_path,
            expected_size,
            expected_etag,
            lock_token,
            on_progress,
        )
    }

    fn supports_conditional_put(&self) -> bool {
        self.inner.supports_conditional_put()
    }

    fn supports_native_lock(&self) -> bool {
        self.inner.supports_native_lock()
    }

    fn native_lock(
        &self,
        rel_path: &str,
        owner: &str,
        client_id: &str,
        ttl_secs: u64,
    ) -> BackendResult<NativeLockOutcome> {
        self.inner.native_lock(rel_path, owner, client_id, ttl_secs)
    }

    fn native_refresh_lock(
        &self,
        rel_path: &str,
        token: &str,
        ttl_secs: u64,
    ) -> BackendResult<()> {
        self.inner.native_refresh_lock(rel_path, token, ttl_secs)
    }

    fn native_unlock(&self, rel_path: &str, token: &str) -> BackendResult<()> {
        self.inner.native_unlock(rel_path, token)
    }

    fn native_query_lock(&self, rel_path: &str) -> BackendResult<Option<RemoteLockInfo>> {
        self.inner.native_query_lock(rel_path)
    }

    fn native_list_dir_locks(&self, dir_rel_path: &str) -> BackendResult<Vec<(String, RemoteLockInfo)>> {
        self.inner.native_list_dir_locks(dir_rel_path)
    }

    fn rename_with_lock(
        &self,
        src_path: &str,
        dst_path: &str,
        overwrite: bool,
        src_token: Option<&str>,
        dst_token: Option<&str>,
    ) -> BackendResult<()> {
        self.inner
            .rename_with_lock(src_path, dst_path, overwrite, src_token, dst_token)
    }

    fn remove_file_with_lock(
        &self,
        rel_path: &str,
        lock_token: Option<&str>,
    ) -> BackendResult<()> {
        self.inner.remove_file_with_lock(rel_path, lock_token)
    }
}
