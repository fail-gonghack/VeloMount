// Copyright 2026 VeloMount Contributors
// SPDX-License-Identifier: Apache-2.0

#![forbid(unsafe_code)]

//! Core virtual file system (VFS) and anti-freezing cache engine for VeloMount.
//!
//! Built strictly under `#![forbid(unsafe_code)]` on top of `winfsp_dl::FileSystem`.

pub mod backend;
pub mod chunk_cache;
#[cfg(feature = "cloud")]
pub mod cloud;
pub mod concurrency;
pub mod disk_cache;
pub mod file_lock;
#[cfg(feature = "lan")]
pub mod ftp;
#[cfg(feature = "cloud")]
pub mod http_dir;
pub mod mdns;
pub mod metadata_cache;
#[cfg(feature = "lan")]
pub mod nfs;
pub mod security;
#[cfg(feature = "sftp")]
pub mod sftp;
#[cfg(feature = "lan")]
pub mod smb;
pub mod staging;
#[cfg(any(feature = "cloud", feature = "lan"))]
pub mod tls;
#[cfg(feature = "cloud")]
pub mod update;
pub mod vfs;
#[cfg(any(feature = "sftp", feature = "cloud", feature = "lan"))]
pub(crate) mod volume_space;

#[cfg(feature = "cloud")]
pub use cloud::{
    dropbox::{to_dropbox_header_json, DropboxBackend, DropboxConfig},
    oauth::{
        parse_google_client_secret_json, run_pkce_browser_login, ImportedGoogleClient,
        OAuthPkceRequest, OAuthProvider, OAuthTokenResult, DEFAULT_OAUTH_CALLBACK_PORT,
    },
    onedrive::{OneDriveBackend, OneDriveConfig, RefreshTokenRotatedHook},
    CloudBackend, CloudConfig, CloudProvider,
};
#[cfg(feature = "lan")]
pub use ftp::{FtpBackend, FtpConfig, FtpEncoding, FtpSecurityMode};
#[cfg(feature = "cloud")]
pub use http_dir::{HttpDirAuth, HttpDirBackend, HttpDirConfig};
#[cfg(feature = "lan")]
pub use nfs::{NfsBackend, NfsConfig};
pub use security::SecretString;
#[cfg(feature = "sftp")]
pub use sftp::{security::HostKeyPolicy, SftpAuth, SftpBackend, SftpConfig};
#[cfg(feature = "lan")]
pub use smb::{SmbBackend, SmbConfig};
#[cfg(any(feature = "cloud", feature = "lan"))]
pub use tls::{
    format_sha256_colon_hex, has_known_tls_entry, is_private_or_local_host,
    record_trusted_tls_fingerprint, record_webpki_marker_if_absent,
    record_webpki_marker_with_digest, remove_known_tls_entry, TlsCertPolicy,
};
#[cfg(feature = "cloud")]
pub use update::{
    check_latest_github_release, is_newer_semver, parse_semver_core, ReleaseCheckResult,
};

pub use backend::{
    system_time_to_filetime, BackendError, BackendResult, BackendSpace, EntryKind,
    InstrumentedBackend, LocalBackend, NativeLockOutcome, RemoteEntry, RemoteLockInfo,
    RemoteMetadata, StorageBackend, TlsCertRejection, TlsRejectKind, VolumeSpaceEntry,
    VolumeSpaceReport, WriteStrategy,
};
pub use chunk_cache::{ChunkCache, ChunkCacheConfig, SeqReadTracker};
pub use concurrency::{IoSemaphore, SemaphorePermit};
pub use disk_cache::{
    cipher_display_name, compute_block_key, cpu_supports_aes_ni, current_epoch_day,
    epoch_day_to_month_day, resolve_cipher_id, ContentFingerprint, DiskBlockCache,
    DiskCacheCipherMode, DiskCacheConfig, DiskCacheDailyBucket, DiskCacheHealthHook,
    DiskCacheMasterKey, DiskCachePreset, DiskCacheStats, DiskCacheVerdict,
};
pub use file_lock::{
    default_lock_owner_label, is_velolock_filename, lockfile_path_for, sanitize_remote_lock_owner,
    target_path_from_lockfile, FileLockConfig, FileLockManager, FileLockMode, FileLockNoticeHook,
    LockAcquireOutcome, LockMechanism, LockSnapshotEntry, VELOLOCK_PREFIX,
};
pub use mdns::{discover_lan_storage_services, DiscoveredLanService, MdnsStorageProtocol};
pub use metadata_cache::{
    is_app_lock_file_name, is_app_lock_rel_path, MetadataCache, MetadataCacheConfig,
    RemoteChangeHook, ResolvedNode,
};
pub use staging::{
    build_conflict_copy_path, default_conflict_host_tag, ActiveUploadProgress, CrashRecoveryHook,
    LockTokenLookupHook, StagingConfig, StagingManager, UploadConflictHook, UploadErrorHook,
    UploadFinishedHook, UploadSuccessHook,
};
pub use vfs::{VeloVfs, VeloVfsConfig, VfsHandle, VfsTransferSnapshot};
pub use winfsp_dl;

/// Returns the crate version of `velomount-core`.
pub const fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}
