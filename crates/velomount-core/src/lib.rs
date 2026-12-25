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
#[cfg(feature = "lan")]
pub mod ftp;
#[cfg(feature = "cloud")]
pub mod http_dir;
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
pub mod vfs;

#[cfg(feature = "cloud")]
pub use cloud::{
    oauth::{
        parse_google_client_secret_json, run_pkce_browser_login, ImportedGoogleClient,
        OAuthPkceRequest, OAuthProvider, OAuthTokenResult, DEFAULT_OAUTH_CALLBACK_PORT,
    },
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
pub use tls::TlsCertPolicy;

pub use backend::{
    system_time_to_filetime, BackendError, BackendResult, BackendSpace, EntryKind,
    InstrumentedBackend, LocalBackend, RemoteEntry, RemoteMetadata, StorageBackend, WriteStrategy,
};
pub use chunk_cache::{ChunkCache, ChunkCacheConfig, SeqReadTracker};
pub use concurrency::{IoSemaphore, SemaphorePermit};
pub use metadata_cache::{MetadataCache, MetadataCacheConfig, ResolvedNode};
pub use staging::{StagingConfig, StagingManager, UploadErrorHook};
pub use vfs::{VeloVfs, VeloVfsConfig, VfsHandle};
pub use winfsp_dl;

/// Returns the crate version of `velomount-core`.
pub const fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}
