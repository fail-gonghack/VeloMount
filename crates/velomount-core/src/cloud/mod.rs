// Copyright 2026 VeloMount Contributors
// SPDX-License-Identifier: Apache-2.0

//! Cloud and WebDAV `StorageBackend` built on Apache OpenDAL (`opendal 0.60`, Apache-2.0)
//! with `rustls` + `ring` TLS transport, plus VeloMount's native Microsoft Graph OneDrive backend.
//!
//! Supported providers:
//! - **WebDAV** (Nextcloud, ownCloud, Synology/QNAP NAS, RFC 4918 servers)
//! - **S3-compatible Object Storage** (AWS S3, Cloudflare R2, MinIO, Backblaze B2, MEGA S4)
//! - **Google Drive** (OAuth2 Access Token or Refresh Token + Client ID/Secret)
//! - **Microsoft OneDrive** (native Microsoft Graph v1.0 backend in `cloud::onedrive`)
//! - **Dropbox** (native Dropbox HTTP API v2 backend in `cloud::dropbox`)
//!
//! Uses `WriteStrategy::StageAndUpload` so `VeloVfs` automatically layers fixed-block
//! HTTP Range `ChunkCache` + Read-ahead and local disk `StagingManager` background uploads.

pub mod dropbox;
pub mod http_transport;
#[cfg(windows)]
pub(crate) mod megacmd_quota;
pub mod oauth;
pub mod onedrive;
pub(crate) mod webdav_lock;

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime};

use opendal::layers::{RetryLayer, TimeoutLayer};
use opendal::{ErrorKind, Metadata, Operator};
use tokio::io::AsyncReadExt;
use tokio::runtime::Runtime;
use tokio::sync::Mutex as AsyncMutex;

use winfsp_dl::now_filetime;

use crate::backend::{
    system_time_to_filetime, BackendError, BackendResult, BackendSpace, EntryKind,
    NativeLockOutcome, RemoteEntry, RemoteLockInfo, RemoteMetadata, StorageBackend,
    VolumeSpaceEntry, VolumeSpaceReport, WriteStrategy,
};
use crate::cloud::http_transport::{
    build_opendal_http_transporter, build_opendal_http_transporter_shared,
    build_policy_reqwest_client,
};
use crate::cloud::webdav_lock::WebDavDavClient;
use crate::security::{
    check_remote_entry_name, normalize_base_root, validate_http_endpoint, EntryNameCheck,
    SecretString,
};
use crate::tls::{TlsCertPolicy, TlsPeerFingerprintSlot};
use crate::volume_space::SPACE_CACHE_TTL;

const MULTIPART_CHUNK_BYTES: usize = 8 * 1024 * 1024; // 8 MiB (>= S3 5 MiB minimum part size)
const GDRIVE_SPACE_CACHE_TTL: Duration = Duration::from_secs(300);
const GDRIVE_TOKEN_ENDPOINT: &str = "https://oauth2.googleapis.com/token";
const GDRIVE_ABOUT_QUOTA_URL: &str = "https://www.googleapis.com/drive/v3/about?fields=storageQuota";

static CLOUD_RUNTIME_INIT: OnceLock<()> = OnceLock::new();

/// Ensures the process-wide `rustls` `ring` crypto provider and OpenDAL Tokio/Reqwest defaults
/// are installed exactly once before any cloud HTTP request runs.
pub fn ensure_cloud_runtime_initialized() {
    CLOUD_RUNTIME_INIT.get_or_init(|| {
        // Intentionally use the `ring` crypto provider (shared with `russh`) so builds on Windows
        // remain self-contained without CMake/NASM (`aws-lc-rs`) or OpenSSL dependencies.
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        opendal::install_default();
    });
}

/// Concrete cloud/WebDAV provider parameters for `CloudBackend`.
#[derive(Clone, Debug)]
pub enum CloudProvider {
    /// RFC 4918 WebDAV (Nextcloud, ownCloud, Synology/QNAP NAS, Apache/Nginx WebDAV).
    WebDav {
        endpoint: String,
        username: Option<String>,
        password: Option<SecretString>,
        token: Option<SecretString>,
        /// Disable `Depth: infinity` recursive `PROPFIND` (recommended for Nextcloud/Synology).
        disable_depth_infinity: bool,
    },
    /// Amazon S3 or S3-compatible object storage (Cloudflare R2, MinIO, Backblaze B2, Wasabi).
    S3 {
        /// Optional custom endpoint (`https://<id>.r2.cloudflarestorage.com`, `http://127.0.0.1:9000`).
        /// Omit or leave `None` for standard AWS S3 (`https://s3.{region}.amazonaws.com`).
        endpoint: Option<String>,
        bucket: String,
        region: String,
        access_key_id: Option<String>,
        secret_access_key: Option<SecretString>,
        virtual_host_style: bool,
    },
    /// Google Drive via OAuth 2.0 (either short-lived `access_token` OR long-lived `refresh_token` + client credentials).
    GoogleDrive {
        access_token: Option<SecretString>,
        refresh_token: Option<SecretString>,
        client_id: Option<String>,
        client_secret: Option<SecretString>,
        drive_id: Option<String>,
    },
}

/// Top-level configuration for `CloudBackend`.
#[derive(Clone, Debug)]
pub struct CloudConfig {
    pub provider: CloudProvider,
    /// Remote root prefix inside the WebDAV share / S3 bucket / Cloud drive (default `"/"`).
    pub root: String,
    /// TLS certificate verification policy (SystemRoots, LAN Self-Signed TOFU, or SHA-256 Pin).
    pub tls_policy: TlsCertPolicy,
    /// Timeout for non-streaming metadata RPCs (`stat`, `list`, `create_dir`, `rename`, `delete`).
    pub operation_timeout: Duration,
    /// Timeout per streaming I/O operation (chunk read / multipart upload step).
    pub io_timeout: Duration,
    /// Max automatic retries on transient HTTP/network errors (default: 3).
    pub max_retries: usize,
}

impl CloudConfig {
    pub fn new(provider: CloudProvider) -> Self {
        Self {
            provider,
            root: String::from("/"),
            tls_policy: TlsCertPolicy::SystemRoots,
            operation_timeout: Duration::from_secs(30),
            io_timeout: Duration::from_secs(60),
            max_retries: 3,
        }
    }

    pub fn with_root(mut self, root: impl Into<String>) -> Self {
        self.root = root.into();
        self
    }

    pub fn with_tls_policy(mut self, tls_policy: TlsCertPolicy) -> Self {
        self.tls_policy = tls_policy;
        self
    }

    pub fn with_timeouts(mut self, operation_timeout: Duration, io_timeout: Duration) -> Self {
        self.operation_timeout = operation_timeout;
        self.io_timeout = io_timeout;
        self
    }
}

struct GdriveTokenState {
    access_token: Option<SecretString>,
    expires_at: Instant,
    refresh_token: Option<SecretString>,
    client_id: Option<String>,
    client_secret: Option<SecretString>,
}

/// Companion Google Drive API v3 `about?fields=storageQuota` client (reusing `reqwest` + `ring`
/// TLS with zero additional dependencies).
struct GoogleDriveQuotaClient {
    client: reqwest::Client,
    token_endpoint: String,
    about_url: String,
    op_timeout: Duration,
    token_state: AsyncMutex<GdriveTokenState>,
}

impl GoogleDriveQuotaClient {
    fn new(
        access_token: Option<&SecretString>,
        refresh_token: Option<&SecretString>,
        client_id: Option<&str>,
        client_secret: Option<&SecretString>,
        tls_policy: &TlsCertPolicy,
        op_timeout: Duration,
    ) -> BackendResult<Self> {
        let (client, _) = build_policy_reqwest_client(
            "https://www.googleapis.com",
            tls_policy,
            Duration::from_secs(15),
        )?;
        let initial_token = access_token.filter(|t| !t.is_empty()).cloned();
        let initial_expiry = if initial_token.is_some() {
            Instant::now() + Duration::from_secs(3000)
        } else {
            Instant::now()
        };
        Ok(Self {
            client,
            token_endpoint: String::from(GDRIVE_TOKEN_ENDPOINT),
            about_url: String::from(GDRIVE_ABOUT_QUOTA_URL),
            op_timeout,
            token_state: AsyncMutex::new(GdriveTokenState {
                access_token: initial_token,
                expires_at: initial_expiry,
                refresh_token: refresh_token.filter(|t| !t.is_empty()).cloned(),
                client_id: client_id
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string),
                client_secret: client_secret.filter(|t| !t.is_empty()).cloned(),
            }),
        })
    }

    async fn get_bearer_token(&self, force_refresh: bool) -> BackendResult<SecretString> {
        let mut guard = self.token_state.lock().await;
        if !force_refresh {
            if let Some(ref tok) = guard.access_token {
                if guard.refresh_token.is_none() || Instant::now() < guard.expires_at {
                    return Ok(tok.clone());
                }
            }
        }

        let (Some(rt), Some(cid), Some(csec)) = (
            guard.refresh_token.clone(),
            guard.client_id.clone(),
            guard.client_secret.clone(),
        ) else {
            return guard
                .access_token
                .clone()
                .ok_or(BackendError::PermissionDenied);
        };

        let form_body = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("client_id", &cid)
            .append_pair("client_secret", csec.expose())
            .append_pair("refresh_token", rt.expose())
            .append_pair("grant_type", "refresh_token")
            .finish();

        let resp = self
            .client
            .post(&self.token_endpoint)
            .timeout(self.op_timeout)
            .header(
                http::header::CONTENT_TYPE,
                "application/x-www-form-urlencoded",
            )
            .body(form_body)
            .send()
            .await
            .map_err(|e| BackendError::Io(format!("Google OAuth token refresh failed: {e}")))?;

        if !resp.status().is_success() {
            return Err(BackendError::PermissionDenied);
        }
        let body = resp.text().await.unwrap_or_default();
        let val: serde_json::Value = serde_json::from_str(&body)
            .map_err(|e| BackendError::Io(format!("invalid Google token JSON: {e}")))?;
        let tok_str = val
            .get("access_token")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .ok_or(BackendError::PermissionDenied)?;
        let expires_in = val
            .get("expires_in")
            .and_then(|v| v.as_u64())
            .unwrap_or(3600);
        let fresh = SecretString::new(tok_str);
        guard.access_token = Some(fresh.clone());
        guard.expires_at = Instant::now() + Duration::from_secs(expires_in.saturating_sub(60).max(60));
        Ok(fresh)
    }

    async fn query_space(&self) -> BackendResult<BackendSpace> {
        for attempt in 0..2 {
            let token = self.get_bearer_token(attempt == 1).await?;
            let resp = self
                .client
                .get(&self.about_url)
                .timeout(self.op_timeout)
                .bearer_auth(token.expose())
                .send()
                .await
                .map_err(|e| {
                    if e.is_timeout() {
                        BackendError::Timeout
                    } else {
                        BackendError::Io(format!("Google Drive storageQuota error: {e}"))
                    }
                })?;

            if resp.status() == http::StatusCode::UNAUTHORIZED && attempt == 0 {
                continue;
            }
            if !resp.status().is_success() {
                return Ok(BackendSpace::default());
            }
            let text = resp.text().await.unwrap_or_default();
            return Ok(parse_google_storage_quota_json(&text));
        }
        Ok(BackendSpace::default())
    }
}

fn parse_json_u64_flex(val: &serde_json::Value) -> Option<u64> {
    val.as_u64()
        .or_else(|| val.as_str().and_then(|s| s.trim().parse::<u64>().ok()))
}

/// Parses Google Drive API v3 `GET /drive/v3/about?fields=storageQuota` JSON.
/// Unlimited accounts (missing or zero `limit`) cleanly fall back to `BackendSpace::default()`.
fn parse_google_storage_quota_json(body: &str) -> BackendSpace {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(body) else {
        return BackendSpace::default();
    };
    let Some(quota) = val.get("storageQuota") else {
        return BackendSpace::default();
    };
    let Some(limit) = quota.get("limit").and_then(parse_json_u64_flex).filter(|&v| v > 0) else {
        return BackendSpace::default();
    };
    let usage = quota
        .get("usage")
        .and_then(parse_json_u64_flex)
        .or_else(|| quota.get("usageInDrive").and_then(parse_json_u64_flex))
        .unwrap_or(0);
    BackendSpace {
        total_bytes: limit,
        free_bytes: limit.saturating_sub(usage.min(limit)),
    }
}

/// Unified Apache OpenDAL-backed `StorageBackend` for WebDAV, S3, and Google Drive.
pub struct CloudBackend {
    op: Operator,
    rt: Runtime,
    /// Object stores (S3) represent folders via key prefixes and may lack explicit directory marker objects.
    is_object_store: bool,
    root_is_slash: bool,
    scheme_name: &'static str,
    tls_peer_slot: Option<Arc<TlsPeerFingerprintSlot>>,
    /// Direct RFC 4918 / RFC 4331 WebDAV companion client for locking, conditional uploads, and quotas.
    webdav_client: Option<Arc<WebDavDavClient>>,
    /// Companion Google Drive API v3 `storageQuota` client (omitted for Shared Drives).
    gdrive_quota: Option<Arc<GoogleDriveQuotaClient>>,
    /// Windows-only fail-closed local MEGAcmd Named Pipe quota fallback for loopback WebDAV mounts.
    #[cfg(windows)]
    megacmd_quota: Option<Arc<megacmd_quota::MegaCmdQuotaClient>>,
    space_cache: Mutex<Option<(Instant, Duration, VolumeSpaceReport)>>,
}

impl CloudBackend {
    /// Builds the OpenDAL `Operator`, installs timeout/retry middleware, and eagerly verifies
    /// connectivity to the configured root so invalid credentials or endpoints fail fast on mount.
    pub fn connect(config: CloudConfig) -> BackendResult<Self> {
        ensure_cloud_runtime_initialized();

        let root = normalize_base_root(&config.root)?;
        let root_is_slash = root == "/";
        let built = build_operator(
            &config.provider,
            &root,
            &config.tls_policy,
            config.operation_timeout,
            config.io_timeout,
        )?;

        let op = built
            .op
            .layer(
                TimeoutLayer::new()
                    .with_timeout(config.operation_timeout)
                    .with_io_timeout(config.io_timeout),
            )
            .layer(
                RetryLayer::new()
                    .with_max_times(config.max_retries)
                    .with_jitter(),
            );

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("velomount-cloud-io")
            .enable_all()
            .build()
            .map_err(|e| BackendError::Io(format!("failed creating cloud Tokio runtime: {e}")))?;

        let backend = Self {
            op,
            rt,
            is_object_store: built.is_object_store,
            root_is_slash,
            scheme_name: built.scheme_name,
            tls_peer_slot: built.tls_peer_slot,
            webdav_client: built.webdav_client,
            gdrive_quota: built.gdrive_quota,
            #[cfg(windows)]
            megacmd_quota: built.megacmd_quota,
            space_cache: Mutex::new(None),
        };

        // Eagerly probe root reachability & auth credentials at mount time
        if let Err(err) = backend.verify_connection() {
            if let Some(rej) = backend
                .tls_peer_slot
                .as_ref()
                .and_then(|s| s.take_rejection())
            {
                return Err(BackendError::TlsUntrusted(rej));
            }
            return Err(err);
        }
        // Probe RFC 4918 Class 2 LOCK support once on WebDAV servers (non-fatal)
        if let Some(ref dav) = backend.webdav_client {
            let _ = backend.rt.block_on(dav.probe_capabilities());
        }
        Ok(backend)
    }

    /// Constructs a `CloudBackend` directly from an already-built `opendal::Operator`
    /// (primarily for custom transports and unit tests).
    pub fn from_operator(op: Operator, is_object_store: bool) -> BackendResult<Self> {
        ensure_cloud_runtime_initialized();
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("velomount-cloud-io")
            .enable_all()
            .build()
            .map_err(|e| BackendError::Io(format!("failed creating cloud Tokio runtime: {e}")))?;
        let scheme_name = op.info().scheme();
        Ok(Self {
            op,
            rt,
            is_object_store,
            root_is_slash: true,
            scheme_name,
            tls_peer_slot: None,
            webdav_client: None,
            gdrive_quota: None,
            #[cfg(windows)]
            megacmd_quota: None,
            space_cache: Mutex::new(None),
        })
    }

    #[cfg(all(test, windows))]
    pub(crate) fn set_megacmd_quota_for_test(
        &mut self,
        client: Option<Arc<megacmd_quota::MegaCmdQuotaClient>>,
    ) {
        self.megacmd_quota = client;
        self.invalidate_space_cache();
    }

    pub fn scheme(&self) -> &'static str {
        self.scheme_name
    }

    /// Returns the verified peer leaf TLS certificate SHA-256 fingerprint (`"SHA256:<base64>"`)
    /// if a custom TLS policy handshake occurred.
    pub fn peer_tls_sha256(&self) -> Option<String> {
        self.tls_peer_slot
            .as_ref()
            .and_then(|s| s.observed_sha256_string())
    }

    fn verify_connection(&self) -> BackendResult<()> {
        self.rt.block_on(async {
            // Listing root with `limit(1)` validates auth, bucket/endpoint reachability, and root access
            // even on S3 buckets where `stat("/")` may be simulated without a network request.
            match self.op.list_with("/").limit(1).await {
                Ok(_) => Ok(()),
                Err(err) => Err(map_opendal_err(err)),
            }
        })
    }

    /// Converts a VFS relative path (`"/"` or `"/Docs/Report.pdf"`) into a validated OpenDAL file key
    /// (`"Docs/Report.pdf"`, no leading slash, no trailing slash).
    fn to_file_key(rel_path: &str) -> BackendResult<String> {
        if rel_path.is_empty()
            || !rel_path.starts_with('/')
            || rel_path == "/"
            || rel_path.contains('\0')
            || rel_path.contains('\\')
        {
            return Err(BackendError::InvalidPath);
        }
        let mut parts = Vec::new();
        for seg in rel_path.split('/').filter(|s| !s.is_empty()) {
            if check_remote_entry_name(seg) != EntryNameCheck::Valid {
                return Err(BackendError::InvalidPath);
            }
            parts.push(seg);
        }
        if parts.is_empty() {
            return Err(BackendError::InvalidPath);
        }
        Ok(parts.join("/"))
    }

    /// Converts a VFS relative path (`"/"` or `"/Docs"`) into a validated OpenDAL directory key
    /// (`"/"` for root, `"Docs/"` for subdirectories).
    fn to_dir_key(rel_path: &str) -> BackendResult<String> {
        if rel_path == "/" {
            return Ok(String::from("/"));
        }
        let mut key = Self::to_file_key(rel_path)?;
        key.push('/');
        Ok(key)
    }

    async fn stat_async(&self, rel_path: &str) -> BackendResult<RemoteMetadata> {
        if rel_path == "/" {
            let now = now_filetime();
            return Ok(RemoteMetadata {
                kind: EntryKind::Directory,
                size: 0,
                read_only: false,
                creation_time: now,
                last_access_time: now,
                last_write_time: now,
                etag: None,
            });
        }

        let file_key = Self::to_file_key(rel_path)?;
        let first_err = match self.op.stat(&file_key).await {
            Ok(md) => return Ok(metadata_to_remote(&md)),
            Err(err)
                if err.kind() == ErrorKind::NotFound || err.kind() == ErrorKind::IsADirectory =>
            {
                None
            }
            Err(err) => {
                let mapped = map_opendal_err(err);
                // Some strict/custom WebDAV servers (e.g. Tomcat/Spring) return HTTP 400/405
                // rather than 404 when `PROPFIND` targets a collection without a trailing `/`.
                // Retry with `dir_key` before surfacing non-auth/non-timeout errors.
                if self.webdav_client.is_some()
                    && !matches!(mapped, BackendError::PermissionDenied | BackendError::Timeout)
                {
                    Some(mapped)
                } else {
                    return Err(mapped);
                }
            }
        };

        // Fall back to directory marker (`"path/"`)
        let dir_key = format!("{file_key}/");
        match self.op.stat(&dir_key).await {
            Ok(md) if md.is_dir() => return Ok(metadata_to_remote(&md)),
            Ok(_) => {}
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => return Err(map_opendal_err(err)),
        }
        if let Some(err) = first_err {
            return Err(err);
        }

        // On object stores (S3), virtual folders may have children without an explicit zero-byte `"dir/"` object
        if self.is_object_store {
            match self.op.list_with(&dir_key).limit(1).await {
                Ok(entries) if !entries.is_empty() => {
                    let now = now_filetime();
                    return Ok(RemoteMetadata {
                        kind: EntryKind::Directory,
                        size: 0,
                        read_only: false,
                        creation_time: now,
                        last_access_time: now,
                        last_write_time: now,
                        etag: None,
                    });
                }
                Ok(_) => {}
                Err(err) if err.kind() == ErrorKind::NotFound => {}
                Err(err) => return Err(map_opendal_err(err)),
            }
        }

        Err(BackendError::NotFound)
    }

    async fn list_dir_async(&self, rel_path: &str) -> BackendResult<Vec<RemoteEntry>> {
        let dir_key = Self::to_dir_key(rel_path)?;
        let entries = self.op.list_with(&dir_key).await.map_err(map_opendal_err)?;

        let dir_norm = dir_key.trim_matches('/');
        let mut by_name: HashMap<String, RemoteEntry> = HashMap::new();

        for entry in entries {
            let raw_path = entry.path().trim_matches('/');
            // Skip self directory marker returned by WebDAV/S3/GDrive
            if raw_path.is_empty() || raw_path == dir_norm {
                continue;
            }

            // Ensure entry is an immediate child of `dir_norm`
            let rel_child = if dir_norm.is_empty() {
                raw_path
            } else if let Some(rest) = raw_path
                .strip_prefix(dir_norm)
                .and_then(|s| s.strip_prefix('/'))
            {
                rest
            } else {
                continue;
            };

            // Ignore nested grandchildren if a server returned deeper entries
            if rel_child.is_empty() || rel_child.contains('/') {
                continue;
            }

            match check_remote_entry_name(rel_child) {
                EntryNameCheck::DotOrDotDot => continue,
                EntryNameCheck::Unsafe => {
                    eprintln!(
                        "[velomount-cloud] dropped unsafe filename from remote server: {rel_child:?}"
                    );
                    continue;
                }
                EntryNameCheck::Valid => {}
            }

            let mut md = metadata_to_remote(entry.metadata());
            if entry.path().ends_with('/') {
                md.kind = EntryKind::Directory;
                md.size = 0;
            }

            let key_lower = rel_child.to_lowercase();
            match by_name.get(&key_lower) {
                Some(existing) if existing.metadata.is_dir() && !md.is_dir() => {
                    // Prefer directory entry if both `"foo/"` and `"foo"` marker appeared
                }
                _ => {
                    by_name.insert(
                        key_lower,
                        RemoteEntry {
                            name: rel_child.to_string(),
                            metadata: md,
                        },
                    );
                }
            }
        }

        let mut out: Vec<RemoteEntry> = by_name.into_values().collect();
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    /// Checks whether `rel_path` contains ANY remote child **before** Windows filename filtering.
    /// Protects recursive-delete backends (WebDAV RFC 4918 `DELETE`, Google Drive `DELETE`)
    /// from silently destroying hidden/Windows-incompatible files such as `Icon\r` or `10:30.txt`.
    async fn has_any_raw_child_async(&self, rel_path: &str) -> BackendResult<bool> {
        let dir_key = Self::to_dir_key(rel_path)?;
        let entries = self.op.list_with(&dir_key).await.map_err(map_opendal_err)?;
        let dir_norm = dir_key.trim_matches('/');

        for entry in entries {
            let raw_path = entry.path().trim_matches('/');
            if raw_path.is_empty() || raw_path == dir_norm {
                continue;
            }
            if dir_norm.is_empty() {
                return Ok(true);
            }
            if raw_path
                .strip_prefix(dir_norm)
                .is_some_and(|rest| rest.starts_with('/') && rest.len() > 1)
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    async fn rename_object_store_dir(
        &self,
        src_dir: &str,
        dst_dir: &str,
    ) -> BackendResult<()> {
        let entries = self
            .op
            .list_with(src_dir)
            .recursive(true)
            .await
            .map_err(map_opendal_err)?;

        let mut files_to_move = Vec::new();
        let mut dirs_to_create = Vec::new();
        let mut delete_keys = Vec::new();

        for entry in entries {
            let p = entry.path().to_string();
            if p == src_dir {
                delete_keys.push(p);
                continue;
            }
            let Some(suffix) = p.strip_prefix(src_dir) else {
                continue;
            };
            if suffix.is_empty() {
                delete_keys.push(p);
                continue;
            }
            let target = format!("{dst_dir}{suffix}");
            if entry.metadata().is_dir() || p.ends_with('/') {
                dirs_to_create.push(target);
                delete_keys.push(p);
            } else {
                files_to_move.push((p.clone(), target));
                delete_keys.push(p);
            }
        }

        self.op
            .create_dir(dst_dir)
            .await
            .map_err(map_opendal_err)?;
        for d in dirs_to_create {
            self.op.create_dir(&d).await.map_err(map_opendal_err)?;
        }
        for (from, to) in files_to_move {
            self.op.copy(&from, &to).await.map_err(map_opendal_err)?;
        }
        for k in delete_keys {
            let _ = self.op.delete(&k).await;
        }
        let _ = self.op.delete(src_dir).await;
        Ok(())
    }
    async fn rename_async(
        &self,
        src_path: &str,
        dst_path: &str,
        overwrite: bool,
        src_token: Option<&str>,
        dst_token: Option<&str>,
    ) -> BackendResult<()> {
        if src_path == "/" || dst_path == "/" {
            return Err(BackendError::PermissionDenied);
        }
        let src_file_key = Self::to_file_key(src_path)?;
        let dst_file_key = Self::to_file_key(dst_path)?;
        if src_file_key == dst_file_key {
            return Ok(());
        }

        let src_md = self.stat_async(src_path).await?;
        let is_dir = src_md.is_dir();
        // Case-only rename (`Report.txt` -> `report.txt`): on case-insensitive WebDAV servers
        // (Windows IIS, macOS, Synology/QNAP case-insensitive shares), `stat(dst)` resolves to
        // the same underlying file, so pre-existence `AlreadyExists` or pre-`delete(dst)` would
        // either block F2 case-renames or permanently delete the source file!
        let same_ci = src_file_key.to_uppercase() == dst_file_key.to_uppercase();

        if !same_ci {
            if let Ok(dst_md) = self.stat_async(dst_path).await {
                if !overwrite {
                    return Err(BackendError::AlreadyExists);
                }
                if is_dir || dst_md.is_dir() {
                    return Err(BackendError::PermissionDenied);
                }
                if self.webdav_client.is_none() {
                    let _ = self.op.delete(&dst_file_key).await;
                }
            }
        }

        // Route all WebDAV renames (files and collections, locked or unlocked) directly through
        // `WebDavDavClient` RFC 4918 `MOVE`:
        // 1. OpenDAL's `Operator::rename` facade rejects trailing-slash directory paths with
        //    `ErrorKind::IsADirectory` before issuing any HTTP request.
        // 2. Direct `MOVE` uses 1 RTT (instead of OpenDAL's 3-RTT PROPFIND+PROPFIND+MOVE),
        //    honors `Overwrite: T/F` and lock `If` tokens, and handles strict trailing-slash vs
        //    slashless collection URIs cleanly across Apache/Nginx/Nextcloud/Tomcat servers.
        if let Some(ref dav) = self.webdav_client {
            let eff_overwrite = overwrite || same_ci;
            return dav
                .move_resource(
                    src_path,
                    dst_path,
                    is_dir,
                    eff_overwrite,
                    src_token,
                    dst_token,
                )
                .await;
        }

        let cap = self.op.info().capability();
        if is_dir {
            if cap.rename() && !self.is_object_store {
                // OpenDAL's `Operator::rename` facade validates `EntryMode::FILE` (forbids trailing
                // `/`), while non-object-store services such as `GdriveBackend::rename` resolve and
                // patch folders cleanly when given slashless keys.
                self.op
                    .rename(&src_file_key, &dst_file_key)
                    .await
                    .map_err(map_opendal_err)
            } else {
                let src_dir = format!("{src_file_key}/");
                let dst_dir = format!("{dst_file_key}/");
                self.rename_object_store_dir(&src_dir, &dst_dir).await
            }
        } else if cap.rename() {
            self.op
                .rename(&src_file_key, &dst_file_key)
                .await
                .map_err(map_opendal_err)
        } else if cap.copy() {
            self.op
                .copy(&src_file_key, &dst_file_key)
                .await
                .map_err(map_opendal_err)?;
            self.op
                .delete(&src_file_key)
                .await
                .map_err(map_opendal_err)
        } else {
            // Fallback for services without native rename/copy (e.g., Memory)
            let data = self
                .op
                .read(&src_file_key)
                .await
                .map_err(map_opendal_err)?;
            self.op
                .write(&dst_file_key, data)
                .await
                .map_err(map_opendal_err)?;
            self.op
                .delete(&src_file_key)
                .await
                .map_err(map_opendal_err)
        }
    }
}

impl StorageBackend for CloudBackend {
    fn write_strategy(&self) -> WriteStrategy {
        WriteStrategy::StageAndUpload
    }

    fn space_info(&self) -> BackendResult<BackendSpace> {
        Ok(self.volume_space_report()?.summary)
    }

    fn volume_space_report(&self) -> BackendResult<VolumeSpaceReport> {
        {
            let guard = self.space_cache.lock().unwrap_or_else(|e| e.into_inner());
            if let Some((ts, ttl, ref report)) = *guard {
                if ts.elapsed() < ttl {
                    return Ok(report.clone());
                }
            }
        }

        let (report, cache_ttl): (VolumeSpaceReport, Option<Duration>) =
            if let Some(ref dav) = self.webdav_client {
                let dav_report = self
                    .rt
                    .block_on(dav.query_volume_space_report(self.root_is_slash))
                    .unwrap_or_else(|_| VolumeSpaceReport {
                        summary: BackendSpace::default(),
                        volumes: Vec::new(),
                    });

                #[cfg(windows)]
                {
                    if dav_report.volumes.is_empty() {
                        if let Some(ref mq) = self.megacmd_quota {
                            match mq.query_volume_space_report(self.rt.handle()) {
                                megacmd_quota::MegaQuotaLookup::Fresh(mega_report) => {
                                    (mega_report, Some(mq.fresh_ttl()))
                                }
                                megacmd_quota::MegaQuotaLookup::StaleRefreshing(stale_report) => {
                                    // Return stale report immediately without caching it in
                                    // `space_cache` so the next caller picks up the refreshed
                                    // entry as soon as the background SWR task completes.
                                    (stale_report, None)
                                }
                                megacmd_quota::MegaQuotaLookup::Unavailable => {
                                    (dav_report, Some(SPACE_CACHE_TTL))
                                }
                            }
                        } else {
                            (dav_report, Some(SPACE_CACHE_TTL))
                        }
                    } else {
                        (dav_report, Some(SPACE_CACHE_TTL))
                    }
                }

                #[cfg(not(windows))]
                {
                    (dav_report, Some(SPACE_CACHE_TTL))
                }
            } else if let Some(ref gq) = self.gdrive_quota {
                let sp = self
                    .rt
                    .block_on(gq.query_space())
                    .unwrap_or_else(|_| BackendSpace::default());
                let default_sp = BackendSpace::default();
                let rep = if sp == default_sp {
                    VolumeSpaceReport {
                        summary: default_sp,
                        volumes: Vec::new(),
                    }
                } else {
                    VolumeSpaceReport {
                        summary: sp,
                        volumes: vec![VolumeSpaceEntry {
                            paths: vec![String::from("/")],
                            total_bytes: sp.total_bytes,
                            free_bytes: sp.free_bytes,
                        }],
                    }
                };
                (rep, Some(GDRIVE_SPACE_CACHE_TTL))
            } else {
                (
                    VolumeSpaceReport {
                        summary: BackendSpace::default(),
                        volumes: Vec::new(),
                    },
                    Some(SPACE_CACHE_TTL),
                )
            };

        if let Some(ttl) = cache_ttl {
            *self.space_cache.lock().unwrap_or_else(|e| e.into_inner()) =
                Some((Instant::now(), ttl, report.clone()));
        }
        Ok(report)
    }

    fn invalidate_space_cache(&self) {
        *self.space_cache.lock().unwrap_or_else(|e| e.into_inner()) = None;
        #[cfg(windows)]
        if let Some(ref mq) = self.megacmd_quota {
            mq.invalidate();
        }
    }

    fn stat(&self, rel_path: &str) -> BackendResult<RemoteMetadata> {
        self.rt.block_on(self.stat_async(rel_path))
    }

    fn list_dir(&self, rel_path: &str) -> BackendResult<Vec<RemoteEntry>> {
        self.rt.block_on(self.list_dir_async(rel_path))
    }

    fn read_at(&self, rel_path: &str, offset: u64, buf: &mut [u8]) -> BackendResult<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let file_key = Self::to_file_key(rel_path)?;
        let end = offset.saturating_add(buf.len() as u64);

        let bytes = self.rt.block_on(async {
            match self.op.read_with(&file_key).range(offset..end).await {
                Ok(buffer) => Ok(buffer.to_bytes()),
                Err(err) if err.kind() == ErrorKind::RangeNotSatisfied => Ok(Default::default()),
                Err(err)
                    if err.kind() == ErrorKind::Unexpected
                        && err.to_string().contains("too little data") =>
                {
                    // OpenDAL strictly validates closed `offset..end` range lengths and errors
                    // when `end` extends past the actual remote EOF (e.g. direct `read_at` calls
                    // or a file that shrank remotely). Clamp to live `stat` size and retry once.
                    let live_size = self
                        .op
                        .stat(&file_key)
                        .await
                        .map_err(map_opendal_err)?
                        .content_length();
                    if offset >= live_size {
                        return Ok(Default::default());
                    }
                    let clamped_end = end.min(live_size);
                    match self.op.read_with(&file_key).range(offset..clamped_end).await {
                        Ok(buffer) => Ok(buffer.to_bytes()),
                        Err(e2) if e2.kind() == ErrorKind::RangeNotSatisfied => {
                            Ok(Default::default())
                        }
                        Err(e2) => Err(map_opendal_err(e2)),
                    }
                }
                Err(err) => Err(map_opendal_err(err)),
            }
        })?;

        let n = bytes.len().min(buf.len());
        buf[..n].copy_from_slice(&bytes[..n]);
        Ok(n)
    }

    fn create_dir(&self, rel_path: &str) -> BackendResult<RemoteMetadata> {
        let dir_key = Self::to_dir_key(rel_path)?;
        if dir_key == "/" {
            return Err(BackendError::AlreadyExists);
        }
        self.rt.block_on(async {
            self.op
                .create_dir(&dir_key)
                .await
                .map_err(map_opendal_err)?;
            let now = now_filetime();
            Ok(RemoteMetadata {
                kind: EntryKind::Directory,
                size: 0,
                read_only: false,
                creation_time: now,
                last_access_time: now,
                last_write_time: now,
                etag: None,
            })
        })
    }

    fn remove_file(&self, rel_path: &str) -> BackendResult<()> {
        let file_key = Self::to_file_key(rel_path)?;
        self.rt.block_on(async {
            self.op.delete(&file_key).await.map_err(map_opendal_err)
        })
    }

    fn is_dir_empty_for_delete(&self, rel_path: &str) -> BackendResult<bool> {
        self.rt
            .block_on(self.has_any_raw_child_async(rel_path))
            .map(|has_child| !has_child)
    }

    fn remove_dir(&self, rel_path: &str) -> BackendResult<()> {
        let dir_key = Self::to_dir_key(rel_path)?;
        if dir_key == "/" {
            return Err(BackendError::PermissionDenied);
        }
        self.rt.block_on(async {
            if self.has_any_raw_child_async(rel_path).await? {
                return Err(BackendError::DirectoryNotEmpty);
            }
            match self.op.delete(&dir_key).await {
                Ok(()) => Ok(()),
                Err(err) if err.kind() == ErrorKind::NotFound && self.is_object_store => Ok(()),
                Err(err) => Err(map_opendal_err(err)),
            }
        })
    }

    fn rename(&self, src_path: &str, dst_path: &str, overwrite: bool) -> BackendResult<()> {
        self.rt
            .block_on(self.rename_async(src_path, dst_path, overwrite, None, None))
    }

    fn put_staged_file(
        &self,
        rel_path: &str,
        staged_path: &Path,
        expected_size: u64,
    ) -> BackendResult<RemoteMetadata> {
        self.put_staged_file_with_progress(rel_path, staged_path, expected_size, None, None, &|_| {})
    }

    fn supports_conditional_put(&self) -> bool {
        self.webdav_client.is_some()
    }

    fn put_staged_file_conditional(
        &self,
        rel_path: &str,
        staged_path: &Path,
        expected_size: u64,
        expected_etag: Option<&str>,
        lock_token: Option<&str>,
    ) -> BackendResult<RemoteMetadata> {
        self.put_staged_file_with_progress(
            rel_path,
            staged_path,
            expected_size,
            expected_etag,
            lock_token,
            &|_| {},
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
        if rel_path == "/" {
            return Err(BackendError::PermissionDenied);
        }
        if let Some(ref dav) = self.webdav_client {
            // Route ALL WebDAV PUTs (both conditional & unconditional) through fixed-Content-Length
            // streaming PUT so multi-GiB uploads keep RAM flat (~8 KiB), support HTTP Digest 401
            // retries, and report real-time progress without tripping a 60s total-request timeout.
            let file_key = Self::to_file_key(rel_path)?;
            return self.rt.block_on(async {
                let mut md = dav
                    .put_streaming(
                        rel_path,
                        staged_path,
                        expected_size,
                        expected_etag,
                        lock_token,
                        on_progress,
                    )
                    .await?;
                // Always fetch authoritative server metadata (`PROPFIND` `Last-Modified`, `ETag`,
                // `Content-Length`) after PUT so `StagingManager`'s conflict fingerprint and L2 SSD
                // Write-Through keys match the server clock/format instead of client `now_filetime()`.
                let put_etag = md.etag.clone();
                if let Ok(fresh) = self.op.stat(&file_key).await {
                    let mut auth_md = metadata_to_remote(&fresh);
                    if auth_md.etag.is_none() {
                        auth_md.etag = put_etag;
                    }
                    md = auth_md;
                }
                Ok(md)
            });
        }
        let file_key = Self::to_file_key(rel_path)?;
        let staged_owned = staged_path.to_path_buf();

        self.rt.block_on(async {
            let cap = self.op.info().capability();
            if expected_size == 0 {
                self.op
                    .write(&file_key, Vec::<u8>::new())
                    .await
                    .map_err(map_opendal_err)?;
            } else if cap.write_can_multi() && expected_size > MULTIPART_CHUNK_BYTES as u64 {
                let mut f = tokio::fs::File::open(&staged_owned)
                    .await
                    .map_err(|e| BackendError::Io(format!("failed opening staged file: {e}")))?;
                let mut writer = self
                    .op
                    .writer_with(&file_key)
                    .chunk(MULTIPART_CHUNK_BYTES)
                    .await
                    .map_err(map_opendal_err)?;

                let mut buf = vec![0u8; 1024 * 1024];
                let mut sent = 0u64;
                loop {
                    let n = match f.read(&mut buf).await {
                        Ok(n) => n,
                        Err(e) => {
                            let _ = writer.abort().await;
                            return Err(BackendError::Io(format!("staged file read error: {e}")));
                        }
                    };
                    if n == 0 {
                        break;
                    }
                    if let Err(err) = writer.write(buf[..n].to_vec()).await {
                        let _ = writer.abort().await;
                        return Err(map_opendal_err(err));
                    }
                    sent += n as u64;
                    on_progress(sent);
                }
                if let Err(err) = writer.close().await {
                    let _ = writer.abort().await;
                    return Err(map_opendal_err(err));
                }
            } else {
                let data = tokio::fs::read(&staged_owned)
                    .await
                    .map_err(|e| BackendError::Io(format!("failed reading staged file: {e}")))?;
                self.op
                    .write(&file_key, data)
                    .await
                    .map_err(map_opendal_err)?;
                on_progress(expected_size);
            }

            match self.op.stat(&file_key).await {
                Ok(md) => Ok(metadata_to_remote(&md)),
                Err(_) => {
                    let now = now_filetime();
                    Ok(RemoteMetadata {
                        kind: EntryKind::File,
                        size: expected_size,
                        read_only: false,
                        creation_time: now,
                        last_access_time: now,
                        last_write_time: now,
                        etag: None,
                    })
                }
            }
        })
    }

    fn supports_native_lock(&self) -> bool {
        self.webdav_client
            .as_ref()
            .is_some_and(|dav| dav.supports_class2())
    }

    fn native_lock(
        &self,
        rel_path: &str,
        owner: &str,
        client_id: &str,
        ttl_secs: u64,
    ) -> BackendResult<NativeLockOutcome> {
        let Some(ref dav) = self.webdav_client else {
            return Ok(NativeLockOutcome::Unsupported);
        };
        if !dav.supports_class2() {
            return Ok(NativeLockOutcome::Unsupported);
        }
        self.rt
            .block_on(dav.lock_exclusive(rel_path, owner, client_id, ttl_secs))
    }

    fn native_refresh_lock(
        &self,
        rel_path: &str,
        token: &str,
        ttl_secs: u64,
    ) -> BackendResult<()> {
        let Some(ref dav) = self.webdav_client else {
            return Err(BackendError::Unsupported);
        };
        self.rt
            .block_on(dav.refresh_lock(rel_path, token, ttl_secs))
    }

    fn native_unlock(&self, rel_path: &str, token: &str) -> BackendResult<()> {
        let Some(ref dav) = self.webdav_client else {
            return Err(BackendError::Unsupported);
        };
        self.rt.block_on(dav.unlock(rel_path, token))
    }

    fn native_query_lock(&self, rel_path: &str) -> BackendResult<Option<RemoteLockInfo>> {
        let Some(ref dav) = self.webdav_client else {
            return Ok(None);
        };
        if !dav.supports_class2() {
            return Ok(None);
        }
        self.rt.block_on(dav.query_lock(rel_path))
    }

    fn native_list_dir_locks(
        &self,
        dir_rel_path: &str,
    ) -> BackendResult<Vec<(String, RemoteLockInfo)>> {
        let Some(ref dav) = self.webdav_client else {
            return Ok(Vec::new());
        };
        if !dav.supports_class2() {
            return Ok(Vec::new());
        }
        self.rt.block_on(dav.list_dir_locks(dir_rel_path))
    }

    fn rename_with_lock(
        &self,
        src_path: &str,
        dst_path: &str,
        overwrite: bool,
        src_token: Option<&str>,
        dst_token: Option<&str>,
    ) -> BackendResult<()> {
        self.rt.block_on(self.rename_async(
            src_path,
            dst_path,
            overwrite,
            src_token,
            dst_token,
        ))
    }

    fn remove_file_with_lock(
        &self,
        rel_path: &str,
        lock_token: Option<&str>,
    ) -> BackendResult<()> {
        if let Some(ref dav) = self.webdav_client {
            if lock_token.is_some() {
                return self.rt.block_on(dav.delete_with_lock(rel_path, lock_token));
            }
        }
        self.remove_file(rel_path)
    }
}

struct BuiltOperator {
    op: Operator,
    is_object_store: bool,
    scheme_name: &'static str,
    tls_peer_slot: Option<Arc<TlsPeerFingerprintSlot>>,
    webdav_client: Option<Arc<WebDavDavClient>>,
    gdrive_quota: Option<Arc<GoogleDriveQuotaClient>>,
    #[cfg(windows)]
    megacmd_quota: Option<Arc<megacmd_quota::MegaCmdQuotaClient>>,
}

fn build_operator(
    provider: &CloudProvider,
    root: &str,
    tls_policy: &TlsCertPolicy,
    op_timeout: Duration,
    io_timeout: Duration,
) -> BackendResult<BuiltOperator> {
    match provider {
        CloudProvider::WebDav {
            endpoint,
            username,
            password,
            token,
            disable_depth_infinity,
        } => {
            let ep = validate_http_endpoint(endpoint)?;
            let mut b = opendal::services::Webdav::default()
                .endpoint(&ep)
                .root(root)
                .disable_depth_infinity(*disable_depth_infinity);

            let mut digest_creds = None;
            if let Some(tok) = token.as_ref().filter(|t| !t.is_empty()) {
                b = b.token(tok.expose());
            } else if let Some(user) = username.as_deref().map(str::trim).filter(|u| !u.is_empty())
            {
                b = b.username(user);
                if let Some(pw) = password {
                    b = b.password(pw.expose());
                    digest_creds = Some((user.to_string(), pw.clone()));
                } else {
                    digest_creds = Some((user.to_string(), SecretString::new("")));
                }
            }

            let op = Operator::new(b).map_err(map_opendal_err)?;
            let (transporter, shared_client, slot, shared_digest) =
                build_opendal_http_transporter_shared(&ep, tls_policy, digest_creds)?;
            let ctx = op.base_context().clone().with_http_transport(transporter);
            let dav_client = WebDavDavClient::new_with_shared(
                shared_client,
                shared_digest,
                &ep,
                root,
                username.as_deref(),
                password.as_ref(),
                token.as_ref(),
                op_timeout,
                io_timeout,
            )?;
            #[cfg(windows)]
            let megacmd_quota = megacmd_quota::MegaCmdQuotaClient::new_for_endpoint(&ep);
            Ok(BuiltOperator {
                op: op.with_context(ctx),
                is_object_store: false,
                scheme_name: "webdav",
                tls_peer_slot: Some(slot),
                webdav_client: Some(Arc::new(dav_client)),
                gdrive_quota: None,
                #[cfg(windows)]
                megacmd_quota,
            })
        }
        CloudProvider::S3 {
            endpoint,
            bucket,
            region,
            access_key_id,
            secret_access_key,
            virtual_host_style,
        } => {
            let bucket_trimmed = bucket.trim();
            if bucket_trimmed.is_empty() {
                return Err(BackendError::InvalidPath);
            }
            let region_trimmed = region.trim();
            let eff_region = if region_trimmed.is_empty() {
                "us-east-1"
            } else {
                region_trimmed
            };

            let mut b = opendal::services::S3::default()
                .bucket(bucket_trimmed)
                .region(eff_region)
                .root(root)
                .disable_ec2_metadata();

            let mut custom_ep_for_tls = None;
            if let Some(ep_raw) = endpoint.as_deref().map(str::trim).filter(|e| !e.is_empty()) {
                let ep = validate_http_endpoint(ep_raw)?;
                b = b.endpoint(&ep);
                custom_ep_for_tls = Some(ep);
            }
            if *virtual_host_style {
                b = b.enable_virtual_host_style();
            }

            let has_ak = access_key_id
                .as_deref()
                .map(str::trim)
                .is_some_and(|s| !s.is_empty());
            let has_sk = secret_access_key.as_ref().is_some_and(|s| !s.is_empty());

            if has_ak || has_sk {
                // Prevent ambient AWS_* environment variables from hijacking explicit profile credentials
                b = b.disable_config_load();
                if let Some(ak) = access_key_id.as_deref().map(str::trim).filter(|s| !s.is_empty())
                {
                    b = b.access_key_id(ak);
                }
                if let Some(sk) = secret_access_key.as_ref().filter(|s| !s.is_empty()) {
                    b = b.secret_access_key(sk.expose());
                }
            } else {
                b = b.disable_config_load().skip_signature();
            }

            let op = Operator::new(b).map_err(map_opendal_err)?;
            if let Some(ep) = custom_ep_for_tls {
                let (transporter, slot) = build_opendal_http_transporter(&ep, tls_policy, None)?;
                let ctx = op.base_context().clone().with_http_transport(transporter);
                Ok(BuiltOperator {
                    op: op.with_context(ctx),
                    is_object_store: true,
                    scheme_name: "s3",
                    tls_peer_slot: Some(slot),
                    webdav_client: None,
                    gdrive_quota: None,
                    #[cfg(windows)]
                    megacmd_quota: None,
                })
            } else {
                Ok(BuiltOperator {
                    op,
                    is_object_store: true,
                    scheme_name: "s3",
                    tls_peer_slot: None,
                    webdav_client: None,
                    gdrive_quota: None,
                    #[cfg(windows)]
                    megacmd_quota: None,
                })
            }
        }
        CloudProvider::GoogleDrive {
            access_token,
            refresh_token,
            client_id,
            client_secret,
            drive_id,
        } => {
            let mut b = opendal::services::Gdrive::default().root(root);
            let is_shared_drive = drive_id
                .as_deref()
                .map(str::trim)
                .is_some_and(|s| !s.is_empty());
            if let Some(did) = drive_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                b = b.drive_id(did);
            }

            // OpenDAL Gdrive requires `refresh_token` and `access_token` to be mutually exclusive.
            // Prefer long-lived `refresh_token` flow whenever present!
            if let Some(rt_tok) = refresh_token.as_ref().filter(|s| !s.is_empty()) {
                let cid = client_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or(BackendError::PermissionDenied)?;
                let csec = client_secret
                    .as_ref()
                    .filter(|s| !s.is_empty())
                    .ok_or(BackendError::PermissionDenied)?;
                b = b
                    .refresh_token(rt_tok.expose())
                    .client_id(cid)
                    .client_secret(csec.expose());
            } else if let Some(at) = access_token.as_ref().filter(|s| !s.is_empty()) {
                b = b.access_token(at.expose());
            } else {
                return Err(BackendError::PermissionDenied);
            }

            let op = Operator::new(b).map_err(map_opendal_err)?;
            // Skip personal `storageQuota` when mounting a Team/Shared Drive (`drive_id` set)
            let gdrive_quota = if is_shared_drive {
                None
            } else {
                GoogleDriveQuotaClient::new(
                    access_token.as_ref(),
                    refresh_token.as_ref(),
                    client_id.as_deref(),
                    client_secret.as_ref(),
                    tls_policy,
                    op_timeout,
                )
                .ok()
                .map(Arc::new)
            };
            Ok(BuiltOperator {
                op,
                is_object_store: false,
                scheme_name: "gdrive",
                tls_peer_slot: None,
                webdav_client: None,
                gdrive_quota,
                #[cfg(windows)]
                megacmd_quota: None,
            })
        }
    }
}

fn metadata_to_remote(md: &Metadata) -> RemoteMetadata {
    let is_dir = md.is_dir();
    let now = now_filetime();
    let mtime = md
        .last_modified()
        .and_then(|ts| SystemTime::try_from(ts.into_inner()).ok())
        .map(system_time_to_filetime)
        .unwrap_or(now);

    RemoteMetadata {
        kind: if is_dir {
            EntryKind::Directory
        } else {
            EntryKind::File
        },
        size: if is_dir { 0 } else { md.content_length() },
        read_only: false,
        creation_time: mtime,
        last_access_time: mtime,
        last_write_time: mtime,
        etag: md.etag().map(str::to_string),
    }
}

fn contains_http_status_code(lower_msg: &str, code: &str) -> bool {
    for prefix in ["status: ", "status=", "http ", "http/1.1 ", "http/1.0 ", "http/2 "] {
        let needle = format!("{prefix}{code}");
        let mut start = 0usize;
        while let Some(rel) = lower_msg[start..].find(&needle) {
            let after = start + rel + needle.len();
            let next_is_digit = lower_msg
                .as_bytes()
                .get(after)
                .is_some_and(u8::is_ascii_digit);
            if !next_is_digit {
                return true;
            }
            start = after;
        }
    }
    false
}

fn map_opendal_err(err: opendal::Error) -> BackendError {
    match err.kind() {
        ErrorKind::NotFound => BackendError::NotFound,
        ErrorKind::AlreadyExists => BackendError::AlreadyExists,
        ErrorKind::IsADirectory => BackendError::IsADirectory,
        ErrorKind::NotADirectory => BackendError::NotADirectory,
        ErrorKind::PermissionDenied => BackendError::PermissionDenied,
        ErrorKind::ConditionNotMatch => {
            BackendError::Conflict(format!("remote precondition mismatch: {err}"))
        }
        ErrorKind::Unsupported => BackendError::Unsupported,
        ErrorKind::ConfigInvalid => BackendError::Io(format!("cloud config invalid: {err}")),
        ErrorKind::RateLimited => BackendError::Timeout,
        _ => {
            let msg = err.to_string();
            let lower = msg.to_ascii_lowercase();
            if contains_http_status_code(&lower, "423") || lower.contains("423 locked") {
                BackendError::Locked { owner: None }
            } else if contains_http_status_code(&lower, "412")
                || lower.contains("412 precondition failed")
            {
                BackendError::Conflict(msg)
            } else if lower.contains("timeout") || lower.contains("timed out") {
                BackendError::Timeout
            } else {
                BackendError::Io(format!("cloud error ({}): {msg}", err.kind()))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use crate::chunk_cache::ChunkCacheConfig;
    use crate::staging::StagingConfig;
    use crate::vfs::{VeloVfs, VeloVfsConfig};

    #[test]
    fn cloud_backend_memory_operator_full_vfs_crud_and_range_reads() {
        ensure_cloud_runtime_initialized();
        let op = Operator::new(opendal::services::Memory::default()).unwrap();
        let backend = Arc::new(CloudBackend::from_operator(op, false).unwrap());
        assert_eq!(backend.write_strategy(), WriteStrategy::StageAndUpload);

        // Seed directory and 256 KiB payload directly through StagingManager/StorageBackend
        backend.create_dir("/Docs").unwrap();
        let tmp_file = std::env::temp_dir().join(format!(
            "velomount_cloud_mem_{}.bin",
            winfsp_dl::now_filetime()
        ));
        let payload: Vec<u8> = (0..(256 * 1024)).map(|i| (i % 251) as u8).collect();
        std::fs::write(&tmp_file, &payload).unwrap();

        let uploaded = backend
            .put_staged_file("/Docs/Data.bin", &tmp_file, payload.len() as u64)
            .unwrap();
        assert_eq!(uploaded.size, payload.len() as u64);
        assert!(!uploaded.is_dir());

        // Verify stat & list_dir
        assert!(backend.stat("/Docs").unwrap().is_dir());
        let entries = backend.list_dir("/Docs").unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "Data.bin");
        assert_eq!(entries[0].metadata.size, payload.len() as u64);

        // Verify exact range read + EOF beyond end
        let mut slice = vec![0u8; 4096];
        let n = backend.read_at("/Docs/Data.bin", 65_536, &mut slice).unwrap();
        assert_eq!(n, 4096);
        assert_eq!(&slice[..], &payload[65_536..65_536 + 4096]);
        let eof_n = backend
            .read_at("/Docs/Data.bin", payload.len() as u64 + 100, &mut slice)
            .unwrap();
        assert_eq!(eof_n, 0);

        // Verify rename + remove
        backend
            .rename("/Docs/Data.bin", "/Docs/Moved.bin", false)
            .unwrap();
        assert_eq!(backend.stat("/Docs/Data.bin"), Err(BackendError::NotFound));
        assert_eq!(backend.stat("/Docs/Moved.bin").unwrap().size, payload.len() as u64);

        backend.remove_file("/Docs/Moved.bin").unwrap();
        backend.remove_dir("/Docs").unwrap();
        assert!(backend.list_dir("/").unwrap().is_empty());

        let _ = std::fs::remove_file(&tmp_file);
    }

    // ─── Minimal Real HTTP/1.1 Mock WebDAV Server for End-to-End Verification ───

    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    enum MockDirMoveSlashPolicy {
        #[default]
        Any,
        /// Strict RFC 4918 / Nginx `ngx_http_dav_module`: collection MOVE must carry trailing `/`.
        RequireTrailingSlash,
        /// Custom Tomcat/Spring WebDAV servers: collection MOVE rejects trailing `/` with 400.
        RejectTrailingSlash,
    }

    #[derive(Default)]
    struct MockWebDavStore {
        files: BTreeMap<String, Vec<u8>>,
        dirs: std::collections::BTreeSet<String>,
        range_requests: usize,
        auth_failures: usize,
        /// Optional RFC 4331 `(quota_used_bytes, quota_available_bytes)` returned on root PROPFIND.
        rfc4331_quota: Option<(u64, u64)>,
        dir_move_slash_policy: MockDirMoveSlashPolicy,
        /// Simulates servers that reject `PROPFIND /dir` (without trailing `/`) with HTTP 400.
        reject_slashless_dir_propfind: bool,
        /// Simulates Tomcat/Spring Boot rejecting unencoded `[` `]` `^` `|` in request target/Destination.
        reject_unencoded_brackets: bool,
        /// Recorded `(raw_target, raw_destination, overwrite_header)` for `MOVE` requests.
        move_requests: Vec<(String, String, Option<String>)>,
    }

    fn decode_mock_dav_path(raw: &str) -> String {
        let decoded = percent_encoding::percent_decode_str(raw)
            .decode_utf8_lossy()
            .into_owned();
        if decoded.is_empty() {
            String::from("/")
        } else {
            decoded
        }
    }

    fn encode_mock_dav_href(path: &str) -> String {
        const HREF_ENC: &percent_encoding::AsciiSet = &percent_encoding::CONTROLS
            .add(b' ')
            .add(b'"')
            .add(b'#')
            .add(b'%')
            .add(b'<')
            .add(b'>')
            .add(b'?')
            .add(b'[')
            .add(b']')
            .add(b'^')
            .add(b'`')
            .add(b'{')
            .add(b'|')
            .add(b'}');
        let out = path
            .split('/')
            .map(|seg| percent_encoding::utf8_percent_encode(seg, HREF_ENC).to_string())
            .collect::<Vec<_>>()
            .join("/");
        if out.is_empty() {
            String::from("/")
        } else {
            out
        }
    }

    fn has_tomcat_forbidden_raw_chars(raw: &str) -> bool {
        raw.bytes()
            .any(|b| matches!(b, b'[' | b']' | b'^' | b'|'))
    }

    async fn spawn_mock_webdav_server(
        expected_auth_header: String,
    ) -> (String, Arc<Mutex<MockWebDavStore>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let store = Arc::new(Mutex::new(MockWebDavStore::default()));
        store.lock().unwrap().dirs.insert("/".to_string());

        let store_bg = store.clone();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let store_conn = store_bg.clone();
                let auth_req = expected_auth_header.clone();
                tokio::spawn(async move {
                    loop {
                        let Some((method, target, headers, body)) =
                            read_http_request(&mut sock).await
                        else {
                            break;
                        };

                        if headers.get("authorization").map(String::as_str)
                            != Some(auth_req.as_str())
                        {
                            store_conn.lock().unwrap().auth_failures += 1;
                            let _ = write_http_response(
                                &mut sock,
                                401,
                                "Unauthorized",
                                &[("WWW-Authenticate", "Basic realm=\"VeloMock\"")],
                                b"",
                            )
                            .await;
                            continue;
                        }

                        let req_path_raw = target.split('?').next().unwrap_or("/");
                        let reject_brackets = store_conn.lock().unwrap().reject_unencoded_brackets;
                        if reject_brackets
                            && (has_tomcat_forbidden_raw_chars(req_path_raw)
                                || headers
                                    .get("destination")
                                    .is_some_and(|d| has_tomcat_forbidden_raw_chars(d)))
                        {
                            let _ = write_http_response(
                                &mut sock,
                                400,
                                "Bad Request",
                                &[],
                                b"Invalid character found in the request target",
                            )
                            .await;
                            continue;
                        }
                        let clean_path_owned = decode_mock_dav_path(req_path_raw);
                        let clean_path = clean_path_owned.as_str();

                        match method.as_str() {
                            "OPTIONS" => {
                                let _ = write_http_response(
                                    &mut sock,
                                    200,
                                    "OK",
                                    &[
                                        ("DAV", "1, 2"),
                                        ("Allow", "OPTIONS, GET, HEAD, PUT, DELETE, PROPFIND, MKCOL, COPY, MOVE, LOCK, UNLOCK"),
                                    ],
                                    b"",
                                )
                                .await;
                            }
                            "PROPFIND" => {
                                let depth = headers
                                    .get("depth")
                                    .map(String::as_str)
                                    .unwrap_or("1");
                                let propfind_res = {
                                    let st = store_conn.lock().unwrap();
                                    let dir_candidate = ensure_trailing_slash(clean_path);
                                    if st.reject_slashless_dir_propfind
                                        && !req_path_raw.ends_with('/')
                                        && clean_path != "/"
                                        && st.dirs.contains(&dir_candidate)
                                    {
                                        Err(400u16)
                                    } else {
                                        Ok(build_webdav_propfind(&st, clean_path, depth))
                                    }
                                };
                                match propfind_res {
                                    Err(400) => {
                                        let _ = write_http_response(
                                            &mut sock,
                                            400,
                                            "Bad Request",
                                            &[],
                                            b"Collection PROPFIND requires trailing slash",
                                        )
                                        .await;
                                    }
                                    Ok(Some(xml)) => {
                                        let _ = write_http_response(
                                            &mut sock,
                                            207,
                                            "Multi-Status",
                                            &[("Content-Type", "application/xml; charset=utf-8")],
                                            xml.as_bytes(),
                                        )
                                        .await;
                                    }
                                    Ok(None) | Err(_) => {
                                        let _ = write_http_response(
                                            &mut sock,
                                            404,
                                            "Not Found",
                                            &[],
                                            b"",
                                        )
                                        .await;
                                    }
                                }
                            }
                            "MKCOL" => {
                                let dir = ensure_trailing_slash(clean_path);
                                store_conn.lock().unwrap().dirs.insert(dir);
                                let _ = write_http_response(&mut sock, 201, "Created", &[], b"")
                                    .await;
                            }
                            "PUT" => {
                                let key = clean_path.trim_end_matches('/').to_string();
                                store_conn.lock().unwrap().files.insert(key, body);
                                let _ = write_http_response(&mut sock, 201, "Created", &[], b"")
                                    .await;
                            }
                            "GET" => {
                                let key = clean_path.trim_end_matches('/');
                                let data_opt = store_conn.lock().unwrap().files.get(key).cloned();
                                match data_opt {
                                    Some(data) => {
                                        if let Some(range_hdr) = headers.get("range") {
                                            store_conn.lock().unwrap().range_requests += 1;
                                            if let Some((s, e)) =
                                                parse_byte_range(range_hdr, data.len())
                                            {
                                                let slice = &data[s..=e];
                                                let cr = format!(
                                                    "bytes {s}-{e}/{}",
                                                    data.len()
                                                );
                                                let _ = write_http_response(
                                                    &mut sock,
                                                    206,
                                                    "Partial Content",
                                                    &[("Content-Range", cr.as_str())],
                                                    slice,
                                                )
                                                .await;
                                            } else {
                                                let _ = write_http_response(
                                                    &mut sock,
                                                    416,
                                                    "Range Not Satisfiable",
                                                    &[],
                                                    b"",
                                                )
                                                .await;
                                            }
                                        } else {
                                            let _ = write_http_response(
                                                &mut sock,
                                                200,
                                                "OK",
                                                &[],
                                                &data,
                                            )
                                            .await;
                                        }
                                    }
                                    None => {
                                        let _ = write_http_response(
                                            &mut sock,
                                            404,
                                            "Not Found",
                                            &[],
                                            b"",
                                        )
                                        .await;
                                    }
                                }
                            }
                            "MOVE" => {
                                let dest_raw = headers
                                    .get("destination")
                                    .cloned()
                                    .unwrap_or_default();
                                let overwrite_hdr = headers.get("overwrite").cloned();
                                let allow_overwrite = !overwrite_hdr
                                    .as_deref()
                                    .is_some_and(|v| v.eq_ignore_ascii_case("F"));
                                let dest_path_raw = dest_raw
                                    .split("://")
                                    .nth(1)
                                    .and_then(|rest| rest.find('/').map(|i| &rest[i..]))
                                    .unwrap_or(dest_raw.as_str());
                                let dest_path_decoded = decode_mock_dav_path(dest_path_raw);
                                let src_k = clean_path.trim_end_matches('/').to_string();
                                let dst_k = dest_path_decoded.trim_end_matches('/').to_string();
                                let src_dir = ensure_trailing_slash(clean_path);
                                let dst_dir = ensure_trailing_slash(&dest_path_decoded);

                                let outcome: u16 = {
                                    let mut st = store_conn.lock().unwrap();
                                    st.move_requests.push((
                                        req_path_raw.to_string(),
                                        dest_raw.clone(),
                                        overwrite_hdr.clone(),
                                    ));
                                    if st.files.contains_key(&src_k) {
                                        let dst_exists = st.files.contains_key(&dst_k)
                                            || st.dirs.contains(&dst_dir);
                                        if dst_exists && !allow_overwrite {
                                            412
                                        } else {
                                            let v = st.files.remove(&src_k).unwrap();
                                            let overwritten = st.files.insert(dst_k, v).is_some();
                                            if overwritten { 204 } else { 201 }
                                        }
                                    } else if st.dirs.contains(&src_dir) {
                                        let slash_ok = match st.dir_move_slash_policy {
                                            MockDirMoveSlashPolicy::Any => true,
                                            MockDirMoveSlashPolicy::RequireTrailingSlash => {
                                                req_path_raw.ends_with('/')
                                                    && dest_path_raw.ends_with('/')
                                            }
                                            MockDirMoveSlashPolicy::RejectTrailingSlash => {
                                                !req_path_raw.ends_with('/')
                                                    && !dest_path_raw.ends_with('/')
                                            }
                                        };
                                        if !slash_ok {
                                            400
                                        } else if (st.dirs.contains(&dst_dir)
                                            || st.files.contains_key(&dst_k))
                                            && !allow_overwrite
                                        {
                                            412
                                        } else {
                                            let moved_dirs: Vec<String> = st
                                                .dirs
                                                .iter()
                                                .filter(|d| *d == &src_dir || d.starts_with(&src_dir))
                                                .cloned()
                                                .collect();
                                            for d in &moved_dirs {
                                                st.dirs.remove(d);
                                            }
                                            for d in moved_dirs {
                                                let suffix = d.strip_prefix(&src_dir).unwrap_or("");
                                                st.dirs.insert(format!("{dst_dir}{suffix}"));
                                            }
                                            let moved_files: Vec<(String, Vec<u8>)> = st
                                                .files
                                                .keys()
                                                .filter(|f| f.starts_with(&src_dir))
                                                .cloned()
                                                .collect::<Vec<_>>()
                                                .into_iter()
                                                .filter_map(|k| st.files.remove(&k).map(|v| (k, v)))
                                                .collect();
                                            for (k, v) in moved_files {
                                                let suffix = k.strip_prefix(&src_dir).unwrap_or("");
                                                st.files.insert(format!("{dst_dir}{suffix}"), v);
                                            }
                                            201
                                        }
                                    } else {
                                        404
                                    }
                                };
                                let reason = match outcome {
                                    201 => "Created",
                                    204 => "No Content",
                                    400 => "Bad Request",
                                    412 => "Precondition Failed",
                                    _ => "Not Found",
                                };
                                let _ = write_http_response(
                                    &mut sock,
                                    outcome,
                                    reason,
                                    &[],
                                    b"",
                                )
                                .await;
                            }
                            "DELETE" => {
                                {
                                    let mut st = store_conn.lock().unwrap();
                                    let k_file = clean_path.trim_end_matches('/');
                                    let k_dir = ensure_trailing_slash(clean_path);
                                    st.files.remove(k_file);
                                    st.dirs.remove(&k_dir);
                                }
                                let _ = write_http_response(
                                    &mut sock,
                                    204,
                                    "No Content",
                                    &[],
                                    b"",
                                )
                                .await;
                            }
                            _ => {
                                let _ = write_http_response(
                                    &mut sock,
                                    405,
                                    "Method Not Allowed",
                                    &[],
                                    b"",
                                )
                                .await;
                            }
                        }
                    }
                });
            }
        });

        (format!("http://127.0.0.1:{}", addr.port()), store)
    }

    fn ensure_trailing_slash(p: &str) -> String {
        if p == "/" {
            String::from("/")
        } else {
            format!("{}/", p.trim_end_matches('/'))
        }
    }

    fn build_webdav_propfind(
        st: &MockWebDavStore,
        clean_path: &str,
        depth: &str,
    ) -> Option<String> {
        let dir_key = ensure_trailing_slash(clean_path);
        let file_key = clean_path.trim_end_matches('/');

        let mut items = String::new();
        if let Some(bytes) = st.files.get(file_key) {
            let href = encode_mock_dav_href(file_key);
            items.push_str(&format!(
                "<D:response><D:href>{href}</D:href><D:propstat><D:prop>\
                 <D:getcontentlength>{}</D:getcontentlength>\
                 <D:getlastmodified>Thu, 24 Dec 2026 00:00:00 GMT</D:getlastmodified>\
                 </D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>",
                bytes.len()
            ));
        } else if st.dirs.contains(&dir_key) {
            let quota_xml = if dir_key == "/" {
                if let Some((used, avail)) = st.rfc4331_quota {
                    format!(
                        "<D:quota-used-bytes>{used}</D:quota-used-bytes>\
                         <D:quota-available-bytes>{avail}</D:quota-available-bytes>"
                    )
                } else {
                    String::new()
                }
            } else {
                String::new()
            };
            let dir_href = encode_mock_dav_href(&dir_key);
            items.push_str(&format!(
                "<D:response><D:href>{dir_href}</D:href><D:propstat><D:prop>\
                 <D:resourcetype><D:collection/></D:resourcetype>{quota_xml}\
                 </D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>"
            ));
            if depth != "0" {
                for d in &st.dirs {
                    if d == &dir_key {
                        continue;
                    }
                    if let Some(rem) = d.strip_prefix(&dir_key) {
                        let trimmed = rem.trim_end_matches('/');
                        if !trimmed.is_empty() && !trimmed.contains('/') {
                            let child_href = encode_mock_dav_href(d);
                            items.push_str(&format!(
                                "<D:response><D:href>{child_href}</D:href><D:propstat><D:prop>\
                                 <D:resourcetype><D:collection/></D:resourcetype>\
                                 </D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>"
                            ));
                        }
                    }
                }
                for (f, data) in &st.files {
                    if let Some(rem) = f.strip_prefix(&dir_key) {
                        if !rem.is_empty() && !rem.contains('/') {
                            let file_href = encode_mock_dav_href(f);
                            items.push_str(&format!(
                                "<D:response><D:href>{file_href}</D:href><D:propstat><D:prop>\
                                 <D:getcontentlength>{}</D:getcontentlength>\
                                 <D:getlastmodified>Thu, 24 Dec 2026 00:00:00 GMT</D:getlastmodified>\
                                 </D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>",
                                data.len()
                            ));
                        }
                    }
                }
            }
        } else {
            return None;
        }

        Some(format!(
            "<?xml version=\"1.0\" encoding=\"utf-8\"?><D:multistatus xmlns:D=\"DAV:\">{items}</D:multistatus>"
        ))
    }

    fn parse_byte_range(hdr: &str, total: usize) -> Option<(usize, usize)> {
        let spec = hdr.strip_prefix("bytes=")?;
        let (s_str, e_str) = spec.split_once('-')?;
        let start: usize = s_str.parse().ok()?;
        if start >= total {
            return None;
        }
        let end = if e_str.is_empty() {
            total - 1
        } else {
            e_str.parse::<usize>().ok()?.min(total - 1)
        };
        if start > end {
            return None;
        }
        Some((start, end))
    }

    async fn read_http_request(
        sock: &mut tokio::net::TcpStream,
    ) -> Option<(String, String, HashMap<String, String>, Vec<u8>)> {
        let mut raw = Vec::new();
        let mut buf = [0u8; 4096];
        let header_end;
        loop {
            let n = sock.read(&mut buf).await.ok()?;
            if n == 0 {
                return None;
            }
            raw.extend_from_slice(&buf[..n]);
            if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                header_end = pos + 4;
                break;
            }
        }

        let header_text = String::from_utf8_lossy(&raw[..header_end - 4]);
        let mut lines = header_text.lines();
        let req_line = lines.next()?;
        let mut parts = req_line.split_whitespace();
        let method = parts.next()?.to_string();
        let target = parts.next()?.to_string();

        let mut headers = HashMap::new();
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
            }
        }

        let content_len: usize = headers
            .get("content-length")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        let mut body = raw[header_end..].to_vec();
        while body.len() < content_len {
            let n = sock.read(&mut buf).await.ok()?;
            if n == 0 {
                break;
            }
            body.extend_from_slice(&buf[..n]);
        }
        body.truncate(content_len);
        Some((method, target, headers, body))
    }

    async fn write_http_response(
        sock: &mut tokio::net::TcpStream,
        status: u16,
        reason: &str,
        extra_headers: &[(&str, &str)],
        body: &[u8],
    ) -> std::io::Result<()> {
        let mut resp = format!(
            "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: keep-alive\r\n",
            body.len()
        );
        for (k, v) in extra_headers {
            resp.push_str(&format!("{k}: {v}\r\n"));
        }
        resp.push_str("\r\n");
        sock.write_all(resp.as_bytes()).await?;
        if !body.is_empty() {
            sock.write_all(body).await?;
        }
        sock.flush().await
    }

    #[test]
    fn webdav_end_to_end_http_range_reads_and_staged_uploads() {
        let server_rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();

        // Basic auth for alice:secret123 => "Basic YWxpY2U6c2VjcmV0MTIz"
        let (endpoint, store) = server_rt.block_on(spawn_mock_webdav_server(
            "Basic YWxpY2U6c2VjcmV0MTIz".to_string(),
        ));

        // Seed a 128 KiB file + malicious filename on the mock WebDAV server
        let big_payload: Vec<u8> = (0..(128 * 1024)).map(|i| ((i * 7) % 253) as u8).collect();
        {
            let mut st = store.lock().unwrap();
            st.dirs.insert("/Projects/".to_string());
            st.files
                .insert("/Projects/video.bin".to_string(), big_payload.clone());
            st.files
                .insert("/Projects/CON.txt".to_string(), b"blocked-device".to_vec());
        }

        // Verify wrong password fails fast on connect()
        let bad_cfg = CloudConfig::new(CloudProvider::WebDav {
            endpoint: endpoint.clone(),
            username: Some("alice".into()),
            password: Some(SecretString::new("wrong")),
            token: None,
            disable_depth_infinity: true,
        });
        assert!(matches!(
            CloudBackend::connect(bad_cfg),
            Err(BackendError::PermissionDenied)
        ));

        // Connect with valid credentials and run full VeloVfs + ChunkCache + StagingManager
        let cfg = CloudConfig::new(CloudProvider::WebDav {
            endpoint,
            username: Some("alice".into()),
            password: Some(SecretString::new("secret123")),
            token: None,
            disable_depth_infinity: true,
        });
        let backend = Arc::new(CloudBackend::connect(cfg).unwrap());
        assert_eq!(backend.scheme(), "webdav");

        // Directory listing filters malicious `CON.txt`!
        let children = backend.list_dir("/Projects").unwrap();
        assert_eq!(children.len(), 1);
        assert_eq!(children[0].name, "video.bin");

        // Mount through VeloVfs (exercises ChunkCache Range reads + StagingManager background upload)
        let vfs = VeloVfs::new(
            backend.clone(),
            VeloVfsConfig {
                chunk_cache: ChunkCacheConfig {
                    chunk_size: 32 * 1024,
                    max_cache_bytes: 256 * 1024,
                    read_ahead_chunks: 1,
                    ..ChunkCacheConfig::default()
                },
                staging: StagingConfig::default(),
                ..VeloVfsConfig::default()
            },
        )
        .unwrap();

        // Range read middle chunk via VeloVfs / ChunkCache
        let mut buf = vec![0u8; 8192];
        let n = backend
            .read_at("/Projects/video.bin", 40_000, &mut buf)
            .unwrap();
        assert_eq!(n, 8192);
        assert_eq!(&buf[..], &big_payload[40_000..40_000 + 8192]);
        assert!(
            store.lock().unwrap().range_requests >= 1,
            "WebDAV read must issue HTTP Range requests"
        );

        // Staged file upload via put_staged_file + MOVE rename + DELETE
        let stage_tmp = std::env::temp_dir().join(format!(
            "velomount_dav_stage_{}.txt",
            winfsp_dl::now_filetime()
        ));
        std::fs::write(&stage_tmp, b"Uploaded via VeloMount WebDAV!").unwrap();
        backend
            .put_staged_file("/Projects/note.txt", &stage_tmp, 30)
            .unwrap();
        assert_eq!(
            store.lock().unwrap().files.get("/Projects/note.txt").unwrap(),
            b"Uploaded via VeloMount WebDAV!"
        );

        backend
            .rename("/Projects/note.txt", "/Projects/renamed.txt", false)
            .unwrap();
        assert!(store
            .lock()
            .unwrap()
            .files
            .contains_key("/Projects/renamed.txt"));
        backend.remove_file("/Projects/renamed.txt").unwrap();
        assert!(!store
            .lock()
            .unwrap()
            .files
            .contains_key("/Projects/renamed.txt"));

        assert!(vfs.flush_pending_uploads(Duration::from_secs(3)));
        let _ = std::fs::remove_file(&stage_tmp);
    }

    #[test]
    fn cloud_config_validation_for_s3_gdrive_onedrive() {
        ensure_cloud_runtime_initialized();

        // S3 builds cleanly with explicit credentials & R2/MinIO endpoint
        let s3_built = build_operator(
            &CloudProvider::S3 {
                endpoint: Some("http://127.0.0.1:9000".into()),
                bucket: "media-bucket".into(),
                region: "auto".into(),
                access_key_id: Some("AKIAEXAMPLE".into()),
                secret_access_key: Some(SecretString::new("SECRETEXAMPLE")),
                virtual_host_style: false,
            },
            "/archive",
            &TlsCertPolicy::SystemRoots,
            Duration::from_secs(30),
            Duration::from_secs(60),
        )
        .unwrap();
        assert!(s3_built.is_object_store);
        assert_eq!(s3_built.scheme_name, "s3");
        assert_eq!(s3_built.op.info().name(), "media-bucket");
        assert!(s3_built.gdrive_quota.is_none());
        #[cfg(windows)]
        assert!(s3_built.megacmd_quota.is_none());

        // Google Drive builds cleanly with either access_token or refresh_token (never failing mutual-exclusion)
        let gd_built = build_operator(
            &CloudProvider::GoogleDrive {
                access_token: Some(SecretString::new("ya29.dummy")),
                refresh_token: Some(SecretString::new("1//refresh-wins")),
                client_id: Some("client-123".into()),
                client_secret: Some(SecretString::new("secret-456")),
                drive_id: None,
            },
            "/",
            &TlsCertPolicy::SystemRoots,
            Duration::from_secs(30),
            Duration::from_secs(60),
        )
        .unwrap();
        assert_eq!(gd_built.scheme_name, "gdrive");
        assert!(gd_built.gdrive_quota.is_some());
        #[cfg(windows)]
        assert!(gd_built.megacmd_quota.is_none());

        // Non-loopback WebDAV MUST NOT enable MEGAcmd quota client; loopback WebDAV enables it
        let remote_dav = build_operator(
            &CloudProvider::WebDav {
                endpoint: "https://dav.example.com/remote.php/dav".into(),
                username: None,
                password: None,
                token: None,
                disable_depth_infinity: true,
            },
            "/",
            &TlsCertPolicy::SystemRoots,
            Duration::from_secs(30),
            Duration::from_secs(60),
        )
        .unwrap();
        #[cfg(windows)]
        assert!(remote_dav.megacmd_quota.is_none());

        let local_dav = build_operator(
            &CloudProvider::WebDav {
                endpoint: "http://127.0.0.1:4443/AbCdEf12/Cloud%20Drive".into(),
                username: None,
                password: None,
                token: None,
                disable_depth_infinity: true,
            },
            "/",
            &TlsCertPolicy::SystemRoots,
            Duration::from_secs(30),
            Duration::from_secs(60),
        )
        .unwrap();
        #[cfg(windows)]
        if std::env::var("USERNAME").is_ok_and(|u| !u.is_empty()) {
            assert!(local_dav.megacmd_quota.is_some());
        }

        // Empty bucket rejected for S3
        assert!(matches!(
            build_operator(
                &CloudProvider::S3 {
                    endpoint: None,
                    bucket: "".into(),
                    region: "us-east-1".into(),
                    access_key_id: None,
                    secret_access_key: None,
                    virtual_host_style: false,
                },
                "/",
                &TlsCertPolicy::SystemRoots,
                Duration::from_secs(30),
                Duration::from_secs(60),
            ),
            Err(BackendError::InvalidPath)
        ));
    }

    // ─── Minimal Real HTTP/1.1 Mock S3 Server (SigV4 + Range + CopyObject) ───

    #[derive(Default)]
    struct MockS3Store {
        objects: BTreeMap<String, Vec<u8>>,
        sigv4_headers_seen: usize,
        range_reads: usize,
        copy_ops: usize,
    }

    async fn spawn_mock_s3_server(bucket: String) -> (String, Arc<Mutex<MockS3Store>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let store = Arc::new(Mutex::new(MockS3Store::default()));
        let store_bg = store.clone();
        let bucket_prefix = format!("/{bucket}");

        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let store_conn = store_bg.clone();
                let bprefix = bucket_prefix.clone();
                let bname = bucket.clone();
                tokio::spawn(async move {
                    loop {
                        let Some((method, target, headers, body)) =
                            read_http_request(&mut sock).await
                        else {
                            break;
                        };
                        if headers
                            .get("authorization")
                            .is_some_and(|a| a.starts_with("AWS4-HMAC-SHA256 "))
                        {
                            store_conn.lock().unwrap().sigv4_headers_seen += 1;
                        }

                        let (raw_path, query) = target
                            .split_once('?')
                            .unwrap_or((target.as_str(), ""));
                        let obj_key = raw_path
                            .strip_prefix(&bprefix)
                            .unwrap_or(raw_path)
                            .trim_start_matches('/')
                            .to_string();

                        match method.as_str() {
                            "GET" if query.contains("list-type=2") => {
                                let prefix = query_param(query, "prefix").unwrap_or_default();
                                let delimiter = query_param(query, "delimiter");
                                let xml = {
                                    let st = store_conn.lock().unwrap();
                                    build_s3_list_v2(&bname, &st, &prefix, delimiter.as_deref())
                                };
                                let _ = write_http_response(
                                    &mut sock,
                                    200,
                                    "OK",
                                    &[("Content-Type", "application/xml")],
                                    xml.as_bytes(),
                                )
                                .await;
                            }
                            "HEAD" => {
                                let len_opt = store_conn
                                    .lock()
                                    .unwrap()
                                    .objects
                                    .get(&obj_key)
                                    .map(|v| v.len());
                                match len_opt {
                                    Some(len) => {
                                        let cl = len.to_string();
                                        let resp = format!(
                                            "HTTP/1.1 200 OK\r\nContent-Length: {cl}\r\nETag: \"mock-etag\"\r\nLast-Modified: Thu, 24 Dec 2026 00:00:00 GMT\r\nConnection: keep-alive\r\n\r\n"
                                        );
                                        let _ = sock.write_all(resp.as_bytes()).await;
                                        let _ = sock.flush().await;
                                    }
                                    None => {
                                        let _ = write_http_response(
                                            &mut sock,
                                            404,
                                            "Not Found",
                                            &[],
                                            b"",
                                        )
                                        .await;
                                    }
                                }
                            }
                            "GET" => {
                                let data_opt =
                                    store_conn.lock().unwrap().objects.get(&obj_key).cloned();
                                match data_opt {
                                    Some(data) => {
                                        if let Some(range_hdr) = headers.get("range") {
                                            store_conn.lock().unwrap().range_reads += 1;
                                            if let Some((s, e)) =
                                                parse_byte_range(range_hdr, data.len())
                                            {
                                                let cr = format!("bytes {s}-{e}/{}", data.len());
                                                let _ = write_http_response(
                                                    &mut sock,
                                                    206,
                                                    "Partial Content",
                                                    &[
                                                        ("Content-Range", cr.as_str()),
                                                        ("ETag", "\"mock-etag\""),
                                                    ],
                                                    &data[s..=e],
                                                )
                                                .await;
                                            } else {
                                                let _ = write_http_response(
                                                    &mut sock,
                                                    416,
                                                    "Range Not Satisfiable",
                                                    &[],
                                                    b"",
                                                )
                                                .await;
                                            }
                                        } else {
                                            let _ = write_http_response(
                                                &mut sock,
                                                200,
                                                "OK",
                                                &[("ETag", "\"mock-etag\"")],
                                                &data,
                                            )
                                            .await;
                                        }
                                    }
                                    None => {
                                        let _ = write_http_response(
                                            &mut sock,
                                            404,
                                            "Not Found",
                                            &[],
                                            b"",
                                        )
                                        .await;
                                    }
                                }
                            }
                            "PUT" => {
                                if let Some(copy_src) = headers.get("x-amz-copy-source") {
                                    let src_trimmed = copy_src
                                        .trim_start_matches('/')
                                        .strip_prefix(&format!("{bname}/"))
                                        .unwrap_or(copy_src.trim_start_matches('/'))
                                        .to_string();
                                    let copied = {
                                        let mut st = store_conn.lock().unwrap();
                                        if let Some(bytes) = st.objects.get(&src_trimmed).cloned() {
                                            st.objects.insert(obj_key.clone(), bytes);
                                            st.copy_ops += 1;
                                            true
                                        } else {
                                            false
                                        }
                                    };
                                    if copied {
                                        let xml = "<CopyObjectResult><ETag>\"mock-etag\"</ETag><LastModified>2026-12-24T00:00:00.000Z</LastModified></CopyObjectResult>";
                                        let _ = write_http_response(
                                            &mut sock,
                                            200,
                                            "OK",
                                            &[("Content-Type", "application/xml")],
                                            xml.as_bytes(),
                                        )
                                        .await;
                                    } else {
                                        let _ = write_http_response(
                                            &mut sock,
                                            404,
                                            "Not Found",
                                            &[],
                                            b"",
                                        )
                                        .await;
                                    }
                                } else {
                                    store_conn
                                        .lock()
                                        .unwrap()
                                        .objects
                                        .insert(obj_key.clone(), body);
                                    let _ = write_http_response(
                                        &mut sock,
                                        200,
                                        "OK",
                                        &[("ETag", "\"mock-etag\"")],
                                        b"",
                                    )
                                    .await;
                                }
                            }
                            "DELETE" => {
                                store_conn.lock().unwrap().objects.remove(&obj_key);
                                let _ = write_http_response(
                                    &mut sock,
                                    204,
                                    "No Content",
                                    &[],
                                    b"",
                                )
                                .await;
                            }
                            _ => {
                                let _ = write_http_response(
                                    &mut sock,
                                    405,
                                    "Method Not Allowed",
                                    &[],
                                    b"",
                                )
                                .await;
                            }
                        }
                    }
                });
            }
        });

        (format!("http://127.0.0.1:{}", addr.port()), store)
    }

    fn query_param(query: &str, key: &str) -> Option<String> {
        for pair in query.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                if k == key {
                    return Some(v.replace("%2F", "/").replace("%2f", "/"));
                }
            }
        }
        None
    }

    fn build_s3_list_v2(
        bucket: &str,
        st: &MockS3Store,
        prefix: &str,
        delimiter: Option<&str>,
    ) -> String {
        let mut contents = String::new();
        let mut common_prefixes = std::collections::BTreeSet::new();

        for (k, data) in &st.objects {
            if !k.starts_with(prefix) {
                continue;
            }
            let rest = &k[prefix.len()..];
            if let Some(delim) = delimiter {
                if let Some(pos) = rest.find(delim) {
                    let cp = format!("{}{}{delim}", prefix, &rest[..pos]);
                    if cp != prefix {
                        common_prefixes.insert(cp);
                    }
                    continue;
                }
            }
            contents.push_str(&format!(
                "<Contents><Key>{k}</Key><LastModified>2026-12-24T00:00:00.000Z</LastModified>\
                 <ETag>\"mock-etag\"</ETag><Size>{}</Size></Contents>",
                data.len()
            ));
        }
        let mut cp_xml = String::new();
        for cp in common_prefixes {
            cp_xml.push_str(&format!("<CommonPrefixes><Prefix>{cp}</Prefix></CommonPrefixes>"));
        }
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
             <ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">\
             <Name>{bucket}</Name><Prefix>{prefix}</Prefix><IsTruncated>false</IsTruncated>\
             {contents}{cp_xml}</ListBucketResult>"
        )
    }

    #[test]
    fn s3_end_to_end_sigv4_virtual_folders_range_reads_and_copy_rename() {
        let server_rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();

        let (endpoint, store) = server_rt.block_on(spawn_mock_s3_server("velo-bucket".into()));
        let sample: Vec<u8> = (0..(96 * 1024)).map(|i| ((i * 13) % 251) as u8).collect();
        // Insert an object under a virtual folder (`media/clip.bin`) with NO explicit `media/` marker!
        store
            .lock()
            .unwrap()
            .objects
            .insert("media/clip.bin".into(), sample.clone());

        let cfg = CloudConfig::new(CloudProvider::S3 {
            endpoint: Some(endpoint),
            bucket: "velo-bucket".into(),
            region: "us-east-1".into(),
            access_key_id: Some("AKIAVELOTEST".into()),
            secret_access_key: Some(SecretString::new("VELO_SUPER_SECRET_KEY")),
            virtual_host_style: false,
        });
        let backend = CloudBackend::connect(cfg).unwrap();
        assert_eq!(backend.scheme(), "s3");

        // Virtual folder stat succeeds even with zero-byte marker absent!
        assert!(backend.stat("/media").unwrap().is_dir());
        let root_items = backend.list_dir("/").unwrap();
        assert_eq!(root_items.len(), 1);
        assert_eq!(root_items[0].name, "media");
        assert!(root_items[0].metadata.is_dir());

        // Range read middle chunk + verify SigV4 header & Range header sent
        let mut out = vec![0u8; 4096];
        let n = backend.read_at("/media/clip.bin", 32_768, &mut out).unwrap();
        assert_eq!(n, 4096);
        assert_eq!(&out[..], &sample[32_768..32_768 + 4096]);
        assert!(store.lock().unwrap().sigv4_headers_seen > 0);
        assert!(store.lock().unwrap().range_reads >= 1);

        // Server-side CopyObject + DeleteObject rename
        backend
            .rename("/media/clip.bin", "/media/clip_renamed.bin", false)
            .unwrap();
        assert!(store.lock().unwrap().copy_ops >= 1);
        assert!(!store.lock().unwrap().objects.contains_key("media/clip.bin"));
        assert!(store
            .lock()
            .unwrap()
            .objects
            .contains_key("media/clip_renamed.bin"));

        // Staged upload & remove
        let tmp = std::env::temp_dir().join(format!(
            "velomount_s3_stage_{}.txt",
            winfsp_dl::now_filetime()
        ));
        std::fs::write(&tmp, b"S3 staged payload").unwrap();
        backend.put_staged_file("/media/doc.txt", &tmp, 17).unwrap();
        assert_eq!(
            store.lock().unwrap().objects.get("media/doc.txt").unwrap(),
            b"S3 staged payload"
        );
        backend.remove_file("/media/doc.txt").unwrap();
        let _ = std::fs::remove_file(&tmp);
    }

    #[test]
    fn cloud_remove_dir_refuses_to_delete_folder_with_hidden_windows_unsafe_child() {
        // Memory OpenDAL operator simulates WebDAV/Google Drive listing raw keys before Windows filtering.
        let op = Operator::new(opendal::services::Memory::default()).unwrap();
        let backend = CloudBackend::from_operator(op.clone(), false).unwrap();

        backend.rt.block_on(async {
            op.create_dir("mac_share/").await.unwrap();
            // Colon in filename is hidden by `check_remote_entry_name` on Windows!
            op.write("mac_share/meeting 10:30.txt", b"important notes".to_vec())
                .await
                .unwrap();
        });

        // Filtered `list_dir` sees 0 Windows-safe entries...
        assert!(backend.list_dir("/mac_share").unwrap().is_empty());
        // ...but raw empty-dir check & `remove_dir` MUST block deletion to prevent data loss!
        assert!(!backend.is_dir_empty_for_delete("/mac_share").unwrap());
        assert_eq!(
            backend.remove_dir("/mac_share"),
            Err(BackendError::DirectoryNotEmpty)
        );
        // Verify the hidden file was NOT deleted!
        let still_there = backend
            .rt
            .block_on(op.read("mac_share/meeting 10:30.txt"))
            .unwrap()
            .to_bytes();
        assert_eq!(&still_there[..], b"important notes");
    }

    #[test]
    fn google_drive_storage_quota_parsing_and_refresh_token_flow() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        // 1. Standard Google One 2 TiB JSON (string integers)
        let two_tib: u64 = 2 * 1024 * 1024 * 1024 * 1024;
        let used_500g: u64 = 500 * 1024 * 1024 * 1024;
        let body = format!(
            r#"{{"storageQuota":{{"limit":"{two_tib}","usage":"{used_500g}","usageInDrive":"{used_500g}"}}}}"#
        );
        let sp = parse_google_storage_quota_json(&body);
        assert_eq!(sp.total_bytes, two_tib);
        assert_eq!(sp.free_bytes, two_tib - used_500g);

        // 2. Google Workspace Unlimited (no `limit` field) -> default 1 PiB sentinel
        let unlim = parse_google_storage_quota_json(r#"{"storageQuota":{"usage":"999999"}}"#);
        assert_eq!(unlim, BackendSpace::default());

        // 3. End-to-end mock HTTP refresh_token -> bearer -> about?fields=storageQuota
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();

        rt.block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();

            let srv = tokio::spawn(async move {
                for _ in 0..2 {
                    let Ok((mut sock, _)) = listener.accept().await else {
                        break;
                    };
                    let mut buf = vec![0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]).to_string();
                    if req.starts_with("POST /token ") {
                        let resp_body = r#"{"access_token":"fresh-gd-tok","expires_in":3600}"#;
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            resp_body.len(),
                            resp_body
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                    } else if req.starts_with("GET /about") && req.contains("Bearer fresh-gd-tok") {
                        let resp_body = r#"{"storageQuota":{"limit":"107374182400","usage":"21474836480"}}"#;
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            resp_body.len(),
                            resp_body
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                        break;
                    }
                }
            });

            let refresh = SecretString::new("rt-123");
            let secret = SecretString::new("cs-456");
            let mut gq = GoogleDriveQuotaClient::new(
                None,
                Some(&refresh),
                Some("cid-789"),
                Some(&secret),
                &TlsCertPolicy::SystemRoots,
                Duration::from_secs(5),
            )
            .unwrap();
            gq.token_endpoint = format!("http://{addr}/token");
            gq.about_url = format!("http://{addr}/about?fields=storageQuota");

            let sp = gq.query_space().await.unwrap();
            let _ = srv.await;
            assert_eq!(sp.total_bytes, 100 * 1024 * 1024 * 1024);
            assert_eq!(sp.free_bytes, 80 * 1024 * 1024 * 1024);
        });
    }

    #[cfg(windows)]
    #[test]
    fn webdav_rfc4331_quota_takes_strict_precedence_over_megacmd_pipe() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use crate::cloud::megacmd_quota::test_helpers::{
            encode_mock_pipe_response, spawn_mock_megacmd_pipe_server, unique_test_pipe_name,
            MockPipeAction,
        };
        use crate::cloud::megacmd_quota::MegaCmdQuotaClient;

        let server_rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();

        let (endpoint, store) = server_rt.block_on(spawn_mock_webdav_server(
            "Basic YWxpY2U6c2VjcmV0MTIz".to_string(),
        ));
        let rfc_used = 100u64 * 1024 * 1024 * 1024;
        let rfc_avail = 400u64 * 1024 * 1024 * 1024;
        store.lock().unwrap().rfc4331_quota = Some((rfc_used, rfc_avail));

        let pipe_name = unique_test_pipe_name("rfc4331_wins");
        let pipe_connects = Arc::new(AtomicUsize::new(0));
        let connects_bg = Arc::clone(&pipe_connects);
        let ep_for_pipe = endpoint.clone();
        let pipe_srv =
            spawn_mock_megacmd_pipe_server(server_rt.handle(), pipe_name.clone(), move |cmd| {
                connects_bg.fetch_add(1, Ordering::SeqCst);
                match cmd.as_str() {
                    "webdav" => {
                        let out = format!("WEBDAV SERVED LOCATIONS:\n/: {ep_for_pipe}\n");
                        MockPipeAction::RespondRaw(encode_mock_pipe_response(
                            &[out.as_bytes()],
                            &[],
                            0,
                            b"\0",
                        ))
                    }
                    "df" => MockPipeAction::RespondRaw(encode_mock_pipe_response(
                        &[b"USED STORAGE: 10737418240 20.00% of 53687091200\n"],
                        &[],
                        0,
                        b"\0",
                    )),
                    _ => MockPipeAction::RespondRaw(encode_mock_pipe_response(&[], &[], -51, b"\0")),
                }
            });

        let cfg = CloudConfig::new(CloudProvider::WebDav {
            endpoint: endpoint.clone(),
            username: Some("alice".into()),
            password: Some(SecretString::new("secret123")),
            token: None,
            disable_depth_infinity: true,
        });
        let mut backend = CloudBackend::connect(cfg).unwrap();
        let test_mq = MegaCmdQuotaClient::with_test_config(
            pipe_name.clone(),
            &endpoint,
            Duration::from_secs(180),
            Duration::from_secs(45),
            Duration::from_secs(2),
            Duration::from_secs(2),
        );
        backend.set_megacmd_quota_for_test(Some(test_mq));

        let report = backend.volume_space_report().unwrap();
        assert_eq!(report.summary.total_bytes, rfc_used + rfc_avail);
        assert_eq!(report.summary.free_bytes, rfc_avail);
        assert_eq!(report.volumes.len(), 1);
        assert_eq!(
            pipe_connects.load(Ordering::SeqCst),
            0,
            "MEGAcmd named pipe MUST NOT be contacted when RFC 4331 WebDAV quota succeeds"
        );

        pipe_srv.abort();
    }

    #[cfg(windows)]
    #[test]
    fn webdav_without_rfc4331_falls_back_to_megacmd_pipe_and_invalidate_refreshes() {
        use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
        use crate::cloud::megacmd_quota::test_helpers::{
            encode_mock_pipe_response, spawn_mock_megacmd_pipe_server, unique_test_pipe_name,
            MockPipeAction,
        };
        use crate::cloud::megacmd_quota::MegaCmdQuotaClient;

        let server_rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();

        let (endpoint, _store) = server_rt.block_on(spawn_mock_webdav_server(
            "Basic YWxpY2U6c2VjcmV0MTIz".to_string(),
        ));

        let pipe_name = unique_test_pipe_name("fallback_refresh");
        let mega_total = 50u64 * 1024 * 1024 * 1024;
        let used_v1 = 10u64 * 1024 * 1024 * 1024;
        let used_v2 = 22u64 * 1024 * 1024 * 1024;
        let current_used = Arc::new(AtomicU64::new(used_v1));
        let df_calls = Arc::new(AtomicUsize::new(0));

        let used_bg = Arc::clone(&current_used);
        let calls_bg = Arc::clone(&df_calls);
        let ep_for_pipe = endpoint.clone();
        let pipe_srv =
            spawn_mock_megacmd_pipe_server(server_rt.handle(), pipe_name.clone(), move |cmd| {
                match cmd.as_str() {
                    "webdav" => {
                        let out = format!("WEBDAV SERVED LOCATIONS:\n/: {ep_for_pipe}/\n");
                        MockPipeAction::RespondRaw(encode_mock_pipe_response(
                            &[out.as_bytes()],
                            &[],
                            0,
                            b"\0",
                        ))
                    }
                    "df" => {
                        calls_bg.fetch_add(1, Ordering::SeqCst);
                        let u = used_bg.load(Ordering::SeqCst);
                        let out = format!("USED STORAGE: {u} 20.00% of {mega_total}\n");
                        MockPipeAction::RespondRaw(encode_mock_pipe_response(
                            &[out.as_bytes()],
                            &[],
                            0,
                            b"\0",
                        ))
                    }
                    _ => MockPipeAction::RespondRaw(encode_mock_pipe_response(&[], &[], -51, b"\0")),
                }
            });

        let cfg = CloudConfig::new(CloudProvider::WebDav {
            endpoint: endpoint.clone(),
            username: Some("alice".into()),
            password: Some(SecretString::new("secret123")),
            token: None,
            disable_depth_infinity: true,
        });
        let mut backend = CloudBackend::connect(cfg).unwrap();
        let test_mq = MegaCmdQuotaClient::with_test_config(
            pipe_name.clone(),
            &endpoint,
            Duration::from_secs(180),
            Duration::from_secs(45),
            Duration::from_secs(2),
            Duration::from_secs(2),
        );
        backend.set_megacmd_quota_for_test(Some(test_mq));

        // Initial query falls back to MEGAcmd pipe and returns V1 capacity
        let rep1 = backend.volume_space_report().unwrap();
        assert_eq!(rep1.summary.total_bytes, mega_total);
        assert_eq!(rep1.summary.free_bytes, mega_total - used_v1);
        assert_eq!(rep1.volumes.len(), 1);
        assert_eq!(rep1.volumes[0].paths, vec!["/"]);
        assert_eq!(df_calls.load(Ordering::SeqCst), 1);

        // Update mock quota to V2; cached call still returns V1 with 0 extra pipe calls
        current_used.store(used_v2, Ordering::SeqCst);
        let rep_cached = backend.volume_space_report().unwrap();
        assert_eq!(rep_cached.summary.free_bytes, mega_total - used_v1);
        assert_eq!(df_calls.load(Ordering::SeqCst), 1);

        // Explicit invalidation clears both CloudBackend space_cache and MegaCmdQuotaClient cache
        backend.invalidate_space_cache();
        let rep2 = backend.volume_space_report().unwrap();
        assert_eq!(rep2.summary.total_bytes, mega_total);
        assert_eq!(rep2.summary.free_bytes, mega_total - used_v2);
        assert_eq!(rep2.volumes.len(), 1);
        assert_eq!(df_calls.load(Ordering::SeqCst), 2);

        // Verify StaleRefreshing is NOT re-cached in CloudBackend::space_cache:
        // once background SWR finishes, the next call immediately observes V3.
        let used_v3 = 31u64 * 1024 * 1024 * 1024;
        let short_mq = MegaCmdQuotaClient::with_test_config(
            pipe_name,
            &endpoint,
            Duration::from_millis(100),
            Duration::from_secs(5),
            Duration::from_secs(2),
            Duration::from_secs(2),
        );
        backend.set_megacmd_quota_for_test(Some(short_mq));
        let rep_v2_fresh = backend.volume_space_report().unwrap();
        assert_eq!(rep_v2_fresh.summary.free_bytes, mega_total - used_v2);

        current_used.store(used_v3, Ordering::SeqCst);
        std::thread::sleep(Duration::from_millis(130));
        // Triggers StaleRefreshing (returns V2 immediately without caching for 100ms)
        let rep_stale = backend.volume_space_report().unwrap();
        assert_eq!(rep_stale.summary.free_bytes, mega_total - used_v2);

        let wait_deadline = Instant::now() + Duration::from_secs(2);
        let mut saw_v3 = false;
        while Instant::now() < wait_deadline {
            let r = backend.volume_space_report().unwrap();
            if r.summary.free_bytes == mega_total - used_v3 {
                saw_v3 = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(
            saw_v3,
            "CloudBackend::space_cache must not suppress post-SWR fresh quota update"
        );

        pipe_srv.abort();
    }

    #[test]
    fn webdav_sends_title_case_range_header_for_case_sensitive_servers() {
        // Reproduces MEGAcmd's `MegaHTTPServer` quirk: it checks `"Range:"` case-sensitively
        // and returns `200 OK` with the entire file if a client sends lowercase `range:`.
        let server_rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();

        let payload: Vec<u8> = (0..(512 * 1024)).map(|i| ((i * 17 + 3) % 251) as u8).collect();
        let payload_srv = Arc::new(payload.clone());
        let saw_title_case_range = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let saw_lowercase_range = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let saw_tc_bg = Arc::clone(&saw_title_case_range);
        let saw_lc_bg = Arc::clone(&saw_lowercase_range);

        let endpoint = server_rt.block_on(async move {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            tokio::spawn(async move {
                while let Ok((mut sock, _)) = listener.accept().await {
                    let data = Arc::clone(&payload_srv);
                    let tc = Arc::clone(&saw_tc_bg);
                    let lc = Arc::clone(&saw_lc_bg);
                    tokio::spawn(async move {
                        loop {
                            let mut raw = Vec::new();
                            let mut buf = [0u8; 4096];
                            let header_end;
                            loop {
                                let Ok(n) = sock.read(&mut buf).await else {
                                    return;
                                };
                                if n == 0 {
                                    return;
                                }
                                raw.extend_from_slice(&buf[..n]);
                                if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                                    header_end = pos + 4;
                                    break;
                                }
                            }
                            let header_text = String::from_utf8_lossy(&raw[..header_end - 4]);
                            let mut lines = header_text.lines();
                            let Some(req_line) = lines.next() else {
                                return;
                            };
                            let mut parts = req_line.split_whitespace();
                            let method = parts.next().unwrap_or("");
                            let target = parts.next().unwrap_or("/");

                            let mut exact_range: Option<String> = None;
                            let mut content_len: usize = 0;
                            for line in lines {
                                if let Some((k, v)) = line.split_once(':') {
                                    if k == "Range" {
                                        tc.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                                        exact_range = Some(v.trim().to_string());
                                    } else if k.eq_ignore_ascii_case("range") {
                                        lc.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                                    }
                                    if k.eq_ignore_ascii_case("content-length") {
                                        content_len = v.trim().parse().unwrap_or(0);
                                    }
                                }
                            }
                            let mut body_len = raw.len() - header_end;
                            while body_len < content_len {
                                let Ok(n) = sock.read(&mut buf).await else {
                                    return;
                                };
                                if n == 0 {
                                    break;
                                }
                                body_len += n;
                            }

                            match method {
                                "PROPFIND" => {
                                    let xml = format!(
                                        "<?xml version=\"1.0\" encoding=\"utf-8\"?><D:multistatus xmlns:D=\"DAV:\">\
                                         <D:response><D:href>/tok/Cloud%20Drive/</D:href><D:propstat><D:prop><D:resourcetype><D:collection/></D:resourcetype></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>\
                                         <D:response><D:href>/tok/Cloud%20Drive/sample.bin</D:href><D:propstat><D:prop><D:getcontentlength>{}</D:getcontentlength></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>\
                                         </D:multistatus>",
                                        data.len()
                                    );
                                    let _ = write_http_response(
                                        &mut sock,
                                        207,
                                        "Multi-Status",
                                        &[("Content-Type", "application/xml; charset=utf-8")],
                                        xml.as_bytes(),
                                    )
                                    .await;
                                }
                                "GET" if target.ends_with("/sample.bin") => {
                                    if let Some(rng) = exact_range {
                                        if let Some((s, e)) = parse_byte_range(&rng, data.len()) {
                                            let cr = format!("bytes {s}-{e}/{}", data.len());
                                            let _ = write_http_response(
                                                &mut sock,
                                                206,
                                                "Partial Content",
                                                &[("Content-Range", cr.as_str())],
                                                &data[s..=e],
                                            )
                                            .await;
                                            continue;
                                        }
                                    }
                                    // Case-sensitive server falls back to 200 OK full body!
                                    let _ = write_http_response(&mut sock, 200, "OK", &[], &data)
                                        .await;
                                }
                                _ => {
                                    let _ = write_http_response(
                                        &mut sock,
                                        404,
                                        "Not Found",
                                        &[],
                                        b"",
                                    )
                                    .await;
                                }
                            }
                        }
                    });
                }
            });
            format!("http://127.0.0.1:{port}/tok/Cloud%20Drive")
        });

        let cfg = CloudConfig::new(CloudProvider::WebDav {
            endpoint,
            username: None,
            password: None,
            token: None,
            disable_depth_infinity: true,
        });
        let backend = CloudBackend::connect(cfg).unwrap();

        // Read first 256 KiB sub-chunk and a mid-file slice; both must receive 206 Partial Content
        let mut head = vec![0u8; 256 * 1024];
        assert_eq!(backend.read_at("/sample.bin", 0, &mut head).unwrap(), 256 * 1024);
        assert_eq!(&head[..], &payload[..256 * 1024]);

        let mut mid = vec![0u8; 8192];
        assert_eq!(backend.read_at("/sample.bin", 300_000, &mut mid).unwrap(), 8192);
        assert_eq!(&mid[..], &payload[300_000..300_000 + 8192]);

        assert_eq!(
            saw_lowercase_range.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "HTTP/1.1 client must send Title-Case `Range:` rather than lowercase `range:`"
        );
        assert!(
            saw_title_case_range.load(std::sync::atomic::Ordering::SeqCst) >= 2,
            "expected at least 2 Title-Case `Range:` requests"
        );
    }

    #[test]
    fn map_opendal_err_avoids_false_locked_or_conflict_on_file_sizes_and_names() {
        // File sizes containing `423` or `412` and filenames containing `locked` MUST NOT be
        // misclassified as `BackendError::Locked` or `BackendError::Conflict`.
        let err_423_size = opendal::Error::new(
            ErrorKind::Unexpected,
            "webdav read error, content-length: 423091, path: /unlocked.txt",
        );
        assert!(matches!(map_opendal_err(err_423_size), BackendError::Io(_)));

        let err_412_size = opendal::Error::new(
            ErrorKind::Unexpected,
            "webdav read error, content-length: 1412105",
        );
        assert!(matches!(map_opendal_err(err_412_size), BackendError::Io(_)));

        // Genuine HTTP 423 Locked and HTTP 412 Precondition Failed MUST still map accurately.
        let err_locked = opendal::Error::new(
            ErrorKind::Unexpected,
            "Unexpected => status: 423 Locked, service: webdav",
        );
        assert!(matches!(
            map_opendal_err(err_locked),
            BackendError::Locked { .. }
        ));

        let err_conflict = opendal::Error::new(
            ErrorKind::Unexpected,
            "Unexpected => status: 412 Precondition Failed, service: webdav",
        );
        assert!(matches!(
            map_opendal_err(err_conflict),
            BackendError::Conflict(_)
        ));
    }

    #[test]
    fn webdav_folder_rename_works_across_trailing_slash_and_slashless_servers() {
        let server_rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();

        // 1. Strict RFC 4918 / Nginx server: requires trailing `/` on collection MOVE
        let (ep_strict, store_strict) = server_rt.block_on(spawn_mock_webdav_server(
            "Basic YWxpY2U6c2VjcmV0MTIz".to_string(),
        ));
        {
            let mut st = store_strict.lock().unwrap();
            st.dir_move_slash_policy = MockDirMoveSlashPolicy::RequireTrailingSlash;
            st.reject_unencoded_brackets = true;
            st.dirs.insert("/Projects/".to_string());
            st.dirs.insert("/Projects/sub/".to_string());
            st.dirs.insert("/Existing/".to_string());
            st.files.insert(
                "/Projects/sub/doc.txt".to_string(),
                b"nested payload".to_vec(),
            );
            st.dirs.insert("/中文 [폴더]/".to_string());
            st.files.insert(
                "/中文 [폴더]/memo.txt".to_string(),
                b"cjk bracket payload".to_vec(),
            );
        }

        let strict_backend = CloudBackend::connect(CloudConfig::new(CloudProvider::WebDav {
            endpoint: ep_strict,
            username: Some("alice".into()),
            password: Some(SecretString::new("secret123")),
            token: None,
            disable_depth_infinity: true,
        }))
        .unwrap();

        strict_backend
            .rename("/Projects", "/Projects_Renamed", false)
            .expect("WebDAV folder rename must succeed on trailing-slash-required servers");
        assert_eq!(strict_backend.stat("/Projects"), Err(BackendError::NotFound));
        assert!(strict_backend.stat("/Projects_Renamed").unwrap().is_dir());
        let mut buf1 = vec![0u8; b"nested payload".len()];
        let n = strict_backend
            .read_at("/Projects_Renamed/sub/doc.txt", 0, &mut buf1)
            .unwrap();
        assert_eq!(&buf1[..n], b"nested payload");

        // CJK + Tomcat-sensitive bracket characters must be percent-encoded cleanly
        strict_backend
            .rename("/中文 [폴더]", "/中文 [重命名]", false)
            .expect("WebDAV folder rename with CJK + brackets must succeed");
        let mut buf2 = vec![0u8; b"cjk bracket payload".len()];
        let n2 = strict_backend
            .read_at("/中文 [重命名]/memo.txt", 0, &mut buf2)
            .unwrap();
        assert_eq!(&buf2[..n2], b"cjk bracket payload");

        // Case-only folder rename must succeed (`Overwrite: T`)
        strict_backend
            .rename("/Projects_Renamed", "/projects_renamed", false)
            .expect("WebDAV case-only folder rename must succeed");
        assert!(strict_backend.stat("/projects_renamed").unwrap().is_dir());

        // Collision checks on existing folder
        assert_eq!(
            strict_backend.rename("/projects_renamed", "/Existing", false),
            Err(BackendError::AlreadyExists)
        );
        assert_eq!(
            strict_backend.rename("/projects_renamed", "/Existing", true),
            Err(BackendError::PermissionDenied)
        );

        // 2. Spring/Tomcat (`DC WebDAV`) quirky server: rejects trailing `/` on collection MOVE
        //    with HTTP 400 AND rejects slashless `PROPFIND /Capsules` with HTTP 400!
        let (ep_quirky, store_quirky) = server_rt.block_on(spawn_mock_webdav_server(
            "Basic YWxpY2U6c2VjcmV0MTIz".to_string(),
        ));
        {
            let mut st = store_quirky.lock().unwrap();
            st.dir_move_slash_policy = MockDirMoveSlashPolicy::RejectTrailingSlash;
            st.reject_slashless_dir_propfind = true;
            st.reject_unencoded_brackets = true;
            st.dirs.insert("/Capsules/".to_string());
            st.files.insert(
                "/Capsules/data.bin".to_string(),
                b"cstcloud-capsule".to_vec(),
            );
        }

        let quirky_backend = Arc::new(
            CloudBackend::connect(CloudConfig::new(CloudProvider::WebDav {
                endpoint: ep_quirky,
                username: Some("alice".into()),
                password: Some(SecretString::new("secret123")),
                token: None,
                disable_depth_infinity: true,
            }))
            .unwrap(),
        );

        // `stat` must fall back from slashless HTTP 400 PROPFIND to trailing-slash `PROPFIND /Capsules/`
        assert!(quirky_backend.stat("/Capsules").unwrap().is_dir());
        // Exercise the exact `VeloVfs::rename` path invoked by WinFsp / Windows Explorer F2!
        let vfs = VeloVfs::new(quirky_backend.clone(), VeloVfsConfig::default()).unwrap();
        let w_old: Vec<u16> = r"\Capsules".encode_utf16().collect();
        let w_new: Vec<u16> = r"\Capsules_V2".encode_utf16().collect();
        let p_old = winfsp_dl::FspPath::from_u16_slice(&w_old);
        let p_new = winfsp_dl::FspPath::from_u16_slice(&w_new);
        let (dir_ctx, dir_info) = winfsp_dl::FileSystem::open(&vfs, &p_old, 0, 0).unwrap();
        assert_ne!(dir_info.file_attributes & winfsp_dl::FILE_ATTRIBUTE_DIRECTORY, 0);
        winfsp_dl::FileSystem::rename(&vfs, &dir_ctx, &p_old, &p_new, false)
            .expect("VeloVfs WebDAV folder rename must fall back to slashless MOVE on Tomcat/Spring servers");
        winfsp_dl::FileSystem::close(&vfs, dir_ctx);

        assert!(quirky_backend.stat("/Capsules_V2").unwrap().is_dir());
        let mut buf3 = vec![0u8; b"cstcloud-capsule".len()];
        let n3 = quirky_backend
            .read_at("/Capsules_V2/data.bin", 0, &mut buf3)
            .unwrap();
        assert_eq!(&buf3[..n3], b"cstcloud-capsule");
        let moves = store_quirky.lock().unwrap().move_requests.clone();
        assert_eq!(moves.len(), 2, "expected 1st trailing-slash MOVE + 2nd slashless fallback MOVE");
        assert!(moves[0].0.ends_with('/'));
        assert!(!moves[1].0.ends_with('/'));
    }

    #[test]
    fn gdrive_folder_rename_bypasses_opendal_trailing_slash_rejection() {
        use http::{Request, Response};
        use opendal::{Buffer, HttpBody, HttpTransport, HttpTransporter};
        use opendal_http_transport_reqwest::ReqwestTransport;

        let server_rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();

        let folder_name = Arc::new(Mutex::new(String::from("Work")));
        let patch_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let fn_srv = Arc::clone(&folder_name);
        let pc_srv = Arc::clone(&patch_count);

        let local_base = server_rt.block_on(async move {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            tokio::spawn(async move {
                while let Ok((mut sock, _)) = listener.accept().await {
                    let fn_c = Arc::clone(&fn_srv);
                    let pc_c = Arc::clone(&pc_srv);
                    tokio::spawn(async move {
                        loop {
                            let Some((method, target, _headers, body)) =
                                read_http_request(&mut sock).await
                            else {
                                break;
                            };
                            let (status, reason, json) = if method == "GET"
                                && target.contains("/files?")
                            {
                                let cur_name = fn_c.lock().unwrap().clone();
                                let decoded_target = decode_mock_dav_path(&target);
                                if decoded_target.contains(&format!("name = '{cur_name}'")) {
                                    (
                                        200,
                                        "OK",
                                        format!(
                                            r#"{{"files":[{{"id":"folder-id-1","name":"{cur_name}","mimeType":"application/vnd.google-apps.folder"}}]}}"#
                                        ),
                                    )
                                } else {
                                    (200, "OK", String::from(r#"{"files":[]}"#))
                                }
                            } else if method == "GET" && target.contains("/files/folder-id-1") {
                                let cur_name = fn_c.lock().unwrap().clone();
                                (
                                    200,
                                    "OK",
                                    format!(
                                        r#"{{"id":"folder-id-1","name":"{cur_name}","mimeType":"application/vnd.google-apps.folder"}}"#
                                    ),
                                )
                            } else if method == "PATCH" && target.contains("/files/folder-id-1") {
                                let val: serde_json::Value =
                                    serde_json::from_slice(&body).unwrap_or_default();
                                let new_name = val
                                    .get("name")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("")
                                    .to_string();
                                *fn_c.lock().unwrap() = new_name.clone();
                                pc_c.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                                (
                                    200,
                                    "OK",
                                    format!(
                                        r#"{{"id":"folder-id-1","name":"{new_name}","mimeType":"application/vnd.google-apps.folder"}}"#
                                    ),
                                )
                            } else {
                                (404, "Not Found", String::from("{}"))
                            };
                            let _ = write_http_response(
                                &mut sock,
                                status,
                                reason,
                                &[("Content-Type", "application/json")],
                                json.as_bytes(),
                            )
                            .await;
                        }
                    });
                }
            });
            format!("http://127.0.0.1:{port}")
        });

        #[derive(Clone)]
        struct LocalRewriteTransport {
            inner: ReqwestTransport,
            local_base: String,
        }

        impl HttpTransport for LocalRewriteTransport {
            async fn fetch(&self, req: Request<Buffer>) -> opendal::Result<Response<HttpBody>> {
                let (mut parts, body) = req.into_parts();
                let pq = parts
                    .uri
                    .path_and_query()
                    .map(|p| p.as_str())
                    .unwrap_or("/");
                parts.uri = format!("{}{pq}", self.local_base).parse().unwrap();
                self.inner.fetch(Request::from_parts(parts, body)).await
            }
        }

        ensure_cloud_runtime_initialized();
        let transport = LocalRewriteTransport {
            inner: ReqwestTransport::new(reqwest::Client::new()),
            local_base,
        };
        let op = Operator::new(
            opendal::services::Gdrive::default()
                .root("/")
                .access_token("mock-gd-token"),
        )
        .unwrap();
        let ctx = op
            .base_context()
            .clone()
            .with_http_transport(HttpTransporter::new(transport));
        let backend = CloudBackend::from_operator(op.with_context(ctx), false).unwrap();

        assert!(backend.stat("/Work").unwrap().is_dir());
        backend
            .rename("/Work", "/Work_2026", false)
            .expect("Google Drive folder rename must succeed without OpenDAL IsADirectory error");
        assert_eq!(patch_count.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(folder_name.lock().unwrap().as_str(), "Work_2026");
        assert!(backend.stat("/Work_2026").unwrap().is_dir());
        assert_eq!(backend.stat("/Work"), Err(BackendError::NotFound));
    }

    #[test]
    fn read_at_handles_buffer_larger_than_file_cleanly() {
        ensure_cloud_runtime_initialized();
        let op = Operator::new(opendal::services::Memory::default()).unwrap();
        let backend = CloudBackend::from_operator(op, false).unwrap();
        let tmp = std::env::temp_dir().join(format!(
            "velomount_cloud_short_read_{}.bin",
            winfsp_dl::now_filetime()
        ));
        let payload: Vec<u8> = (0..43_766usize).map(|i| (i * 7 % 251) as u8).collect();
        std::fs::write(&tmp, &payload).unwrap();
        backend
            .put_staged_file("/short.bin", &tmp, payload.len() as u64)
            .unwrap();
        let _ = std::fs::remove_file(&tmp);

        let mut big_buf = vec![0u8; 512 * 1024];
        let n = backend
            .read_at("/short.bin", 0, &mut big_buf)
            .expect("read_at with buffer > file_size must return actual bytes without error");
        assert_eq!(n, payload.len());
        assert_eq!(&big_buf[..n], &payload[..]);

        let eof_n = backend
            .read_at("/short.bin", payload.len() as u64 + 100, &mut big_buf)
            .expect("read_at past EOF must return Ok(0)");
        assert_eq!(eof_n, 0);
    }
}
