// Copyright 2026 VeloMount Contributors
// SPDX-License-Identifier: Apache-2.0

//! Native Microsoft Graph v1.0 OneDrive `StorageBackend` (`#![forbid(unsafe_code)]`).
//!
//! Designed specifically for VeloMount's low-memory streaming architecture and real-world
//! OneDrive Personal & Business accounts:
//! - RFC 6749 compliant OAuth2 refresh-token exchange that **omits `client_secret` completely**
//!   for Public Clients (Desktop/Native apps) and avoids hardcoded scope mismatches.
//! - Supports automatic `401 Unauthorized` token refresh, single-flight serialized refreshes,
//!   and optional refresh-token rotation persistence callbacks.
//! - Permissive Microsoft Graph `DriveItem` deserialization that safely handles missing
//!   optional fields (`eTag`, `mimeType`, `parentReference.path`) and skips non-standard
//!   Personal OneDrive facets (Personal Vault, OneNote `package`, `remoteItem` shortcuts).
//! - Direct pre-authenticated CDN download URL caching (`302 Location` without forwarding
//!   `Authorization` headers) for 1-RTT HTTP Range reads.
//! - Streaming `createUploadSession` chunked uploads (320 KiB-aligned ~6.25 MiB chunks,
//!   flat RAM regardless of file size, handling both `200 OK` and `201 Created` final
//!   responses) with live `on_progress` reporting.

use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use http::header::{AUTHORIZATION, CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE, LOCATION, RANGE, RETRY_AFTER};
use http::StatusCode;
use percent_encoding::{utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
use serde::Deserialize;
use tokio::io::AsyncReadExt;
use tokio::runtime::Runtime;
use tokio::sync::Mutex as AsyncMutex;

use winfsp_dl::now_filetime;

use crate::backend::{
    BackendError, BackendResult, BackendSpace, EntryKind, RemoteEntry, RemoteMetadata,
    StorageBackend, WriteStrategy,
};
use crate::cloud::ensure_cloud_runtime_initialized;
use crate::security::{
    check_remote_entry_name, normalize_base_root, resolve_jailed_remote_path, EntryNameCheck,
    SecretString,
};

const DEFAULT_GRAPH_DRIVE_BASE: &str = "https://graph.microsoft.com/v1.0/me/drive";
const DEFAULT_ENTRA_TOKEN_ENDPOINT: &str =
    "https://login.microsoftonline.com/common/oauth2/v2.0/token";

/// Microsoft Graph simple upload limit (4 MiB). Larger payloads use resumable upload sessions.
const SIMPLE_UPLOAD_MAX_BYTES: u64 = 4 * 1024 * 1024;

/// Microsoft Graph requires upload-session fragment sizes to be a multiple of 320 KiB.
/// `20 * 320 KiB = 6,553,600` bytes (~6.25 MiB) keeps RAM flat while minimizing round-trips.
const UPLOAD_SESSION_CHUNK_BYTES: usize = 320 * 1024 * 20;

/// Proactive refresh margin before an access token's expiry timestamp.
const TOKEN_REFRESH_MARGIN: Duration = Duration::from_secs(120);

/// Conservative TTL for cached pre-authenticated `@microsoft.graph.downloadUrl` / `302 Location` URLs.
const DOWNLOAD_URL_CACHE_TTL: Duration = Duration::from_secs(10 * 60);

/// Cache TTL for `GET /me/drive?$select=id,quota` volume capacity probes.
const SPACE_INFO_CACHE_TTL: Duration = Duration::from_secs(30);

/// Standard Microsoft Graph item fields requested on `stat` and `list_dir`.
const ITEM_SELECT_QUERY: &str =
    "$select=id,name,size,cTag,eTag,createdDateTime,lastModifiedDateTime,fileSystemInfo,folder,file,package,remoteItem,specialFolder,deleted";

/// RFC 3986 unreserved characters left unencoded inside a single Graph path segment.
const SEGMENT_ENCODE_SET: AsciiSet = NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');

/// Difference between 1601-01-01 (Windows FILETIME) and 1970-01-01 (Unix epoch) in 100ns ticks.
const FILETIME_EPOCH_DIFF_100NS: i128 = 116_444_736_000_000_000;

/// Callback invoked whenever Microsoft rotates the OAuth2 `refresh_token` during silent renewal.
pub type RefreshTokenRotatedHook = Arc<dyn Fn(&SecretString) + Send + Sync>;

/// Configuration for [`OneDriveBackend`].
#[derive(Clone)]
pub struct OneDriveConfig {
    /// Short-lived Graph API Bearer token (optional if `refresh_token` + `client_id` are set).
    pub access_token: Option<SecretString>,
    /// Long-lived OAuth2 refresh token for silent automatic renewal.
    pub refresh_token: Option<SecretString>,
    /// Microsoft Entra Application (client) ID (required when `refresh_token` is set).
    pub client_id: Option<String>,
    /// Confidential client secret — **must remain `None`** for Public Clients (Desktop/Native apps).
    pub client_secret: Option<SecretString>,
    /// Remote root folder inside the user's OneDrive (default `"/"`).
    pub root: String,
    /// Timeout for metadata RPCs (`stat`, `list_dir`, `create_dir`, `rename`, `delete`).
    pub operation_timeout: Duration,
    /// Timeout per streaming range read or upload-session fragment.
    pub io_timeout: Duration,
    /// Maximum automatic retry attempts on `429 Too Many Requests` and transient `5xx` responses.
    pub max_retries: usize,
    /// Optional hook invoked whenever Microsoft returns a rotated `refresh_token`.
    pub on_refresh_token_rotated: Option<RefreshTokenRotatedHook>,
    /// Optional Graph `/me/drive` base URL override for local mock testing.
    pub graph_base_url_override: Option<String>,
    /// Optional OAuth2 token endpoint override for local mock testing.
    pub token_endpoint_override: Option<String>,
}

impl std::fmt::Debug for OneDriveConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OneDriveConfig")
            .field("has_access_token", &self.access_token.is_some())
            .field("has_refresh_token", &self.refresh_token.is_some())
            .field("client_id", &self.client_id)
            .field("has_client_secret", &self.client_secret.is_some())
            .field("root", &self.root)
            .field("operation_timeout", &self.operation_timeout)
            .field("io_timeout", &self.io_timeout)
            .field("max_retries", &self.max_retries)
            .finish()
    }
}

impl OneDriveConfig {
    pub fn new(
        access_token: Option<SecretString>,
        refresh_token: Option<SecretString>,
        client_id: Option<String>,
        client_secret: Option<SecretString>,
    ) -> Self {
        Self {
            access_token,
            refresh_token,
            client_id,
            client_secret,
            root: String::from("/"),
            operation_timeout: Duration::from_secs(30),
            io_timeout: Duration::from_secs(90),
            max_retries: 3,
            on_refresh_token_rotated: None,
            graph_base_url_override: None,
            token_endpoint_override: None,
        }
    }

    pub fn with_root(mut self, root: impl Into<String>) -> Self {
        self.root = root.into();
        self
    }

    pub fn with_timeouts(mut self, operation_timeout: Duration, io_timeout: Duration) -> Self {
        self.operation_timeout = operation_timeout;
        self.io_timeout = io_timeout;
        self
    }

    pub fn with_refresh_token_rotated_hook(mut self, hook: RefreshTokenRotatedHook) -> Self {
        self.on_refresh_token_rotated = Some(hook);
        self
    }
}

struct TokenState {
    access_token: Option<SecretString>,
    expires_at: Option<Instant>,
    refresh_token: Option<SecretString>,
    client_id: Option<String>,
    client_secret: Option<SecretString>,
}

struct CachedDownloadUrl {
    url: String,
    fetched_at: Instant,
}

struct CachedSpace {
    space: BackendSpace,
    fetched_at: Instant,
}

/// Native Microsoft Graph v1.0 OneDrive storage backend.
pub struct OneDriveBackend {
    /// HTTP client for Microsoft Graph & Entra requests with redirects DISABLED so Bearer
    /// credentials are never forwarded to third-party CDN hosts on `302 Found`.
    graph_client: reqwest::Client,
    /// HTTP client for pre-authenticated CDN downloads & upload-session fragments (no Bearer auth).
    transfer_client: reqwest::Client,
    rt: Runtime,
    graph_base: String,
    token_endpoint: String,
    base_root: String,
    max_retries: usize,
    upload_chunk_bytes: usize,
    token_state: AsyncMutex<TokenState>,
    on_refresh_token_rotated: Option<RefreshTokenRotatedHook>,
    download_urls: StdMutex<HashMap<String, CachedDownloadUrl>>,
    cached_space: StdMutex<Option<CachedSpace>>,
    /// Automatically flips to `true` if a Microsoft Graph shard rejects `$select` facets with
    /// HTTP 400 `invalidRequest`, seamlessly switching subsequent calls to full default JSON.
    disable_item_select: AtomicBool,
}

impl OneDriveBackend {
    /// Connects to Microsoft OneDrive, validates credentials (performing an OAuth2 refresh
    /// automatically when only a `refresh_token` is supplied), verifies the configured root
    /// folder, and primes volume quota metadata.
    pub fn connect(config: OneDriveConfig) -> BackendResult<Self> {
        ensure_cloud_runtime_initialized();

        let base_root = normalize_base_root(&config.root)?;
        let access_token = config.access_token.filter(|s| !s.is_empty());
        let refresh_token = config.refresh_token.filter(|s| !s.is_empty());
        let client_id = config
            .client_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let client_secret = config.client_secret.filter(|s| !s.is_empty());

        if access_token.is_none() && refresh_token.is_none() {
            return Err(BackendError::PermissionDenied);
        }
        if refresh_token.is_some() && client_id.is_none() {
            return Err(BackendError::Io(String::from(
                "OneDrive Refresh Token 사용 시 OAuth Client ID가 필요합니다.",
            )));
        }

        let graph_client = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(15))
            .timeout(config.operation_timeout)
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(concat!("VeloMount/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|e| BackendError::Io(format!("OneDrive HTTP client build failed: {e}")))?;

        let transfer_client = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(15))
            .timeout(config.io_timeout)
            .redirect(reqwest::redirect::Policy::limited(5))
            .user_agent(concat!("VeloMount/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|e| {
                BackendError::Io(format!("OneDrive transfer HTTP client build failed: {e}"))
            })?;

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("velomount-onedrive-io")
            .enable_all()
            .build()
            .map_err(|e| BackendError::Io(format!("failed creating OneDrive Tokio runtime: {e}")))?;

        let graph_base = config
            .graph_base_url_override
            .unwrap_or_else(|| String::from(DEFAULT_GRAPH_DRIVE_BASE))
            .trim_end_matches('/')
            .to_string();
        let token_endpoint = config
            .token_endpoint_override
            .unwrap_or_else(|| String::from(DEFAULT_ENTRA_TOKEN_ENDPOINT));

        let backend = Self {
            graph_client,
            transfer_client,
            rt,
            graph_base,
            token_endpoint,
            base_root,
            max_retries: config.max_retries,
            upload_chunk_bytes: UPLOAD_SESSION_CHUNK_BYTES,
            token_state: AsyncMutex::new(TokenState {
                access_token,
                expires_at: None,
                refresh_token,
                client_id,
                client_secret,
            }),
            on_refresh_token_rotated: config.on_refresh_token_rotated,
            download_urls: StdMutex::new(HashMap::new()),
            cached_space: StdMutex::new(None),
            disable_item_select: AtomicBool::new(false),
        };

        backend.verify_connection()?;
        Ok(backend)
    }

    fn verify_connection(&self) -> BackendResult<()> {
        self.rt.block_on(async {
            // 1. Validate OAuth token & drive accessibility while priming quota metadata.
            let _ = self.fetch_drive_quota_async().await?;

            // 2. If mounting a subfolder root, verify that subfolder exists and is a directory.
            if self.base_root != "/" {
                let md = self.stat_async("/").await?;
                if !md.is_dir() {
                    return Err(BackendError::NotADirectory);
                }
            }
            Ok(())
        })
    }

    // ─── URL Builders ────────────────────────────────────────────────────

    fn resolve_full_path(&self, rel_path: &str) -> BackendResult<String> {
        resolve_jailed_remote_path(&self.base_root, rel_path)
    }

    fn encode_graph_path(full_path: &str) -> String {
        full_path
            .split('/')
            .filter(|s| !s.is_empty())
            .map(|seg| utf8_percent_encode(seg, &SEGMENT_ENCODE_SET).to_string())
            .collect::<Vec<_>>()
            .join("/")
    }

    /// URL targeting the `driveItem` resource itself (`GET`, `PATCH`, `DELETE`).
    fn item_url(&self, full_path: &str) -> String {
        if full_path == "/" {
            format!("{}/root", self.graph_base)
        } else {
            format!("{}/root:/{}", self.graph_base, Self::encode_graph_path(full_path))
        }
    }

    /// URL targeting a child collection or action on `full_path` (e.g. `children`, `content`,
    /// `createUploadSession`). Root uses `/root/{action}` whereas non-root uses `/root:/{path}:/{action}`.
    fn item_action_url(&self, full_path: &str, action: &str) -> String {
        if full_path == "/" {
            format!("{}/root/{action}", self.graph_base)
        } else {
            format!(
                "{}/root:/{}:/{action}",
                self.graph_base,
                Self::encode_graph_path(full_path)
            )
        }
    }

    fn split_parent_and_name(full_path: &str) -> BackendResult<(&str, &str)> {
        if full_path == "/" || !full_path.starts_with('/') {
            return Err(BackendError::InvalidPath);
        }
        let trimmed = full_path.trim_end_matches('/');
        match trimmed.rfind('/') {
            Some(0) => {
                let name = &trimmed[1..];
                if name.is_empty() {
                    Err(BackendError::InvalidPath)
                } else {
                    Ok(("/", name))
                }
            }
            Some(pos) => {
                let parent = &trimmed[..pos];
                let name = &trimmed[pos + 1..];
                if name.is_empty() {
                    Err(BackendError::InvalidPath)
                } else {
                    Ok((parent, name))
                }
            }
            None => Err(BackendError::InvalidPath),
        }
    }

    // ─── OAuth2 Token Lifecycle ──────────────────────────────────────────

    async fn get_access_token(&self) -> BackendResult<SecretString> {
        let mut st = self.token_state.lock().await;
        if let Some(ref at) = st.access_token {
            let still_fresh = st
                .expires_at
                .is_none_or(|exp| Instant::now() + TOKEN_REFRESH_MARGIN < exp);
            if still_fresh {
                return Ok(at.clone());
            }
        }
        self.refresh_access_token_locked(&mut st).await
    }

    async fn force_refresh_after_401(
        &self,
        rejected_token: &SecretString,
    ) -> BackendResult<Option<SecretString>> {
        let mut st = self.token_state.lock().await;
        if st.refresh_token.is_none() || st.client_id.is_none() {
            return Ok(None);
        }
        // If a concurrent task already refreshed while we waited for the lock, reuse the new token.
        if let Some(ref current) = st.access_token {
            if current.expose() != rejected_token.expose() {
                return Ok(Some(current.clone()));
            }
        }
        let refreshed = self.refresh_access_token_locked(&mut st).await?;
        Ok(Some(refreshed))
    }

    async fn refresh_access_token_locked(
        &self,
        st: &mut TokenState,
    ) -> BackendResult<SecretString> {
        let refresh_tok = st
            .refresh_token
            .as_ref()
            .filter(|s| !s.is_empty())
            .cloned()
            .ok_or_else(|| {
                BackendError::Io(String::from(
                    "OneDrive Access Token이 만료되었고 Refresh Token이 없습니다. 다시 로그인해 주세요.",
                ))
            })?;
        let client_id = st
            .client_id
            .as_deref()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                BackendError::Io(String::from(
                    "OneDrive 토큰 갱신에 필요한 OAuth Client ID가 비어 있습니다.",
                ))
            })?;

        // Build RFC 6749 form body strictly:
        // - OMIT `client_secret` completely when unset (Public Clients MUST NOT send `client_secret=`).
        // - OMIT `scope` so Microsoft Entra preserves the originally consented scopes cleanly.
        let mut form = url::form_urlencoded::Serializer::new(String::new());
        form.append_pair("grant_type", "refresh_token")
            .append_pair("client_id", client_id)
            .append_pair("refresh_token", refresh_tok.expose());
        if let Some(ref csec) = st.client_secret {
            if !csec.is_empty() {
                form.append_pair("client_secret", csec.expose());
            }
        }
        let body = form.finish();

        let resp = self
            .graph_client
            .post(&self.token_endpoint)
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header("Accept", "application/json")
            .body(body)
            .send()
            .await
            .map_err(|e| map_reqwest_err("OneDrive OAuth 토큰 갱신 요청", e))?;

        let status = resp.status();
        let resp_bytes = resp
            .bytes()
            .await
            .map_err(|e| map_reqwest_err("OneDrive OAuth 토큰 응답 수신", e))?;

        let parsed: EntraTokenResponse = serde_json::from_slice(&resp_bytes).map_err(|e| {
            BackendError::Io(format!(
                "OneDrive OAuth 토큰 응답 파싱 실패 (HTTP {}): {e}",
                status.as_u16()
            ))
        })?;

        if !status.is_success() || parsed.error.is_some() {
            let code = parsed
                .error
                .unwrap_or_else(|| format!("HTTP {}", status.as_u16()));
            let desc = parsed
                .error_description
                .as_deref()
                .map(summarize_oauth_description)
                .unwrap_or_else(|| String::from("상세 설명 없음"));
            return Err(BackendError::Io(format!(
                "OneDrive OAuth 토큰 갱신 거부 ({code}): {desc}"
            )));
        }

        let new_access = parsed
            .access_token
            .filter(|s| !s.is_empty())
            .map(SecretString::new)
            .ok_or_else(|| {
                BackendError::Io(String::from(
                    "OneDrive OAuth 토큰 응답에 access_token이 포함되어 있지 않습니다.",
                ))
            })?;

        let expires_in = parsed.expires_in.unwrap_or(3600).max(60);
        st.access_token = Some(new_access.clone());
        st.expires_at = Some(Instant::now() + Duration::from_secs(expires_in));

        // Persist rotated refresh token whenever Microsoft issues a new one.
        let mut rotated_to_notify = None;
        if let Some(new_rt) = parsed.refresh_token.filter(|s| !s.is_empty()) {
            let changed = st
                .refresh_token
                .as_ref()
                .is_none_or(|old| old.expose() != new_rt);
            let new_rt_secret = SecretString::new(new_rt);
            st.refresh_token = Some(new_rt_secret.clone());
            if changed {
                rotated_to_notify = Some(new_rt_secret);
            }
        }

        if let (Some(ref hook), Some(ref new_rt)) = (&self.on_refresh_token_rotated, &rotated_to_notify) {
            hook(new_rt);
        }

        Ok(new_access)
    }

    // ─── Authenticated Microsoft Graph Request Runner ────────────────────

    async fn send_graph_request(
        &self,
        method: reqwest::Method,
        url: &str,
        extra_headers: &[(&str, &str)],
        body: Option<bytes::Bytes>,
    ) -> BackendResult<reqwest::Response> {
        let mut token = self.get_access_token().await?;
        let mut refreshed_on_401 = false;

        for attempt in 0..=self.max_retries {
            let mut req = self
                .graph_client
                .request(method.clone(), url)
                .header(AUTHORIZATION, format!("Bearer {}", token.expose()));

            for &(k, v) in extra_headers {
                req = req.header(k, v);
            }
            if let Some(ref payload) = body {
                req = req.body(payload.clone());
            }

            let resp = match req.send().await {
                Ok(r) => r,
                Err(e) => {
                    if attempt < self.max_retries && (e.is_timeout() || e.is_connect()) {
                        tokio::time::sleep(backoff_delay(attempt, None)).await;
                        continue;
                    }
                    return Err(map_reqwest_err("Microsoft Graph 요청", e));
                }
            };

            let status = resp.status();

            // Transparent 1-shot refresh on expired Bearer token
            if status == StatusCode::UNAUTHORIZED && !refreshed_on_401 {
                refreshed_on_401 = true;
                if let Some(new_tok) = self.force_refresh_after_401(&token).await? {
                    token = new_tok;
                    continue;
                }
            }

            if is_retryable_status(status) && attempt < self.max_retries {
                let retry_after = parse_retry_after(resp.headers());
                tokio::time::sleep(backoff_delay(attempt, retry_after)).await;
                continue;
            }

            return Ok(resp);
        }

        Err(BackendError::Timeout)
    }

    // ─── Download URL Cache Helpers ──────────────────────────────────────

    fn get_cached_download_url(&self, full_path: &str) -> Option<String> {
        let mut guard = self
            .download_urls
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = guard.get(full_path) {
            if entry.fetched_at.elapsed() < DOWNLOAD_URL_CACHE_TTL {
                return Some(entry.url.clone());
            }
            guard.remove(full_path);
        }
        None
    }

    fn put_cached_download_url(&self, full_path: &str, url: String) {
        let mut guard = self
            .download_urls
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if guard.len() >= 256 {
            guard.retain(|_, v| v.fetched_at.elapsed() < DOWNLOAD_URL_CACHE_TTL);
            if guard.len() >= 256 {
                guard.clear();
            }
        }
        guard.insert(
            full_path.to_string(),
            CachedDownloadUrl {
                url,
                fetched_at: Instant::now(),
            },
        );
    }

    fn invalidate_download_url(&self, full_path: &str) {
        let mut guard = self
            .download_urls
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.remove(full_path);
        let prefix = if full_path == "/" {
            String::from("/")
        } else {
            format!("{full_path}/")
        };
        guard.retain(|k, _| !k.starts_with(&prefix));
    }

    // ─── Graph Operations ────────────────────────────────────────────────

    async fn fetch_drive_quota_async(&self) -> BackendResult<BackendSpace> {
        let url = format!("{}?$select=id,quota", self.graph_base);
        let resp = self
            .send_graph_request(reqwest::Method::GET, &url, &[], None)
            .await?;
        if !resp.status().is_success() {
            return Err(parse_graph_error(resp).await);
        }
        let body = resp
            .bytes()
            .await
            .map_err(|e| map_reqwest_err("OneDrive 드라이브 정보 수신", e))?;
        let drive: GraphDrive = serde_json::from_slice(&body).map_err(|e| {
            BackendError::Io(format!("OneDrive 드라이브 정보 JSON 파싱 실패: {e}"))
        })?;

        let space = match drive.quota {
            Some(q) if q.total.unwrap_or(0) > 0 => {
                let total = q.total.unwrap_or(0);
                let free = q
                    .remaining
                    .unwrap_or_else(|| total.saturating_sub(q.used.unwrap_or(0)));
                BackendSpace {
                    total_bytes: total,
                    free_bytes: free.min(total),
                }
            }
            _ => BackendSpace::default(),
        };

        *self
            .cached_space
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(CachedSpace {
            space,
            fetched_at: Instant::now(),
        });
        Ok(space)
    }

    /// Performs a `GET` against an item/children URL using compact `$select` first; if the server
    /// returns `400 Bad Request` (e.g. a consumer shard rejecting optional OData facets in `$select`),
    /// remembers `disable_item_select = true` and transparently retries once without `$select`.
    async fn send_item_get_with_select_fallback(
        &self,
        base_url: &str,
        extra_query: Option<&str>,
    ) -> BackendResult<reqwest::Response> {
        let build_url = |use_select: bool| -> String {
            match (use_select, extra_query) {
                (true, Some(eq)) => format!("{base_url}?{ITEM_SELECT_QUERY}&{eq}"),
                (true, None) => format!("{base_url}?{ITEM_SELECT_QUERY}"),
                (false, Some(eq)) => format!("{base_url}?{eq}"),
                (false, None) => base_url.to_string(),
            }
        };

        let used_select = !self.disable_item_select.load(AtomicOrdering::Acquire);
        let url = build_url(used_select);
        let resp = self
            .send_graph_request(reqwest::Method::GET, &url, &[], None)
            .await?;

        if used_select && resp.status() == StatusCode::BAD_REQUEST {
            self.disable_item_select.store(true, AtomicOrdering::Release);
            let fallback_url = build_url(false);
            return self
                .send_graph_request(reqwest::Method::GET, &fallback_url, &[], None)
                .await;
        }
        Ok(resp)
    }

    async fn stat_async(&self, rel_path: &str) -> BackendResult<RemoteMetadata> {
        let full_path = self.resolve_full_path(rel_path)?;
        let base_url = self.item_url(&full_path);
        let resp = self
            .send_item_get_with_select_fallback(&base_url, None)
            .await?;
        if !resp.status().is_success() {
            return Err(parse_graph_error(resp).await);
        }
        let body = resp
            .bytes()
            .await
            .map_err(|e| map_reqwest_err("OneDrive 메타데이터 수신", e))?;
        let item: GraphDriveItem = serde_json::from_slice(&body).map_err(|e| {
            BackendError::Io(format!("OneDrive 항목 JSON 파싱 실패: {e}"))
        })?;

        if item.deleted.is_some() {
            return Err(BackendError::NotFound);
        }
        if full_path == "/" {
            return Ok(item_to_remote_metadata(&item, true));
        }
        if is_unsupported_special_item(&item) {
            return Err(BackendError::NotFound);
        }
        let is_dir = item.folder.is_some();
        if !is_dir && item.file.is_none() {
            return Err(BackendError::NotFound);
        }
        Ok(item_to_remote_metadata(&item, is_dir))
    }

    async fn list_dir_async(&self, rel_path: &str) -> BackendResult<Vec<RemoteEntry>> {
        let full_path = self.resolve_full_path(rel_path)?;
        let base_children_url = self.item_action_url(&full_path, "children");
        let mut next_link_url: Option<String> = None;

        let mut by_lower: HashMap<String, RemoteEntry> = HashMap::new();
        for _page in 0..500 {
            let resp = match next_link_url.take() {
                Some(u) => {
                    self.send_graph_request(reqwest::Method::GET, &u, &[], None)
                        .await?
                }
                None => {
                    self.send_item_get_with_select_fallback(&base_children_url, Some("$top=200"))
                        .await?
                }
            };
            if !resp.status().is_success() {
                return Err(parse_graph_error(resp).await);
            }
            let body = resp
                .bytes()
                .await
                .map_err(|e| map_reqwest_err("OneDrive 폴더 목록 수신", e))?;
            let page: GraphChildrenPage = serde_json::from_slice(&body).map_err(|e| {
                BackendError::Io(format!("OneDrive 폴더 목록 JSON 파싱 실패: {e}"))
            })?;

            for item in page.value {
                if item.deleted.is_some() || is_unsupported_special_item(&item) {
                    continue;
                }
                let is_dir = item.folder.is_some();
                if !is_dir && item.file.is_none() {
                    continue;
                }
                let Some(name) = item.name.as_deref().filter(|n| !n.is_empty()) else {
                    continue;
                };
                match check_remote_entry_name(name) {
                    EntryNameCheck::DotOrDotDot => continue,
                    EntryNameCheck::Unsafe => {
                        eprintln!("[velomount-onedrive] dropped unsafe remote filename: {name:?}");
                        continue;
                    }
                    EntryNameCheck::Valid => {}
                }

                let md = item_to_remote_metadata(&item, is_dir);
                let key = name.to_lowercase();
                by_lower.insert(
                    key,
                    RemoteEntry {
                        name: name.to_string(),
                        metadata: md,
                    },
                );
            }

            match page.next_link.filter(|u| !u.is_empty()) {
                Some(u) => next_link_url = Some(u),
                None => break,
            }
        }

        let mut out: Vec<RemoteEntry> = by_lower.into_values().collect();
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    /// Checks whether `rel_path` has ANY non-deleted child on OneDrive **before** filtering
    /// unsupported special items (OneNote `package`, Personal Vault, `remoteItem`) or
    /// Windows-unsafe filenames (`:`, control chars, reserved device names).
    /// Prevents Graph recursive folder `DELETE` from wiping hidden items.
    async fn has_any_raw_child_async(&self, rel_path: &str) -> BackendResult<bool> {
        let full_path = self.resolve_full_path(rel_path)?;
        let base_children_url = self.item_action_url(&full_path, "children");
        let mut next_link_url: Option<String> = None;

        for _page in 0..500 {
            let resp = match next_link_url.take() {
                Some(u) => {
                    self.send_graph_request(reqwest::Method::GET, &u, &[], None)
                        .await?
                }
                None => {
                    self.send_item_get_with_select_fallback(&base_children_url, Some("$top=5"))
                        .await?
                }
            };
            if !resp.status().is_success() {
                return Err(parse_graph_error(resp).await);
            }
            let body = resp
                .bytes()
                .await
                .map_err(|e| map_reqwest_err("OneDrive 폴더 비어있음 확인 수신", e))?;
            let page: GraphChildrenPage = serde_json::from_slice(&body).map_err(|e| {
                BackendError::Io(format!("OneDrive 폴더 목록 JSON 파싱 실패: {e}"))
            })?;

            if page.value.iter().any(|item| item.deleted.is_none()) {
                return Ok(true);
            }

            match page.next_link.filter(|u| !u.is_empty()) {
                Some(u) => next_link_url = Some(u),
                None => break,
            }
        }
        Ok(false)
    }

    async fn read_at_async(&self, rel_path: &str, offset: u64, buf: &mut [u8]) -> BackendResult<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let full_path = self.resolve_full_path(rel_path)?;
        let end_inclusive = offset.saturating_add(buf.len() as u64 - 1);
        let range_hdr = format!("bytes={offset}-{end_inclusive}");

        // Fast path: 1-RTT Range GET directly against cached pre-authenticated CDN URL
        if let Some(cdn_url) = self.get_cached_download_url(&full_path) {
            match self
                .fetch_range_from_cdn(&cdn_url, &range_hdr, offset, buf)
                .await?
            {
                CdnReadOutcome::Bytes(n) => return Ok(n),
                CdnReadOutcome::Expired => {
                    self.invalidate_download_url(&full_path);
                }
            }
        }

        // Cache miss / expired CDN URL: request Graph `/content` with redirects DISABLED
        let content_url = self.item_action_url(&full_path, "content");
        let resp = self
            .send_graph_request(
                reqwest::Method::GET,
                &content_url,
                &[(RANGE.as_str(), range_hdr.as_str())],
                None,
            )
            .await?;

        let status = resp.status();
        if status.is_redirection() {
            let loc = resp
                .headers()
                .get(LOCATION)
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .filter(|u| u.starts_with("https://") || u.starts_with("http://"))
                .ok_or_else(|| {
                    BackendError::Io(String::from(
                        "OneDrive 다운로드 리디렉션에 유효한 Location URL이 없습니다.",
                    ))
                })?
                .to_string();

            self.put_cached_download_url(&full_path, loc.clone());
            match self
                .fetch_range_from_cdn(&loc, &range_hdr, offset, buf)
                .await?
            {
                CdnReadOutcome::Bytes(n) => Ok(n),
                CdnReadOutcome::Expired => {
                    self.invalidate_download_url(&full_path);
                    Err(BackendError::PermissionDenied)
                }
            }
        } else if status == StatusCode::RANGE_NOT_SATISFIABLE {
            Ok(0)
        } else if status == StatusCode::PARTIAL_CONTENT || status == StatusCode::OK {
            let bytes = resp
                .bytes()
                .await
                .map_err(|e| map_reqwest_err("OneDrive 파일 본문 수신", e))?;
            Ok(copy_response_slice(status, &bytes, offset, buf))
        } else {
            Err(parse_graph_error(resp).await)
        }
    }

    async fn fetch_range_from_cdn(
        &self,
        cdn_url: &str,
        range_hdr: &str,
        offset: u64,
        buf: &mut [u8],
    ) -> BackendResult<CdnReadOutcome> {
        for attempt in 0..=self.max_retries {
            let resp = match self
                .transfer_client
                .get(cdn_url)
                .header(RANGE, range_hdr)
                .send()
                .await
            {
                Ok(r) => r,
                Err(e) => {
                    if attempt < self.max_retries && (e.is_timeout() || e.is_connect()) {
                        tokio::time::sleep(backoff_delay(attempt, None)).await;
                        continue;
                    }
                    return Err(map_reqwest_err("OneDrive CDN Range 다운로드", e));
                }
            };

            let status = resp.status();
            if matches!(
                status,
                StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN | StatusCode::GONE
            ) {
                return Ok(CdnReadOutcome::Expired);
            }
            if status == StatusCode::NOT_FOUND {
                return Ok(CdnReadOutcome::Expired);
            }
            if status == StatusCode::RANGE_NOT_SATISFIABLE {
                return Ok(CdnReadOutcome::Bytes(0));
            }
            if is_retryable_status(status) && attempt < self.max_retries {
                let retry_after = parse_retry_after(resp.headers());
                tokio::time::sleep(backoff_delay(attempt, retry_after)).await;
                continue;
            }
            if status == StatusCode::PARTIAL_CONTENT || status == StatusCode::OK {
                let bytes = resp
                    .bytes()
                    .await
                    .map_err(|e| map_reqwest_err("OneDrive CDN 본문 수신", e))?;
                return Ok(CdnReadOutcome::Bytes(copy_response_slice(
                    status, &bytes, offset, buf,
                )));
            }
            return Err(parse_graph_error(resp).await);
        }
        Err(BackendError::Timeout)
    }

    async fn create_dir_async(&self, rel_path: &str) -> BackendResult<RemoteMetadata> {
        let full_path = self.resolve_full_path(rel_path)?;
        if full_path == "/" {
            return Err(BackendError::AlreadyExists);
        }
        let (parent_full, folder_name) = Self::split_parent_and_name(&full_path)?;
        let url = self.item_action_url(parent_full, "children");

        let payload = serde_json::json!({
            "name": folder_name,
            "folder": {},
            "@microsoft.graph.conflictBehavior": "fail"
        });
        let body = serde_json::to_vec(&payload)
            .map_err(|e| BackendError::Io(format!("create_dir JSON 직렬화 실패: {e}")))?;

        let resp = self
            .send_graph_request(
                reqwest::Method::POST,
                &url,
                &[(CONTENT_TYPE.as_str(), "application/json")],
                Some(bytes::Bytes::from(body)),
            )
            .await?;

        if !resp.status().is_success() {
            return Err(parse_graph_error(resp).await);
        }
        let resp_bytes = resp
            .bytes()
            .await
            .map_err(|e| map_reqwest_err("OneDrive 폴더 생성 응답 수신", e))?;
        let item: GraphDriveItem = serde_json::from_slice(&resp_bytes).unwrap_or_default();
        Ok(item_to_remote_metadata(&item, true))
    }

    async fn remove_file_async(&self, rel_path: &str) -> BackendResult<()> {
        let full_path = self.resolve_full_path(rel_path)?;
        if full_path == "/" {
            return Err(BackendError::PermissionDenied);
        }
        let url = self.item_url(&full_path);
        let resp = self
            .send_graph_request(reqwest::Method::DELETE, &url, &[], None)
            .await?;
        if !resp.status().is_success() {
            return Err(parse_graph_error(resp).await);
        }
        self.invalidate_download_url(&full_path);
        Ok(())
    }

    async fn remove_dir_async(&self, rel_path: &str) -> BackendResult<()> {
        let full_path = self.resolve_full_path(rel_path)?;
        if full_path == "/" {
            return Err(BackendError::PermissionDenied);
        }
        // Graph DELETE on a folder deletes recursively; enforce RAW unfiltered empty-dir check first
        // so hidden OneNote notebooks, Personal Vault, remoteItems, or colon-named files are never wiped!
        if self.has_any_raw_child_async(rel_path).await? {
            return Err(BackendError::DirectoryNotEmpty);
        }
        let url = self.item_url(&full_path);
        let resp = self
            .send_graph_request(reqwest::Method::DELETE, &url, &[], None)
            .await?;
        if !resp.status().is_success() {
            return Err(parse_graph_error(resp).await);
        }
        self.invalidate_download_url(&full_path);
        Ok(())
    }

    async fn rename_async(
        &self,
        src_path: &str,
        dst_path: &str,
        overwrite: bool,
    ) -> BackendResult<Option<RemoteMetadata>> {
        if src_path == "/" || dst_path == "/" {
            return Err(BackendError::PermissionDenied);
        }
        let src_full = self.resolve_full_path(src_path)?;
        let dst_full = self.resolve_full_path(dst_path)?;
        if src_full == dst_full {
            return Ok(None);
        }

        let src_md = self.stat_async(src_path).await?;
        let same_ci = src_full.eq_ignore_ascii_case(&dst_full)
            || src_full.to_lowercase() == dst_full.to_lowercase();

        if !same_ci {
            if let Ok(dst_md) = self.stat_async(dst_path).await {
                if !overwrite {
                    return Err(BackendError::AlreadyExists);
                }
                if src_md.is_dir() || dst_md.is_dir() {
                    return Err(BackendError::PermissionDenied);
                }
                // Remove existing target file first (OneDrive Personal ignores conflictBehavior on some moves)
                self.remove_file_async(dst_path).await?;
            }
        }

        let (src_parent, _) = Self::split_parent_and_name(&src_full)?;
        let (dst_parent, dst_name) = Self::split_parent_and_name(&dst_full)?;

        let payload = if src_parent == dst_parent {
            serde_json::json!({ "name": dst_name })
        } else {
            // Fetch destination parent item ID so Microsoft Graph can move across folders
            let parent_url = format!("{}?$select=id,parentReference", self.item_url(dst_parent));
            let presp = self
                .send_graph_request(reqwest::Method::GET, &parent_url, &[], None)
                .await?;
            if !presp.status().is_success() {
                return Err(parse_graph_error(presp).await);
            }
            let pbytes = presp
                .bytes()
                .await
                .map_err(|e| map_reqwest_err("OneDrive 이동 대상 폴더 조회", e))?;
            let pitem: GraphDriveItem = serde_json::from_slice(&pbytes).map_err(|e| {
                BackendError::Io(format!("OneDrive 이동 대상 폴더 JSON 파싱 실패: {e}"))
            })?;
            let parent_id = pitem.id.filter(|s| !s.is_empty()).ok_or_else(|| {
                BackendError::Io(String::from(
                    "OneDrive 이동 대상 폴더의 item id가 응답에 없습니다.",
                ))
            })?;
            let mut parent_ref = serde_json::json!({ "id": parent_id });
            if let Some(did) = pitem
                .parent_reference
                .and_then(|pr| pr.drive_id)
                .filter(|s| !s.is_empty())
            {
                parent_ref["driveId"] = serde_json::Value::String(did);
            }
            serde_json::json!({
                "name": dst_name,
                "parentReference": parent_ref
            })
        };

        let body = serde_json::to_vec(&payload)
            .map_err(|e| BackendError::Io(format!("rename JSON 직렬화 실패: {e}")))?;
        let patch_url = format!(
            "{}?@microsoft.graph.conflictBehavior=replace",
            self.item_url(&src_full)
        );

        let resp = self
            .send_graph_request(
                reqwest::Method::PATCH,
                &patch_url,
                &[(CONTENT_TYPE.as_str(), "application/json")],
                Some(bytes::Bytes::from(body)),
            )
            .await?;

        if !resp.status().is_success() {
            return Err(parse_graph_error(resp).await);
        }

        let rbytes = resp.bytes().await.unwrap_or_default();
        let fresh_md = serde_json::from_slice::<GraphDriveItem>(&rbytes)
            .ok()
            .filter(|item| {
                item.id.is_some()
                    || item.c_tag.is_some()
                    || item.e_tag.is_some()
                    || item.last_modified_date_time.is_some()
            })
            .map(|item| {
                let is_dir = item.folder.is_some() || src_md.is_dir();
                let mut md = item_to_remote_metadata(&item, is_dir);
                if !is_dir && item.size.is_none() {
                    md.size = src_md.size;
                }
                md
            });

        self.invalidate_download_url(&src_full);
        self.invalidate_download_url(&dst_full);
        Ok(fresh_md)
    }

    async fn put_staged_file_async(
        &self,
        rel_path: &str,
        staged_path: &Path,
        expected_size: u64,
        on_progress: &(dyn Fn(u64) + Send + Sync),
    ) -> BackendResult<RemoteMetadata> {
        let full_path = self.resolve_full_path(rel_path)?;
        if full_path == "/" {
            return Err(BackendError::PermissionDenied);
        }

        let md = if expected_size <= SIMPLE_UPLOAD_MAX_BYTES {
            self.upload_simple_async(&full_path, staged_path, expected_size, on_progress)
                .await?
        } else {
            self.upload_resumable_session_async(&full_path, staged_path, expected_size, on_progress)
                .await?
        };

        self.invalidate_download_url(&full_path);
        Ok(md)
    }

    async fn upload_simple_async(
        &self,
        full_path: &str,
        staged_path: &Path,
        expected_size: u64,
        on_progress: &(dyn Fn(u64) + Send + Sync),
    ) -> BackendResult<RemoteMetadata> {
        let data = if expected_size == 0 {
            Vec::new()
        } else {
            tokio::fs::read(staged_path)
                .await
                .map_err(|e| BackendError::Io(format!("failed reading staged file: {e}")))?
        };
        let actual_len = data.len() as u64;

        let url = format!(
            "{}?@microsoft.graph.conflictBehavior=replace",
            self.item_action_url(full_path, "content")
        );
        let len_hdr = actual_len.to_string();
        let resp = self
            .send_graph_request(
                reqwest::Method::PUT,
                &url,
                &[
                    (CONTENT_TYPE.as_str(), "application/octet-stream"),
                    (CONTENT_LENGTH.as_str(), len_hdr.as_str()),
                ],
                Some(bytes::Bytes::from(data)),
            )
            .await?;

        if !resp.status().is_success() {
            return Err(parse_graph_error(resp).await);
        }
        if actual_len > 0 {
            on_progress(actual_len);
        }

        let bytes = resp.bytes().await.unwrap_or_default();
        if let Ok(item) = serde_json::from_slice::<GraphDriveItem>(&bytes) {
            return Ok(item_to_remote_metadata(&item, false));
        }

        let now = now_filetime();
        Ok(RemoteMetadata {
            kind: EntryKind::File,
            size: actual_len,
            read_only: false,
            creation_time: now,
            last_access_time: now,
            last_write_time: now,
            etag: None,
        })
    }

    async fn upload_resumable_session_async(
        &self,
        full_path: &str,
        staged_path: &Path,
        expected_size: u64,
        on_progress: &(dyn Fn(u64) + Send + Sync),
    ) -> BackendResult<RemoteMetadata> {
        let (_, file_name) = Self::split_parent_and_name(full_path)?;
        let session_url = self.item_action_url(full_path, "createUploadSession");
        let req_payload = serde_json::json!({
            "item": {
                "@microsoft.graph.conflictBehavior": "replace",
                "name": file_name
            }
        });
        let req_bytes = serde_json::to_vec(&req_payload)
            .map_err(|e| BackendError::Io(format!("createUploadSession JSON 직렬화 실패: {e}")))?;

        let sresp = self
            .send_graph_request(
                reqwest::Method::POST,
                &session_url,
                &[(CONTENT_TYPE.as_str(), "application/json")],
                Some(bytes::Bytes::from(req_bytes)),
            )
            .await?;

        if !sresp.status().is_success() {
            return Err(parse_graph_error(sresp).await);
        }
        let sbytes = sresp
            .bytes()
            .await
            .map_err(|e| map_reqwest_err("OneDrive 업로드 세션 응답 수신", e))?;
        let session: GraphUploadSession = serde_json::from_slice(&sbytes).map_err(|e| {
            BackendError::Io(format!("OneDrive 업로드 세션 JSON 파싱 실패: {e}"))
        })?;
        if session.upload_url.is_empty() {
            return Err(BackendError::Io(String::from(
                "OneDrive 업로드 세션 응답에 uploadUrl이 비어 있습니다.",
            )));
        }

        let mut file = tokio::fs::File::open(staged_path)
            .await
            .map_err(|e| BackendError::Io(format!("failed opening staged file: {e}")))?;
        let total_size = file
            .metadata()
            .await
            .map(|m| m.len())
            .unwrap_or(expected_size);
        if total_size == 0 {
            let _ = self.transfer_client.delete(&session.upload_url).send().await;
            return self
                .upload_simple_async(full_path, staged_path, 0, on_progress)
                .await;
        }

        let chunk_cap = self.upload_chunk_bytes.max(320 * 1024);
        let mut offset = 0u64;

        while offset < total_size {
            let want = ((total_size - offset) as usize).min(chunk_cap);
            let mut chunk_buf = vec![0u8; want];
            let mut filled = 0usize;
            while filled < want {
                match file.read(&mut chunk_buf[filled..want]).await {
                    Ok(0) => break,
                    Ok(n) => filled += n,
                    Err(e) => {
                        let _ = self.transfer_client.delete(&session.upload_url).send().await;
                        return Err(BackendError::Io(format!("staged file read error: {e}")));
                    }
                }
            }
            if filled == 0 {
                break;
            }
            chunk_buf.truncate(filled);

            // Zero-copy conversion (`Bytes::from(Vec<u8>)`) halves peak upload RAM and avoids
            // a 6.25 MiB `memcpy` per chunk.
            let chunk_bytes = bytes::Bytes::from(chunk_buf);
            let chunk_end = offset + filled as u64 - 1;
            let content_range = format!("bytes {offset}-{chunk_end}/{total_size}");

            let resp = self
                .put_upload_fragment(&session.upload_url, &content_range, chunk_bytes)
                .await;

            let resp = match resp {
                Ok(r) => r,
                Err(e) => {
                    let _ = self.transfer_client.delete(&session.upload_url).send().await;
                    return Err(e);
                }
            };

            let status = resp.status();
            offset += filled as u64;
            on_progress(offset);
            let is_final_chunk = offset >= total_size;

            match status {
                StatusCode::ACCEPTED => {
                    // Intermediate fragment accepted; continue streaming next chunk.
                }
                StatusCode::OK if !is_final_chunk => {
                    // Defensive: continue streaming if a server responds 200 OK on an intermediate chunk.
                }
                StatusCode::OK | StatusCode::CREATED => {
                    // Microsoft Graph returns `201 Created` for new files and `200 OK` when
                    // overwriting an existing file — BOTH represent successful completion!
                    let rbytes = resp.bytes().await.unwrap_or_default();
                    if let Ok(item) = serde_json::from_slice::<GraphDriveItem>(&rbytes) {
                        return Ok(item_to_remote_metadata(&item, false));
                    }
                    let now = now_filetime();
                    return Ok(RemoteMetadata {
                        kind: EntryKind::File,
                        size: total_size,
                        read_only: false,
                        creation_time: now,
                        last_access_time: now,
                        last_write_time: now,
                        etag: None,
                    });
                }
                _ => {
                    let err = parse_graph_error(resp).await;
                    let _ = self.transfer_client.delete(&session.upload_url).send().await;
                    return Err(err);
                }
            }
        }

        // Defensive fallback if the final chunk responded with 202 and completed silently
        match self.stat_async(&full_path_to_rel(&self.base_root, full_path)).await {
            Ok(md) => Ok(md),
            Err(_) => {
                let now = now_filetime();
                Ok(RemoteMetadata {
                    kind: EntryKind::File,
                    size: total_size,
                    read_only: false,
                    creation_time: now,
                    last_access_time: now,
                    last_write_time: now,
                    etag: None,
                })
            }
        }
    }

    async fn put_upload_fragment(
        &self,
        upload_url: &str,
        content_range: &str,
        chunk: bytes::Bytes,
    ) -> BackendResult<reqwest::Response> {
        // Microsoft Graph upload sessions carry their own pre-authenticated URL and MUST NOT
        // include an `Authorization: Bearer` header.
        for attempt in 0..=self.max_retries {
            let resp = match self
                .transfer_client
                .put(upload_url)
                .header(CONTENT_LENGTH, chunk.len())
                .header(CONTENT_RANGE, content_range)
                .body(chunk.clone())
                .send()
                .await
            {
                Ok(r) => r,
                Err(e) => {
                    if attempt < self.max_retries && (e.is_timeout() || e.is_connect()) {
                        tokio::time::sleep(backoff_delay(attempt, None)).await;
                        continue;
                    }
                    return Err(map_reqwest_err("OneDrive 청크 업로드", e));
                }
            };

            if is_retryable_status(resp.status()) && attempt < self.max_retries {
                let retry_after = parse_retry_after(resp.headers());
                tokio::time::sleep(backoff_delay(attempt, retry_after)).await;
                continue;
            }
            return Ok(resp);
        }
        Err(BackendError::Timeout)
    }
}

impl StorageBackend for OneDriveBackend {
    fn write_strategy(&self) -> WriteStrategy {
        WriteStrategy::StageAndUpload
    }

    fn space_info(&self) -> BackendResult<BackendSpace> {
        {
            let guard = self
                .cached_space
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(ref cached) = *guard {
                if cached.fetched_at.elapsed() < SPACE_INFO_CACHE_TTL {
                    return Ok(cached.space);
                }
            }
        }
        self.rt.block_on(self.fetch_drive_quota_async())
    }

    fn invalidate_space_cache(&self) {
        *self
            .cached_space
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = None;
    }

    fn stat(&self, rel_path: &str) -> BackendResult<RemoteMetadata> {
        self.rt.block_on(self.stat_async(rel_path))
    }

    fn list_dir(&self, rel_path: &str) -> BackendResult<Vec<RemoteEntry>> {
        self.rt.block_on(self.list_dir_async(rel_path))
    }

    fn read_at(&self, rel_path: &str, offset: u64, buf: &mut [u8]) -> BackendResult<usize> {
        self.rt.block_on(self.read_at_async(rel_path, offset, buf))
    }

    fn create_dir(&self, rel_path: &str) -> BackendResult<RemoteMetadata> {
        self.rt.block_on(self.create_dir_async(rel_path))
    }

    fn remove_file(&self, rel_path: &str) -> BackendResult<()> {
        self.rt.block_on(self.remove_file_async(rel_path))
    }

    fn remove_dir(&self, rel_path: &str) -> BackendResult<()> {
        self.rt.block_on(self.remove_dir_async(rel_path))
    }

    fn is_dir_empty_for_delete(&self, rel_path: &str) -> BackendResult<bool> {
        self.rt
            .block_on(self.has_any_raw_child_async(rel_path))
            .map(|has_child| !has_child)
    }

    fn rename(&self, src_path: &str, dst_path: &str, overwrite: bool) -> BackendResult<()> {
        self.rt
            .block_on(self.rename_async(src_path, dst_path, overwrite))
            .map(|_| ())
    }

    fn rename_with_lock_returning_meta(
        &self,
        src_path: &str,
        dst_path: &str,
        overwrite: bool,
        _src_token: Option<&str>,
        _dst_token: Option<&str>,
    ) -> BackendResult<Option<RemoteMetadata>> {
        self.rt
            .block_on(self.rename_async(src_path, dst_path, overwrite))
    }

    fn put_staged_file(
        &self,
        rel_path: &str,
        staged_path: &Path,
        expected_size: u64,
    ) -> BackendResult<RemoteMetadata> {
        self.put_staged_file_with_progress(rel_path, staged_path, expected_size, None, None, &|_| {})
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
        self.rt.block_on(self.put_staged_file_async(
            rel_path,
            staged_path,
            expected_size,
            on_progress,
        ))
    }
}

enum CdnReadOutcome {
    Bytes(usize),
    Expired,
}

fn copy_response_slice(status: StatusCode, bytes: &[u8], offset: u64, buf: &mut [u8]) -> usize {
    if status == StatusCode::OK && offset > 0 {
        // Server ignored the `Range` header and returned the whole file from byte 0
        let start = usize::try_from(offset).unwrap_or(bytes.len());
        if start >= bytes.len() {
            return 0;
        }
        let slice = &bytes[start..];
        let n = slice.len().min(buf.len());
        buf[..n].copy_from_slice(&slice[..n]);
        n
    } else {
        let n = bytes.len().min(buf.len());
        buf[..n].copy_from_slice(&bytes[..n]);
        n
    }
}

fn full_path_to_rel(base_root: &str, full_path: &str) -> String {
    if base_root == "/" {
        full_path.to_string()
    } else if let Some(rest) = full_path.strip_prefix(base_root) {
        if rest.is_empty() {
            String::from("/")
        } else {
            rest.to_string()
        }
    } else {
        full_path.to_string()
    }
}

// ─── Microsoft Graph & Entra JSON Models (Permissive / Personal-Safe) ────────

#[derive(Debug, Deserialize)]
struct EntraTokenResponse {
    #[serde(default)]
    access_token: Option<String>,
    #[serde(default)]
    refresh_token: Option<String>,
    #[serde(default)]
    expires_in: Option<u64>,
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    error_description: Option<String>,
}

#[derive(Debug, Deserialize)]
struct GraphErrorEnvelope {
    error: GraphErrorDetail,
}

#[derive(Debug, Deserialize)]
struct GraphErrorDetail {
    #[serde(default)]
    code: String,
    #[serde(default)]
    message: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GraphDrive {
    #[serde(default)]
    #[allow(dead_code)]
    id: Option<String>,
    #[serde(default)]
    quota: Option<GraphQuota>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GraphQuota {
    #[serde(default)]
    total: Option<u64>,
    #[serde(default)]
    remaining: Option<u64>,
    #[serde(default)]
    used: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct GraphChildrenPage {
    #[serde(rename = "@odata.nextLink", default)]
    next_link: Option<String>,
    #[serde(default)]
    value: Vec<GraphDriveItem>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GraphDriveItem {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    size: Option<i64>,
    #[serde(default)]
    c_tag: Option<String>,
    #[serde(default)]
    e_tag: Option<String>,
    #[serde(default)]
    created_date_time: Option<String>,
    #[serde(default)]
    last_modified_date_time: Option<String>,
    #[serde(default)]
    file_system_info: Option<GraphFileSystemInfo>,
    #[serde(default)]
    parent_reference: Option<GraphParentReference>,
    #[serde(default)]
    folder: Option<serde_json::Value>,
    #[serde(default)]
    file: Option<serde_json::Value>,
    #[serde(default)]
    package: Option<serde_json::Value>,
    #[serde(default)]
    remote_item: Option<serde_json::Value>,
    #[serde(default)]
    special_folder: Option<GraphSpecialFolder>,
    #[serde(default)]
    deleted: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GraphFileSystemInfo {
    #[serde(default)]
    created_date_time: Option<String>,
    #[serde(default)]
    last_modified_date_time: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GraphParentReference {
    #[serde(default)]
    drive_id: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GraphSpecialFolder {
    #[serde(default)]
    name: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GraphUploadSession {
    #[serde(default)]
    upload_url: String,
}

/// Identifies OneDrive Personal / Graph virtual items that cannot be opened via standard
/// `/me/drive/root:/path` file operations (Personal Vault, OneNote packages, remote shortcuts).
fn is_unsupported_special_item(item: &GraphDriveItem) -> bool {
    if item.package.is_some() || item.remote_item.is_some() {
        return true;
    }
    if let Some(ref sf) = item.special_folder {
        if sf
            .name
            .as_deref()
            .is_some_and(|n| n.eq_ignore_ascii_case("vault"))
        {
            return true;
        }
    }
    false
}

fn item_to_remote_metadata(item: &GraphDriveItem, is_dir: bool) -> RemoteMetadata {
    let now = now_filetime();
    let mtime = item
        .file_system_info
        .as_ref()
        .and_then(|fsi| fsi.last_modified_date_time.as_deref())
        .and_then(parse_rfc3339_to_filetime)
        .or_else(|| {
            item.last_modified_date_time
                .as_deref()
                .and_then(parse_rfc3339_to_filetime)
        })
        .unwrap_or(now);

    let ctime = item
        .file_system_info
        .as_ref()
        .and_then(|fsi| fsi.created_date_time.as_deref())
        .and_then(parse_rfc3339_to_filetime)
        .or_else(|| {
            item.created_date_time
                .as_deref()
                .and_then(parse_rfc3339_to_filetime)
        })
        .unwrap_or(mtime);

    let size = if is_dir {
        0
    } else {
        item.size.unwrap_or(0).max(0) as u64
    };

    // For files, Microsoft Graph `cTag` tracks file CONTENT changes only (immune to rename,
    // metadata property edits, and SharePoint background antivirus/indexing bumps), whereas
    // `eTag` changes on metadata-only mutations. Prefer `cTag` for files and fall back to `eTag`.
    let content_tag = if is_dir {
        item.e_tag.clone().filter(|s| !s.is_empty())
    } else {
        item.c_tag
            .clone()
            .filter(|s| !s.is_empty())
            .or_else(|| item.e_tag.clone().filter(|s| !s.is_empty()))
    };

    RemoteMetadata {
        kind: if is_dir {
            EntryKind::Directory
        } else {
            EntryKind::File
        },
        size,
        read_only: false,
        creation_time: ctime,
        last_access_time: mtime,
        last_write_time: mtime,
        etag: content_tag,
    }
}

// ─── Error Mapping, Retry Helpers & RFC 3339 Timestamp Parser ────────────────

fn is_retryable_status(status: StatusCode) -> bool {
    matches!(
        status,
        StatusCode::TOO_MANY_REQUESTS
            | StatusCode::INTERNAL_SERVER_ERROR
            | StatusCode::BAD_GATEWAY
            | StatusCode::SERVICE_UNAVAILABLE
            | StatusCode::GATEWAY_TIMEOUT
    )
}

fn parse_retry_after(headers: &http::HeaderMap) -> Option<Duration> {
    let val = headers.get(RETRY_AFTER)?.to_str().ok()?.trim();
    let secs: u64 = val.parse().ok()?;
    Some(Duration::from_secs(secs.clamp(1, 15)))
}

fn backoff_delay(attempt: usize, retry_after: Option<Duration>) -> Duration {
    if let Some(d) = retry_after {
        return d;
    }
    let ms = 300u64.saturating_mul(1u64 << attempt.min(4));
    Duration::from_millis(ms.min(5_000))
}

fn summarize_oauth_description(raw: &str) -> String {
    let single_line = raw.replace(['\r', '\n'], " ");
    let trimmed = single_line.trim();
    // Strip noisy Microsoft Trace/Correlation UUID suffix while keeping the core AADSTS reason.
    let core = trimmed
        .split(" Trace ID:")
        .next()
        .unwrap_or(trimmed)
        .trim();
    if core.chars().count() > 220 {
        let mut s: String = core.chars().take(217).collect();
        s.push_str("...");
        s
    } else {
        core.to_string()
    }
}

fn map_reqwest_err(context: &str, err: reqwest::Error) -> BackendError {
    if err.is_timeout() {
        BackendError::Timeout
    } else {
        BackendError::Io(format!("{context} 실패: {err}"))
    }
}

async fn parse_graph_error(resp: reqwest::Response) -> BackendError {
    let status = resp.status();
    let body = resp.bytes().await.unwrap_or_default();
    let (code, message) = match serde_json::from_slice::<GraphErrorEnvelope>(&body) {
        Ok(env) => (env.error.code, env.error.message),
        Err(_) => {
            let text = String::from_utf8_lossy(&body).trim().to_string();
            let snippet: String = text.chars().take(180).collect();
            (String::new(), snippet)
        }
    };
    let code_lc = code.to_ascii_lowercase();

    match status {
        StatusCode::NOT_FOUND => BackendError::NotFound,
        StatusCode::CONFLICT if code_lc == "namealreadyexists" => BackendError::AlreadyExists,
        StatusCode::PRECONDITION_FAILED => BackendError::Conflict(format_graph_msg(status, &code, &message)),
        StatusCode::LOCKED => BackendError::Locked { owner: None },
        StatusCode::INSUFFICIENT_STORAGE => BackendError::DiskFull,
        StatusCode::TOO_MANY_REQUESTS => BackendError::Timeout,
        StatusCode::FORBIDDEN => {
            if code_lc == "quotalimitreached" {
                BackendError::DiskFull
            } else if message.is_empty() && code.is_empty() {
                BackendError::PermissionDenied
            } else {
                BackendError::Io(format_graph_msg(status, &code, &message))
            }
        }
        StatusCode::UNAUTHORIZED => BackendError::Io(format_graph_msg(status, &code, &message)),
        _ => {
            if code_lc == "itemnotfound" {
                BackendError::NotFound
            } else if code_lc == "namealreadyexists" {
                BackendError::AlreadyExists
            } else if code_lc == "quotalimitreached" {
                BackendError::DiskFull
            } else {
                BackendError::Io(format_graph_msg(status, &code, &message))
            }
        }
    }
}

fn format_graph_msg(status: StatusCode, code: &str, message: &str) -> String {
    match (code.is_empty(), message.is_empty()) {
        (false, false) => format!("OneDrive Graph HTTP {} ({code}): {message}", status.as_u16()),
        (false, true) => format!("OneDrive Graph HTTP {} ({code})", status.as_u16()),
        (true, false) => format!("OneDrive Graph HTTP {}: {message}", status.as_u16()),
        (true, true) => format!("OneDrive Graph HTTP {}", status.as_u16()),
    }
}

/// Parses an RFC 3339 / ISO 8601 timestamp (e.g. `"2026-12-26T12:34:56.789Z"` or `"+09:00"`)
/// into a Windows `FILETIME` (100-nanosecond intervals since 1601-01-01 UTC).
pub(crate) fn parse_rfc3339_to_filetime(s: &str) -> Option<u64> {
    let b = s.trim().as_bytes();
    if b.len() < 20 || b[4] != b'-' || b[7] != b'-' || (b[10] != b'T' && b[10] != b't') || b[13] != b':' || b[16] != b':' {
        return None;
    }
    let year: i64 = core::str::from_utf8(&b[0..4]).ok()?.parse().ok()?;
    let month: u32 = core::str::from_utf8(&b[5..7]).ok()?.parse().ok()?;
    let day: u32 = core::str::from_utf8(&b[8..10]).ok()?.parse().ok()?;
    let hour: i64 = core::str::from_utf8(&b[11..13]).ok()?.parse().ok()?;
    let min: i64 = core::str::from_utf8(&b[14..16]).ok()?.parse().ok()?;
    let sec: i64 = core::str::from_utf8(&b[17..19]).ok()?.parse().ok()?;

    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&min)
        || !(0..=60).contains(&sec)
    {
        return None;
    }

    let mut idx = 19usize;
    let mut subsec_100ns: i128 = 0;
    if idx < b.len() && b[idx] == b'.' {
        idx += 1;
        let frac_start = idx;
        while idx < b.len() && b[idx].is_ascii_digit() {
            idx += 1;
        }
        let frac_digits = &b[frac_start..idx];
        // Scale fractional seconds to 7 decimal places (100ns ticks)
        let mut scale: i128 = 1_000_000;
        for &d in frac_digits.iter().take(7) {
            subsec_100ns += i128::from(d - b'0') * scale;
            scale /= 10;
        }
    }

    let tz_offset_secs: i64 = if idx < b.len() && (b[idx] == b'Z' || b[idx] == b'z') {
        0
    } else if idx + 6 <= b.len() && (b[idx] == b'+' || b[idx] == b'-') && b[idx + 3] == b':' {
        let sign = if b[idx] == b'+' { 1i64 } else { -1i64 };
        let tzh: i64 = core::str::from_utf8(&b[idx + 1..idx + 3]).ok()?.parse().ok()?;
        let tzm: i64 = core::str::from_utf8(&b[idx + 4..idx + 6]).ok()?.parse().ok()?;
        sign * (tzh * 3600 + tzm * 60)
    } else {
        return None;
    };

    let days = days_from_civil(year, month, day);
    let unix_secs: i128 = i128::from(days) * 86_400
        + i128::from(hour) * 3_600
        + i128::from(min) * 60
        + i128::from(sec)
        - i128::from(tz_offset_secs);
    let ft = FILETIME_EPOCH_DIFF_100NS + unix_secs * 10_000_000 + subsec_100ns;
    u64::try_from(ft).ok()
}

/// Howard Hinnant's civil-date to days-since-1970-01-01 algorithm.
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = year - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let m = i64::from(month);
    let d = i64::from(day);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn rfc3339_timestamp_parser_handles_utc_fractions_leap_day_and_offsets() {
        assert_eq!(
            parse_rfc3339_to_filetime("1970-01-01T00:00:00Z"),
            Some(116_444_736_000_000_000)
        );
        assert_eq!(
            parse_rfc3339_to_filetime("1970-01-01T09:00:00+09:00"),
            Some(116_444_736_000_000_000)
        );
        assert_eq!(
            parse_rfc3339_to_filetime("1970-01-01T00:00:01.5Z"),
            Some(116_444_736_015_000_000)
        );
        // Leap day 2024-02-29 vs 2024-03-01 differs by exactly 86400s
        let t1 = parse_rfc3339_to_filetime("2024-02-29T00:00:00Z").unwrap();
        let t2 = parse_rfc3339_to_filetime("2024-03-01T00:00:00Z").unwrap();
        assert_eq!(t2 - t1, 86_400 * 10_000_000);
        assert_eq!(parse_rfc3339_to_filetime("not-a-date"), None);
    }

    // ─── In-Process Mock Microsoft Entra + Graph + CDN Server ────────────

    struct MockOneDriveServer {
        files: BTreeMap<String, Vec<u8>>,
        dirs: BTreeSet<String>,
        active_access_token: String,
        active_refresh_token: String,
        expect_public_client: bool,
        refresh_requests: usize,
        last_refresh_form: HashMap<String, String>,
        graph_content_redirects: usize,
        cdn_range_requests: usize,
        cdn_saw_auth_header: bool,
        upload_sessions: HashMap<String, (String, Vec<u8>)>,
        upload_session_chunks: usize,
        fail_next_quota_429: usize,
        expire_next_token_401: bool,
        include_personal_special_items: bool,
        reject_item_select_400: bool,
        select_400_count: usize,
    }

    impl Default for MockOneDriveServer {
        fn default() -> Self {
            let mut dirs = BTreeSet::new();
            dirs.insert(String::from("/"));
            Self {
                files: BTreeMap::new(),
                dirs,
                active_access_token: String::from("access-v1"),
                active_refresh_token: String::from("M.C501_BAY.0.U.-initial+token/abc="),
                expect_public_client: true,
                refresh_requests: 0,
                last_refresh_form: HashMap::new(),
                graph_content_redirects: 0,
                cdn_range_requests: 0,
                cdn_saw_auth_header: false,
                upload_sessions: HashMap::new(),
                upload_session_chunks: 0,
                fail_next_quota_429: 0,
                expire_next_token_401: false,
                include_personal_special_items: true,
                reject_item_select_400: false,
                select_400_count: 0,
            }
        }
    }

    async fn read_http_req(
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
        let head = String::from_utf8_lossy(&raw[..header_end - 4]);
        let mut lines = head.lines();
        let first = lines.next()?;
        let mut parts = first.split_whitespace();
        let method = parts.next()?.to_string();
        let target = parts.next()?.to_string();
        let mut headers = HashMap::new();
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
            }
        }
        let cl: usize = headers
            .get("content-length")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        let mut body = raw[header_end..].to_vec();
        while body.len() < cl {
            let n = sock.read(&mut buf).await.ok()?;
            if n == 0 {
                break;
            }
            body.extend_from_slice(&buf[..n]);
        }
        body.truncate(cl);
        Some((method, target, headers, body))
    }

    async fn send_http_resp(
        sock: &mut tokio::net::TcpStream,
        status: u16,
        reason: &str,
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> std::io::Result<()> {
        let mut head = format!(
            "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n",
            body.len()
        );
        for (k, v) in headers {
            head.push_str(&format!("{k}: {v}\r\n"));
        }
        head.push_str("\r\n");
        sock.write_all(head.as_bytes()).await?;
        if !body.is_empty() {
            sock.write_all(body).await?;
        }
        sock.flush().await
    }

    fn decode_graph_rel_from_target(path_only: &str) -> (String, Option<&str>) {
        // Strip `/v1.0/me/drive/root`
        let tail = path_only.strip_prefix("/v1.0/me/drive/root").unwrap_or("");
        if tail.is_empty() {
            return (String::from("/"), None);
        }
        if let Some(action) = tail.strip_prefix('/') {
            return (String::from("/"), Some(action));
        }
        if let Some(after_colon) = tail.strip_prefix(":/") {
            if let Some((enc_path, action)) = after_colon.split_once(":/") {
                let dec = percent_encoding::percent_decode_str(enc_path)
                    .decode_utf8_lossy()
                    .into_owned();
                return (format!("/{dec}"), Some(action));
            }
            let clean = after_colon.trim_end_matches(':');
            let dec = percent_encoding::percent_decode_str(clean)
                .decode_utf8_lossy()
                .into_owned();
            return (format!("/{dec}"), None);
        }
        (String::from("/"), None)
    }

    async fn spawn_mock_onedrive() -> (String, String, Arc<Mutex<MockOneDriveServer>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let base_origin = format!("http://127.0.0.1:{port}");
        let graph_base = format!("{base_origin}/v1.0/me/drive");
        let token_ep = format!("{base_origin}/common/oauth2/v2.0/token");

        let state = Arc::new(Mutex::new(MockOneDriveServer::default()));
        let state_bg = state.clone();
        let origin_bg = base_origin.clone();

        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let st = state_bg.clone();
                let origin = origin_bg.clone();
                tokio::spawn(async move {
                    let Some((method, target, headers, body)) = read_http_req(&mut sock).await
                    else {
                        return;
                    };
                    let (path_only, query) = target
                        .split_once('?')
                        .map_or((target.as_str(), ""), |(p, q)| (p, q));

                    // 1. Mock Microsoft Entra `/common/oauth2/v2.0/token`
                    if path_only == "/common/oauth2/v2.0/token" && method == "POST" {
                        let form: HashMap<String, String> =
                            url::form_urlencoded::parse(&body).into_owned().collect();
                        let (status, json) = {
                            let mut s = st.lock().unwrap();
                            s.refresh_requests += 1;
                            s.last_refresh_form = form.clone();
                            if s.expect_public_client && form.contains_key("client_secret") {
                                // Enforce real Microsoft Entra AADSTS700025 behavior!
                                (
                                    400u16,
                                    serde_json::json!({
                                        "error": "invalid_request",
                                        "error_description": "AADSTS700025: Client is public so neither 'client_assertion' nor 'client_secret' should be presented. Trace ID: mock-trace"
                                    })
                                    .to_string(),
                                )
                            } else if form.get("refresh_token").map(String::as_str)
                                != Some(s.active_refresh_token.as_str())
                            {
                                (
                                    400u16,
                                    serde_json::json!({
                                        "error": "invalid_grant",
                                        "error_description": "AADSTS70008: Refresh token invalid."
                                    })
                                    .to_string(),
                                )
                            } else {
                                let n = s.refresh_requests;
                                s.active_access_token = format!("access-refreshed-{n}");
                                s.active_refresh_token = format!("refresh-rotated-{n}");
                                (
                                    200u16,
                                    serde_json::json!({
                                        "token_type": "Bearer",
                                        "expires_in": 3600,
                                        "access_token": s.active_access_token,
                                        "refresh_token": s.active_refresh_token
                                    })
                                    .to_string(),
                                )
                            }
                        };
                        let reason = if status == 200 { "OK" } else { "Bad Request" };
                        let _ = send_http_resp(
                            &mut sock,
                            status,
                            reason,
                            &[("Content-Type", "application/json")],
                            json.as_bytes(),
                        )
                        .await;
                        return;
                    }

                    // 2. Mock Pre-Authenticated CDN Download Endpoint (`/cdn/download/...`)
                    if let Some(enc_file) = path_only.strip_prefix("/cdn/download/") {
                        let file_path = format!(
                            "/{}",
                            percent_encoding::percent_decode_str(enc_file).decode_utf8_lossy()
                        );
                        let (data_opt, saw_auth) = {
                            let mut s = st.lock().unwrap();
                            s.cdn_range_requests += 1;
                            let saw_auth = headers.contains_key("authorization");
                            if saw_auth {
                                s.cdn_saw_auth_header = true;
                            }
                            (s.files.get(&file_path).cloned(), saw_auth)
                        };
                        if saw_auth {
                            let _ = send_http_resp(&mut sock, 400, "Bad Request", &[], b"auth leaked to cdn").await;
                            return;
                        }
                        match data_opt {
                            Some(data) => {
                                if let Some(rh) = headers.get("range").and_then(|v| v.strip_prefix("bytes=")) {
                                    if let Some((a, b)) = rh.split_once('-') {
                                        let start: usize = a.parse().unwrap_or(0);
                                        if start >= data.len() {
                                            let _ = send_http_resp(&mut sock, 416, "Range Not Satisfiable", &[], b"").await;
                                            return;
                                        }
                                        let end = b.parse::<usize>().unwrap_or(data.len() - 1).min(data.len() - 1);
                                        let cr = format!("bytes {start}-{end}/{}", data.len());
                                        let _ = send_http_resp(
                                            &mut sock,
                                            206,
                                            "Partial Content",
                                            &[("Content-Range", cr.as_str())],
                                            &data[start..=end],
                                        )
                                        .await;
                                        return;
                                    }
                                }
                                let _ = send_http_resp(&mut sock, 200, "OK", &[], &data).await;
                            }
                            None => {
                                let _ = send_http_resp(&mut sock, 404, "Not Found", &[], b"").await;
                            }
                        }
                        return;
                    }

                    // 3. Mock Pre-Authenticated Upload Session Endpoint (`/upload/session/{id}`)
                    if let Some(sid) = path_only.strip_prefix("/upload/session/") {
                        if headers.contains_key("authorization") {
                            let _ = send_http_resp(
                                &mut sock,
                                401,
                                "Unauthorized",
                                &[],
                                br#"{"error":{"code":"unauthenticated","message":"Do not send Authorization to uploadUrl"}}"#,
                            )
                            .await;
                            return;
                        }
                        if method == "DELETE" {
                            st.lock().unwrap().upload_sessions.remove(sid);
                            let _ = send_http_resp(&mut sock, 204, "No Content", &[], b"").await;
                            return;
                        }
                        if method == "PUT" {
                            let cr = headers.get("content-range").cloned().unwrap_or_default();
                            // Format: `bytes start-end/total`
                            let spec = cr.strip_prefix("bytes ").unwrap_or("");
                            let (range_part, total_str) = spec.split_once('/').unwrap_or(("0-0", "0"));
                            let (s_str, e_str) = range_part.split_once('-').unwrap_or(("0", "0"));
                            let start: usize = s_str.parse().unwrap_or(0);
                            let end: usize = e_str.parse().unwrap_or(0);
                            let total: usize = total_str.parse().unwrap_or(0);

                            let resp_opt = {
                                let mut s = st.lock().unwrap();
                                s.upload_session_chunks += 1;
                                if let Some((target_path, acc)) = s.upload_sessions.get_mut(sid) {
                                    if acc.len() < end + 1 {
                                        acc.resize(end + 1, 0);
                                    }
                                    acc[start..=end].copy_from_slice(&body);
                                    if end + 1 >= total {
                                        let path_done = target_path.clone();
                                        let final_bytes = acc.clone();
                                        let existed = s.files.contains_key(&path_done);
                                        s.files.insert(path_done.clone(), final_bytes);
                                        s.upload_sessions.remove(sid);
                                        let name = path_done.rsplit('/').next().unwrap_or("file");
                                        // Return `200 OK` on overwrite and `201 Created` on new file!
                                        let st_code = if existed { 200u16 } else { 201u16 };
                                        Some((
                                            st_code,
                                            serde_json::json!({
                                                "id": format!("id:{path_done}"),
                                                "name": name,
                                                "size": total,
                                                "eTag": format!("\"etag-{total}\""),
                                                "lastModifiedDateTime": "2026-12-26T12:00:00Z",
                                                "file": {}
                                            })
                                            .to_string(),
                                        ))
                                    } else {
                                        Some((
                                            202u16,
                                            serde_json::json!({
                                                "nextExpectedRanges": [format!("{}-", end + 1)]
                                            })
                                            .to_string(),
                                        ))
                                    }
                                } else {
                                    None
                                }
                            };
                            let Some((status, resp_body)) = resp_opt else {
                                let _ = send_http_resp(&mut sock, 404, "Not Found", &[], b"").await;
                                return;
                            };
                            let reason = match status {
                                200 => "OK",
                                201 => "Created",
                                _ => "Accepted",
                            };
                            let _ = send_http_resp(
                                &mut sock,
                                status,
                                reason,
                                &[("Content-Type", "application/json")],
                                resp_body.as_bytes(),
                            )
                            .await;
                            return;
                        }
                    }

                    // 4. All Graph API endpoints require valid `Authorization: Bearer <active>`
                    let auth_ok = {
                        let mut s = st.lock().unwrap();
                        if s.expire_next_token_401 {
                            s.expire_next_token_401 = false;
                            false
                        } else {
                            let expected = format!("Bearer {}", s.active_access_token);
                            headers.get("authorization").map(String::as_str) == Some(expected.as_str())
                        }
                    };
                    if !auth_ok {
                        let _ = send_http_resp(
                            &mut sock,
                            401,
                            "Unauthorized",
                            &[("Content-Type", "application/json")],
                            br#"{"error":{"code":"InvalidAuthenticationToken","message":"Access token has expired."}}"#,
                        )
                        .await;
                        return;
                    }

                    // 4a. Drive quota (`GET /v1.0/me/drive`)
                    if path_only == "/v1.0/me/drive" && method == "GET" {
                        let throttled = {
                            let mut s = st.lock().unwrap();
                            if s.fail_next_quota_429 > 0 {
                                s.fail_next_quota_429 -= 1;
                                true
                            } else {
                                false
                            }
                        };
                        if throttled {
                            let _ = send_http_resp(
                                &mut sock,
                                429,
                                "Too Many Requests",
                                &[("Retry-After", "1")],
                                br#"{"error":{"code":"activityLimitReached","message":"Throttled"}}"#,
                            )
                            .await;
                            return;
                        }
                        let resp = serde_json::json!({
                            "id": "mock-drive-id",
                            "quota": { "total": 1_099_511_627_776u64, "used": 100_000_000u64, "remaining": 1_099_411_627_776u64 }
                        })
                        .to_string();
                        let _ = send_http_resp(&mut sock, 200, "OK", &[("Content-Type", "application/json")], resp.as_bytes()).await;
                        return;
                    }

                    // 4b. DriveItem endpoints under `/v1.0/me/drive/root...`
                    let (rel_path, action) = decode_graph_rel_from_target(path_only);
                    if method == "GET" && query.contains("$select=") {
                        let reject = {
                            let mut s = st.lock().unwrap();
                            if s.reject_item_select_400 {
                                s.select_400_count += 1;
                                true
                            } else {
                                false
                            }
                        };
                        if reject {
                            let _ = send_http_resp(
                                &mut sock,
                                400,
                                "Bad Request",
                                &[("Content-Type", "application/json")],
                                br#"{"error":{"code":"invalidRequest","message":"Unsupported $select facet"}}"#,
                            )
                            .await;
                            return;
                        }
                    }
                    match (method.as_str(), action) {
                        ("GET", Some("children")) => {
                            let page_token = query.contains("page=2");
                            let json = {
                                let s = st.lock().unwrap();
                                if !s.dirs.contains(&rel_path) {
                                    None
                                } else {
                                    let prefix = if rel_path == "/" {
                                        String::from("/")
                                    } else {
                                        format!("{rel_path}/")
                                    };
                                    let mut items = Vec::new();
                                    if !page_token {
                                        // Inject realistic Personal OneDrive special/tricky entries in root!
                                        if rel_path == "/" && s.include_personal_special_items {
                                            // Personal Vault (no eTag, specialFolder: vault)
                                            items.push(serde_json::json!({
                                                "id": "vault-id",
                                                "name": "Personal Vault",
                                                "specialFolder": { "name": "vault" },
                                                "folder": { "childCount": 0 }
                                            }));
                                            // OneNote package (package facet, no file/mimeType)
                                            items.push(serde_json::json!({
                                                "id": "onenote-id",
                                                "name": "My Notebook",
                                                "package": { "type": "oneNote" },
                                                "folder": { "childCount": 0 }
                                            }));
                                            // Shared remoteItem shortcut (no file/folder facet)
                                            items.push(serde_json::json!({
                                                "id": "remote-id",
                                                "name": "Shared Shortcut",
                                                "remoteItem": { "id": "other-id" }
                                            }));
                                        }
                                        for d in &s.dirs {
                                            if d == &rel_path {
                                                continue;
                                            }
                                            if let Some(rem) = d.strip_prefix(&prefix) {
                                                if !rem.is_empty() && !rem.contains('/') {
                                                    items.push(serde_json::json!({
                                                        "id": format!("dir:{d}"),
                                                        "name": rem,
                                                        "lastModifiedDateTime": "2026-12-26T10:00:00Z",
                                                        "folder": { "childCount": 0 }
                                                    }));
                                                }
                                            }
                                        }
                                        let next = format!("{origin}{path_only}?page=2");
                                        Some(
                                            serde_json::json!({
                                                "@odata.nextLink": next,
                                                "value": items
                                            })
                                            .to_string(),
                                        )
                                    } else {
                                        for (f, data) in &s.files {
                                            if let Some(rem) = f.strip_prefix(&prefix) {
                                                if !rem.is_empty() && !rem.contains('/') {
                                                    // Deliberately omit `eTag`, `mimeType`, and `parentReference.path`!
                                                    items.push(serde_json::json!({
                                                        "id": format!("file:{f}"),
                                                        "name": rem,
                                                        "size": data.len(),
                                                        "lastModifiedDateTime": "2026-12-26T11:30:00Z",
                                                        "file": {}
                                                    }));
                                                }
                                            }
                                        }
                                        Some(serde_json::json!({ "value": items }).to_string())
                                    }
                                }
                            };
                            match json {
                                Some(j) => {
                                    let _ = send_http_resp(&mut sock, 200, "OK", &[("Content-Type", "application/json")], j.as_bytes()).await;
                                }
                                None => {
                                    let _ = send_http_resp(&mut sock, 404, "Not Found", &[("Content-Type", "application/json")], br#"{"error":{"code":"itemNotFound","message":"Not found"}}"#).await;
                                }
                            }
                        }
                        ("POST", Some("children")) => {
                            let req_json: serde_json::Value =
                                serde_json::from_slice(&body).unwrap_or_default();
                            let name = req_json["name"].as_str().unwrap_or("");
                            let new_dir = if rel_path == "/" {
                                format!("/{name}")
                            } else {
                                format!("{rel_path}/{name}")
                            };
                            let created = {
                                let mut s = st.lock().unwrap();
                                if !s.dirs.contains(&rel_path) {
                                    Err(404u16)
                                } else if s.dirs.contains(&new_dir) || s.files.contains_key(&new_dir) {
                                    Err(409u16)
                                } else {
                                    s.dirs.insert(new_dir.clone());
                                    Ok(serde_json::json!({
                                        "id": format!("dir:{new_dir}"),
                                        "name": name,
                                        "lastModifiedDateTime": "2026-12-26T12:00:00Z",
                                        "folder": { "childCount": 0 }
                                    })
                                    .to_string())
                                }
                            };
                            match created {
                                Ok(j) => {
                                    let _ = send_http_resp(&mut sock, 201, "Created", &[("Content-Type", "application/json")], j.as_bytes()).await;
                                }
                                Err(409) => {
                                    let _ = send_http_resp(&mut sock, 409, "Conflict", &[("Content-Type", "application/json")], br#"{"error":{"code":"nameAlreadyExists","message":"Folder exists"}}"#).await;
                                }
                                Err(_) => {
                                    let _ = send_http_resp(&mut sock, 404, "Not Found", &[("Content-Type", "application/json")], br#"{"error":{"code":"itemNotFound","message":"Parent not found"}}"#).await;
                                }
                            }
                        }
                        ("GET", Some("content")) => {
                            let exists = {
                                let mut s = st.lock().unwrap();
                                s.graph_content_redirects += 1;
                                s.files.contains_key(&rel_path)
                            };
                            if exists {
                                let enc = OneDriveBackend::encode_graph_path(&rel_path);
                                let cdn_loc = format!("{origin}/cdn/download/{enc}");
                                let _ = send_http_resp(&mut sock, 302, "Found", &[("Location", cdn_loc.as_str())], b"").await;
                            } else {
                                let _ = send_http_resp(&mut sock, 404, "Not Found", &[("Content-Type", "application/json")], br#"{"error":{"code":"itemNotFound","message":"Not found"}}"#).await;
                            }
                        }
                        ("PUT", Some("content")) => {
                            // Mirror real Microsoft Graph / IIS: reject PUT without explicit Content-Length with 411!
                            if !headers.contains_key("content-length") {
                                let _ = send_http_resp(
                                    &mut sock,
                                    411,
                                    "Length Required",
                                    &[],
                                    b"Length Required",
                                )
                                .await;
                                return;
                            }
                            let resp_json = {
                                let mut s = st.lock().unwrap();
                                s.files.insert(rel_path.clone(), body.clone());
                                let name = rel_path.rsplit('/').next().unwrap_or("file");
                                serde_json::json!({
                                    "id": format!("file:{rel_path}"),
                                    "name": name,
                                    "size": body.len(),
                                    "lastModifiedDateTime": "2026-12-26T12:05:00Z",
                                    "file": {}
                                })
                                .to_string()
                            };
                            let _ = send_http_resp(&mut sock, 201, "Created", &[("Content-Type", "application/json")], resp_json.as_bytes()).await;
                        }
                        ("POST", Some("createUploadSession")) => {
                            let sid = format!("sess-{}", rel_path.len() + st.lock().unwrap().upload_sessions.len());
                            st.lock().unwrap().upload_sessions.insert(sid.clone(), (rel_path.clone(), Vec::new()));
                            let upload_url = format!("{origin}/upload/session/{sid}");
                            let resp_json = serde_json::json!({
                                "uploadUrl": upload_url,
                                "expirationDateTime": "2026-12-27T00:00:00Z"
                            })
                            .to_string();
                            let _ = send_http_resp(&mut sock, 200, "OK", &[("Content-Type", "application/json")], resp_json.as_bytes()).await;
                        }
                        ("GET", None) => {
                            let json_opt = {
                                let s = st.lock().unwrap();
                                if let Some(data) = s.files.get(&rel_path) {
                                    let name = rel_path.rsplit('/').next().unwrap_or("file");
                                    Some(
                                        serde_json::json!({
                                            "id": format!("file:{rel_path}"),
                                            "name": name,
                                            "size": data.len(),
                                            "lastModifiedDateTime": "2026-12-26T12:00:00Z",
                                            "file": {}
                                        })
                                        .to_string(),
                                    )
                                } else if s.dirs.contains(&rel_path) {
                                    let name = if rel_path == "/" {
                                        "root"
                                    } else {
                                        rel_path.rsplit('/').next().unwrap_or("dir")
                                    };
                                    // Root omits `parentReference.path` and `eTag` just like Personal OneDrive!
                                    Some(
                                        serde_json::json!({
                                            "id": format!("dir:{rel_path}"),
                                            "name": name,
                                            "parentReference": { "driveId": "mock-drive-id", "driveType": "personal" },
                                            "folder": { "childCount": 0 }
                                        })
                                        .to_string(),
                                    )
                                } else {
                                    None
                                }
                            };
                            match json_opt {
                                Some(j) => {
                                    let _ = send_http_resp(&mut sock, 200, "OK", &[("Content-Type", "application/json")], j.as_bytes()).await;
                                }
                                None => {
                                    let _ = send_http_resp(&mut sock, 404, "Not Found", &[("Content-Type", "application/json")], br#"{"error":{"code":"itemNotFound","message":"Not found"}}"#).await;
                                }
                            }
                        }
                        ("PATCH", None) => {
                            let req_json: serde_json::Value =
                                serde_json::from_slice(&body).unwrap_or_default();
                            let new_name = req_json["name"].as_str().unwrap_or("");
                            let new_parent = req_json["parentReference"]["id"]
                                .as_str()
                                .and_then(|id| id.strip_prefix("dir:"));
                            let moved = {
                                let mut s = st.lock().unwrap();
                                let parent_dir = new_parent.unwrap_or_else(|| {
                                    OneDriveBackend::split_parent_and_name(&rel_path)
                                        .map(|(p, _)| p)
                                        .unwrap_or("/")
                                });
                                let dst_path = if parent_dir == "/" {
                                    format!("/{new_name}")
                                } else {
                                    format!("{parent_dir}/{new_name}")
                                };
                                if let Some(data) = s.files.remove(&rel_path) {
                                    s.files.insert(dst_path, data);
                                    true
                                } else if s.dirs.remove(&rel_path) {
                                    s.dirs.insert(dst_path);
                                    true
                                } else {
                                    false
                                }
                            };
                            if moved {
                                let _ = send_http_resp(&mut sock, 200, "OK", &[("Content-Type", "application/json")], br#"{"id":"moved"}"#).await;
                            } else {
                                let _ = send_http_resp(&mut sock, 404, "Not Found", &[("Content-Type", "application/json")], br#"{"error":{"code":"itemNotFound","message":"Not found"}}"#).await;
                            }
                        }
                        ("DELETE", None) => {
                            let existed = {
                                let mut s = st.lock().unwrap();
                                s.files.remove(&rel_path).is_some() || s.dirs.remove(&rel_path)
                            };
                            if existed {
                                let _ = send_http_resp(&mut sock, 204, "No Content", &[], b"").await;
                            } else {
                                let _ = send_http_resp(&mut sock, 404, "Not Found", &[("Content-Type", "application/json")], br#"{"error":{"code":"itemNotFound","message":"Not found"}}"#).await;
                            }
                        }
                        _ => {
                            let _ = send_http_resp(&mut sock, 405, "Method Not Allowed", &[], b"").await;
                        }
                    }
                });
            }
        });

        (graph_base, token_ep, state)
    }

    #[test]
    fn onedrive_public_client_refresh_crud_streaming_upload_and_personal_quirks_e2e() {
        let srv_rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let (graph_base, token_ep, state) = srv_rt.block_on(spawn_mock_onedrive());

        // Seed a file with special characters (`#`, space, Korean) and trigger a 429 retry on connect
        let seeded_bytes: Vec<u8> = (0..(128 * 1024)).map(|i| ((i * 17 + 3) % 251) as u8).collect();
        {
            let mut s = state.lock().unwrap();
            s.dirs.insert(String::from("/Archive"));
            s.files
                .insert(String::from("/보고서 #1.bin"), seeded_bytes.clone());
            s.fail_next_quota_429 = 1;
        }

        let rotated_tokens: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let rot_capture = rotated_tokens.clone();

        // Connect as a Public Client (NO `client_secret`, NO `access_token`, only `refresh_token` + `client_id`)
        let mut cfg = OneDriveConfig::new(
            None,
            Some(SecretString::new("M.C501_BAY.0.U.-initial+token/abc=")),
            Some(String::from("4195acd9-public-client")),
            None,
        )
        .with_refresh_token_rotated_hook(Arc::new(move |new_rt| {
            rot_capture.lock().unwrap().push(new_rt.expose().to_string());
        }));
        cfg.graph_base_url_override = Some(graph_base);
        cfg.token_endpoint_override = Some(token_ep);

        let backend = OneDriveBackend::connect(cfg).expect("Public Client OneDrive connect must succeed");

        // 1. Verify Public Client token refresh omitted `client_secret` AND `scope` and persisted rotation!
        {
            let s = state.lock().unwrap();
            assert_eq!(s.refresh_requests, 1);
            assert!(
                !s.last_refresh_form.contains_key("client_secret"),
                "Public Client refresh MUST NOT send client_secret parameter"
            );
            assert!(
                !s.last_refresh_form.contains_key("scope"),
                "Refresh request should omit scope to match originally consented permissions"
            );
        }
        assert_eq!(
            rotated_tokens.lock().unwrap().as_slice(),
            &["refresh-rotated-1"]
        );

        // 2. Verify quota / space_info
        let sp = backend.space_info().unwrap();
        assert_eq!(sp.total_bytes, 1_099_511_627_776);
        assert_eq!(sp.free_bytes, 1_099_411_627_776);

        // 3. Verify root list_dir gracefully paginates and skips Personal Vault, OneNote, remoteItem!
        let root_entries = backend.list_dir("/").unwrap();
        let names: Vec<&str> = root_entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, vec!["Archive", "보고서 #1.bin"]);

        // 4. Verify 1-RTT cached CDN range reads + zero Bearer auth leak + EOF 416 handling
        let mut buf1 = vec![0u8; 8192];
        let n1 = backend.read_at("/보고서 #1.bin", 10_000, &mut buf1).unwrap();
        assert_eq!(n1, 8192);
        assert_eq!(&buf1[..], &seeded_bytes[10_000..10_000 + 8192]);

        let mut buf2 = vec![0u8; 4096];
        let n2 = backend.read_at("/보고서 #1.bin", 80_000, &mut buf2).unwrap();
        assert_eq!(n2, 4096);
        assert_eq!(&buf2[..], &seeded_bytes[80_000..80_000 + 4096]);

        let n_eof = backend.read_at("/보고서 #1.bin", 500_000, &mut buf2).unwrap();
        assert_eq!(n_eof, 0);

        {
            let s = state.lock().unwrap();
            assert!(!s.cdn_saw_auth_header, "Bearer token MUST NEVER be sent to CDN");
            assert_eq!(
                s.graph_content_redirects, 1,
                "Second and third reads must hit cached CDN URL without extra Graph 302"
            );
            assert_eq!(s.cdn_range_requests, 3);
        }

        // 5. Verify transparent 401 token expiry auto-refresh & retry!
        state.lock().unwrap().expire_next_token_401 = true;
        let md = backend.stat("/보고서 #1.bin").unwrap();
        assert_eq!(md.size, seeded_bytes.len() as u64);
        assert_eq!(state.lock().unwrap().refresh_requests, 2);
        assert_eq!(
            rotated_tokens.lock().unwrap().as_slice(),
            &["refresh-rotated-1", "refresh-rotated-2"]
        );

        // 6. Verify root-level create_dir (regression for OpenDAL #10207 `root:/children` bug!)
        let new_dir = backend.create_dir("/TopFolder").unwrap();
        assert!(new_dir.is_dir());
        assert_eq!(backend.create_dir("/TopFolder"), Err(BackendError::AlreadyExists));

        // 6b. Verify 0-byte empty file PUT explicitly sends `Content-Length: 0` (prevents HTTP 411 Length Required!)
        let tmp_empty = std::env::temp_dir().join(format!(
            "velomount_od_empty_{}.txt",
            winfsp_dl::now_filetime()
        ));
        std::fs::write(&tmp_empty, b"").unwrap();
        let empty_md = backend
            .put_staged_file("/TopFolder/empty0.txt", &tmp_empty, 0)
            .expect("0-byte PUT must include Content-Length: 0 and never trigger HTTP 411");
        let _ = std::fs::remove_file(&tmp_empty);
        assert_eq!(empty_md.size, 0);
        backend.remove_file("/TopFolder/empty0.txt").unwrap();

        // 7. Verify > 6.25 MiB multi-chunk streaming upload session (`202 Accepted` + `201 Created` AND `200 OK` overwrite!)
        let big_payload: Vec<u8> = (0..(7 * 1024 * 1024))
            .map(|i| ((i * 29 + 7) % 253) as u8)
            .collect();
        let tmp = std::env::temp_dir().join(format!(
            "velomount_od_big_{}.bin",
            winfsp_dl::now_filetime()
        ));
        std::fs::write(&tmp, &big_payload).unwrap();

        let progress_calls = Arc::new(AtomicUsize::new(0));
        let last_progress = Arc::new(AtomicUsize::new(0));
        let pc = progress_calls.clone();
        let lp = last_progress.clone();
        let uploaded1 = backend
            .put_staged_file_with_progress(
                "/TopFolder/Big.bin",
                &tmp,
                big_payload.len() as u64,
                None,
                None,
                &move |sent| {
                    pc.fetch_add(1, Ordering::SeqCst);
                    lp.store(sent as usize, Ordering::SeqCst);
                },
            )
            .unwrap();
        assert_eq!(uploaded1.size, big_payload.len() as u64);
        assert!(
            progress_calls.load(Ordering::SeqCst) >= 2,
            "7 MiB file must stream across multiple 6.25 MiB chunks with incremental progress"
        );
        assert_eq!(last_progress.load(Ordering::SeqCst), big_payload.len());

        // Overwrite the same 7 MiB file (mock returns `200 OK` instead of `201 Created`)
        let uploaded2 = backend
            .put_staged_file("/TopFolder/Big.bin", &tmp, big_payload.len() as u64)
            .unwrap();
        assert_eq!(uploaded2.size, big_payload.len() as u64);
        assert_eq!(state.lock().unwrap().upload_session_chunks, 4);
        assert_eq!(
            state.lock().unwrap().files.get("/TopFolder/Big.bin").unwrap(),
            &big_payload
        );
        let _ = std::fs::remove_file(&tmp);

        // 8. Verify cross-folder move (PATCH with parentReference.id) + non-empty remove_dir protection
        assert_eq!(
            backend.remove_dir("/TopFolder"),
            Err(BackendError::DirectoryNotEmpty)
        );
        backend
            .rename("/TopFolder/Big.bin", "/Archive/MovedBig.bin", false)
            .unwrap();
        assert_eq!(backend.stat("/TopFolder/Big.bin"), Err(BackendError::NotFound));
        assert_eq!(
            backend.stat("/Archive/MovedBig.bin").unwrap().size,
            big_payload.len() as u64
        );
        backend.remove_dir("/TopFolder").unwrap();
        backend.remove_file("/Archive/MovedBig.bin").unwrap();
    }

    #[test]
    fn onedrive_surfaces_exact_aadsts_error_when_refresh_rejected() {
        let srv_rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let (graph_base, token_ep, _state) = srv_rt.block_on(spawn_mock_onedrive());

        // Passing a client_secret against a Public Client mock triggers real AADSTS700025 error
        let mut cfg = OneDriveConfig::new(
            None,
            Some(SecretString::new("M.C501_BAY.0.U.-initial+token/abc=")),
            Some(String::from("4195acd9-public-client")),
            Some(SecretString::new("accidental-secret")),
        );
        cfg.graph_base_url_override = Some(graph_base);
        cfg.token_endpoint_override = Some(token_ep);

        let err = OneDriveBackend::connect(cfg).err().expect("must fail with AADSTS700025");
        let msg = err.to_string();
        assert!(
            msg.contains("AADSTS700025"),
            "expected exact AADSTS700025 code in error, got: {msg}"
        );
        assert!(
            !msg.contains("Trace ID:"),
            "noisy Trace ID suffix should be trimmed cleanly: {msg}"
        );
    }

    #[test]
    fn onedrive_auto_falls_back_when_select_returns_400_invalid_request() {
        let srv_rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let (graph_base, token_ep, state) = srv_rt.block_on(spawn_mock_onedrive());
        {
            let mut s = state.lock().unwrap();
            s.reject_item_select_400 = true;
            s.files.insert(String::from("/note.txt"), b"hello".to_vec());
        }

        let mut cfg = OneDriveConfig::new(
            Some(SecretString::new("access-v1")),
            None,
            None,
            None,
        );
        cfg.graph_base_url_override = Some(graph_base);
        cfg.token_endpoint_override = Some(token_ep);

        let backend = OneDriveBackend::connect(cfg).expect("connect should succeed");
        // First list_dir triggers 1x 400 invalidRequest -> remembers fallback -> succeeds!
        let entries = backend.list_dir("/").expect("list_dir must auto-fallback on 400");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "note.txt");
        assert_eq!(state.lock().unwrap().select_400_count, 1);

        // Subsequent stat & list_dir must NOT send `$select=` again (select_400_count stays 1)
        let md = backend.stat("/note.txt").expect("stat after fallback must succeed");
        assert_eq!(md.size, 5);
        let _ = backend.list_dir("/").unwrap();
        assert_eq!(
            state.lock().unwrap().select_400_count,
            1,
            "backend must remember select fallback for the rest of the session"
        );
    }

    #[test]
    fn onedrive_remove_dir_refuses_to_delete_folder_containing_hidden_unsafe_item() {
        let srv_rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let (graph_base, token_ep, state) = srv_rt.block_on(spawn_mock_onedrive());
        {
            let mut s = state.lock().unwrap();
            s.dirs.insert(String::from("/MacNotes"));
            // Colon in filename is dropped by Windows-safe `list_dir`
            s.files
                .insert(String::from("/MacNotes/Log 10:30.txt"), b"secret".to_vec());
        }

        let mut cfg = OneDriveConfig::new(Some(SecretString::new("access-v1")), None, None, None);
        cfg.graph_base_url_override = Some(graph_base);
        cfg.token_endpoint_override = Some(token_ep);

        let backend = OneDriveBackend::connect(cfg).unwrap();
        assert!(backend.list_dir("/MacNotes").unwrap().is_empty());
        assert!(!backend.is_dir_empty_for_delete("/MacNotes").unwrap());
        assert_eq!(
            backend.remove_dir("/MacNotes"),
            Err(BackendError::DirectoryNotEmpty)
        );
        assert!(state.lock().unwrap().dirs.contains("/MacNotes"));
        assert!(state.lock().unwrap().files.contains_key("/MacNotes/Log 10:30.txt"));
    }
}
