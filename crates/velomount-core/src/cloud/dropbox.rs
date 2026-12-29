// Copyright 2026 VeloMount Contributors
// SPDX-License-Identifier: Apache-2.0

//! Native Dropbox HTTP API v2 `StorageBackend` (`#![forbid(unsafe_code)]`).
//!
//! Designed for VeloMount's low-memory streaming architecture and real-world Dropbox accounts:
//! - RFC 6749 / PKCE OAuth2 `refresh_token` exchange that **omits `client_secret` completely**
//!   when unset (supporting pure Desktop/PKCE App Keys) while optionally accepting an App Secret
//!   when configured.
//! - Automatic `401 Unauthorized` (`expired_access_token`) single-flight token refresh and
//!   proactive pre-expiry renewal, plus refresh-token rotation persistence callbacks.
//! - RFC 8259 HTTP-Header-Safe `Dropbox-API-Arg` JSON encoder (`\uXXXX` UTF-16 escaping for all
//!   non-ASCII characters including Korean Hangul, CJK, accented Latin, and emoji surrogate pairs).
//! - Direct 1-RTT `Range: bytes=start-end` partial reads against `/2/files/download` (`HTTP 206`)
//!   with zero whole-file downloads.
//! - Streaming chunked `/2/files/upload_session/{start, append_v2, finish}` uploads (`8 MiB`
//!   4 MiB-aligned chunks, flat RAM regardless of file size) with live `on_progress` reporting.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::path::Path;
use std::sync::Mutex as StdMutex;
use std::time::{Duration, Instant};

use http::header::{AUTHORIZATION, CONTENT_LENGTH, CONTENT_TYPE, RANGE, RETRY_AFTER};
use http::StatusCode;
use serde::{Deserialize, Serialize};
use tokio::io::AsyncReadExt;
use tokio::runtime::Runtime;
use tokio::sync::Mutex as AsyncMutex;

use winfsp_dl::now_filetime;

use crate::backend::{
    BackendError, BackendResult, BackendSpace, EntryKind, RemoteEntry, RemoteMetadata,
    StorageBackend, WriteStrategy,
};
use crate::cloud::ensure_cloud_runtime_initialized;
use crate::cloud::onedrive::{parse_rfc3339_to_filetime, RefreshTokenRotatedHook};
use crate::security::{
    check_remote_entry_name, normalize_base_root, resolve_jailed_remote_path, EntryNameCheck,
    SecretString,
};

const DEFAULT_DROPBOX_API_BASE: &str = "https://api.dropboxapi.com/2";
const DEFAULT_DROPBOX_CONTENT_BASE: &str = "https://content.dropboxapi.com/2";
const DEFAULT_DROPBOX_TOKEN_ENDPOINT: &str = "https://api.dropboxapi.com/oauth2/token";

/// Files up to 8 MiB use single-shot `/2/files/upload` (well below Dropbox's 150 MiB limit while
/// keeping peak upload buffer memory flat).
const SIMPLE_UPLOAD_MAX_BYTES: u64 = 8 * 1024 * 1024;

/// Dropbox recommends upload-session chunks in exact multiples of `4 MiB` (`4 * 1024 * 1024`).
/// `2 * 4 MiB = 8 MiB` minimizes round-trips while keeping RAM flat.
const UPLOAD_SESSION_CHUNK_BYTES: usize = 8 * 1024 * 1024;

/// Proactive refresh margin before a short-lived Dropbox access token (4h) expires.
const TOKEN_REFRESH_MARGIN: Duration = Duration::from_secs(120);

/// Cache TTL for `POST /2/users/get_space_usage` volume capacity probes.
const SPACE_INFO_CACHE_TTL: Duration = Duration::from_secs(30);

/// Configuration for [`DropboxBackend`].
#[derive(Clone)]
pub struct DropboxConfig {
    /// Short-lived (or legacy long-lived) Dropbox OAuth2 Bearer token (optional if `refresh_token` + `client_id` are set).
    pub access_token: Option<SecretString>,
    /// Long-lived OAuth2 refresh token obtained via `token_access_type=offline` PKCE sign-in.
    pub refresh_token: Option<SecretString>,
    /// Dropbox App Key (`client_id`, required when `refresh_token` is set).
    pub client_id: Option<String>,
    /// Optional Dropbox App Secret (`client_secret` — omitted completely for PKCE Desktop apps when `None`).
    pub client_secret: Option<SecretString>,
    /// Remote root folder inside the user's Dropbox (default `"/"`).
    pub root: String,
    /// Timeout for metadata RPCs (`get_metadata`, `list_folder`, `create_folder_v2`, `move_v2`, `delete_v2`).
    pub operation_timeout: Duration,
    /// Timeout per streaming range read or upload-session chunk.
    pub io_timeout: Duration,
    /// Maximum automatic retry attempts on `429 Too Many Requests` and transient `5xx` responses.
    pub max_retries: usize,
    /// Optional hook invoked whenever Dropbox returns a rotated `refresh_token`.
    pub on_refresh_token_rotated: Option<RefreshTokenRotatedHook>,
    /// Optional RPC base URL override (`https://api.dropboxapi.com/2`) for local mock testing.
    pub api_base_url_override: Option<String>,
    /// Optional Content base URL override (`https://content.dropboxapi.com/2`) for local mock testing.
    pub content_base_url_override: Option<String>,
    /// Optional OAuth2 token endpoint override for local mock testing.
    pub token_endpoint_override: Option<String>,
}

impl std::fmt::Debug for DropboxConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DropboxConfig")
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

impl DropboxConfig {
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
            api_base_url_override: None,
            content_base_url_override: None,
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

struct CachedSpace {
    space: BackendSpace,
    fetched_at: Instant,
}

/// Native Dropbox HTTP API v2 storage backend.
pub struct DropboxBackend {
    rpc_client: reqwest::Client,
    content_client: reqwest::Client,
    rt: Runtime,
    api_base: String,
    content_base: String,
    token_endpoint: String,
    base_root: String,
    max_retries: usize,
    simple_upload_max_bytes: u64,
    upload_chunk_bytes: usize,
    token_state: AsyncMutex<TokenState>,
    on_refresh_token_rotated: Option<RefreshTokenRotatedHook>,
    cached_space: StdMutex<Option<CachedSpace>>,
}

impl DropboxBackend {
    /// Connects to Dropbox, validates OAuth2 credentials (performing an initial `refresh_token`
    /// exchange automatically when needed), verifies that the configured root folder exists,
    /// and primes drive space metadata.
    pub fn connect(config: DropboxConfig) -> BackendResult<Self> {
        Self::connect_with_limits(
            config,
            SIMPLE_UPLOAD_MAX_BYTES,
            UPLOAD_SESSION_CHUNK_BYTES,
        )
    }

    fn connect_with_limits(
        config: DropboxConfig,
        simple_upload_max_bytes: u64,
        upload_chunk_bytes: usize,
    ) -> BackendResult<Self> {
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
                "Dropbox Refresh Token 사용 시 App Key(Client ID)가 필요합니다.",
            )));
        }

        let rpc_client = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(15))
            .timeout(config.operation_timeout)
            .user_agent(concat!("VeloMount/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|e| BackendError::Io(format!("Dropbox HTTP client build failed: {e}")))?;

        let content_client = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(15))
            .timeout(config.io_timeout)
            .user_agent(concat!("VeloMount/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|e| {
                BackendError::Io(format!("Dropbox content HTTP client build failed: {e}"))
            })?;

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("velomount-dropbox-io")
            .enable_all()
            .build()
            .map_err(|e| BackendError::Io(format!("failed creating Dropbox Tokio runtime: {e}")))?;

        let api_base = config
            .api_base_url_override
            .unwrap_or_else(|| String::from(DEFAULT_DROPBOX_API_BASE))
            .trim_end_matches('/')
            .to_string();
        let content_base = config
            .content_base_url_override
            .unwrap_or_else(|| String::from(DEFAULT_DROPBOX_CONTENT_BASE))
            .trim_end_matches('/')
            .to_string();
        let token_endpoint = config
            .token_endpoint_override
            .unwrap_or_else(|| String::from(DEFAULT_DROPBOX_TOKEN_ENDPOINT));

        let backend = Self {
            rpc_client,
            content_client,
            rt,
            api_base,
            content_base,
            token_endpoint,
            base_root,
            max_retries: config.max_retries,
            simple_upload_max_bytes,
            upload_chunk_bytes: upload_chunk_bytes.max(64 * 1024),
            token_state: AsyncMutex::new(TokenState {
                access_token,
                expires_at: None,
                refresh_token,
                client_id,
                client_secret,
            }),
            on_refresh_token_rotated: config.on_refresh_token_rotated,
            cached_space: StdMutex::new(None),
        };

        backend.verify_connection()?;
        Ok(backend)
    }

    fn verify_connection(&self) -> BackendResult<()> {
        self.rt.block_on(async {
            // 1. Validate OAuth token AND configured `base_root` folder reachability via `list_folder(limit=1)`.
            //    This only requires `files.metadata.read`, so mounts still succeed even if the user
            //    omitted the optional `account_info.read` scope in Dropbox App Console!
            let api_root = Self::to_dropbox_api_path(&self.base_root);
            let probe = serde_json::json!({
                "path": api_root,
                "recursive": false,
                "include_deleted": false,
                "include_non_downloadable_files": false,
                "limit": 1
            });
            let probe_bytes = serde_json::to_vec(&probe)
                .map_err(|e| BackendError::Io(format!("Dropbox list probe serialize failed: {e}")))?;
            let url = format!("{}/files/list_folder", self.api_base);
            let resp = self
                .send_dropbox_request(
                    &self.rpc_client,
                    &url,
                    &[(CONTENT_TYPE.as_str(), "application/json")],
                    bytes::Bytes::from(probe_bytes),
                )
                .await?;
            if !resp.status().is_success() {
                return Err(parse_dropbox_error(resp).await);
            }
            let _ = resp.bytes().await;

            // 2. Opportunistically prime quota metadata (non-fatal if `account_info.read` scope wasn't granted).
            let _ = self.fetch_space_usage_async().await;
            Ok(())
        })
    }

    // ─── Path & Header-Safe JSON Helpers ─────────────────────────────────

    fn resolve_full_path(&self, rel_path: &str) -> BackendResult<String> {
        resolve_jailed_remote_path(&self.base_root, rel_path)
    }

    /// Dropbox represents the root folder as `""` (empty string) rather than `"/"`.
    #[inline]
    fn to_dropbox_api_path(full_path: &str) -> &str {
        if full_path == "/" {
            ""
        } else {
            full_path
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
                    "Dropbox Access Token이 만료되었고 Refresh Token이 없습니다. 다시 로그인해 주세요.",
                ))
            })?;
        let client_id = st
            .client_id
            .as_deref()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                BackendError::Io(String::from(
                    "Dropbox 토큰 갱신에 필요한 App Key(Client ID)가 비어 있습니다.",
                ))
            })?;

        // Build RFC 6749 form body strictly: omit `client_secret` completely when unset
        // so PKCE Public Clients refresh cleanly without an App Secret.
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
            .rpc_client
            .post(&self.token_endpoint)
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header("Accept", "application/json")
            .body(body)
            .send()
            .await
            .map_err(|e| map_reqwest_err("Dropbox OAuth 토큰 갱신 요청", e))?;

        let status = resp.status();
        let resp_bytes = resp
            .bytes()
            .await
            .map_err(|e| map_reqwest_err("Dropbox OAuth 토큰 응답 수신", e))?;

        let parsed: DropboxTokenResponse = serde_json::from_slice(&resp_bytes).map_err(|e| {
            BackendError::Io(format!(
                "Dropbox OAuth 토큰 응답 파싱 실패 (HTTP {}): {e}",
                status.as_u16()
            ))
        })?;

        if !status.is_success() || parsed.error.is_some() {
            let code = parsed
                .error
                .unwrap_or_else(|| format!("HTTP {}", status.as_u16()));
            let desc = parsed
                .error_description
                .unwrap_or_else(|| String::from("상세 설명 없음"));
            return Err(BackendError::Io(format!(
                "Dropbox OAuth 토큰 갱신 거부 ({code}): {desc}"
            )));
        }

        let new_access = parsed
            .access_token
            .filter(|s| !s.is_empty())
            .map(SecretString::new)
            .ok_or_else(|| {
                BackendError::Io(String::from(
                    "Dropbox OAuth 토큰 응답에 access_token이 포함되어 있지 않습니다.",
                ))
            })?;

        let expires_in = parsed.expires_in.unwrap_or(14_400).max(60);
        st.access_token = Some(new_access.clone());
        st.expires_at = Some(Instant::now() + Duration::from_secs(expires_in));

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

    // ─── Authenticated Dropbox Request Runner ────────────────────────────

    async fn send_dropbox_request(
        &self,
        client: &reqwest::Client,
        url: &str,
        extra_headers: &[(&str, &str)],
        body: bytes::Bytes,
    ) -> BackendResult<reqwest::Response> {
        let mut token = self.get_access_token().await?;
        let mut refreshed_on_401 = false;
        let len_hdr = body.len().to_string();

        for attempt in 0..=self.max_retries {
            let mut req = client
                .post(url)
                .header(AUTHORIZATION, format!("Bearer {}", token.expose()))
                .header(CONTENT_LENGTH, len_hdr.as_str());

            for &(k, v) in extra_headers {
                req = req.header(k, v);
            }
            req = req.body(body.clone());

            let resp = match req.send().await {
                Ok(r) => r,
                Err(e) => {
                    if attempt < self.max_retries && (e.is_timeout() || e.is_connect()) {
                        tokio::time::sleep(backoff_delay(attempt, None)).await;
                        continue;
                    }
                    return Err(map_reqwest_err("Dropbox API 요청", e));
                }
            };

            let status = resp.status();

            // Transparent 1-shot refresh on expired Bearer token (`401 Unauthorized`)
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

    async fn post_rpc_json<Req: Serialize>(&self, endpoint: &str, payload: &Req) -> BackendResult<bytes::Bytes> {
        let body = serde_json::to_vec(payload)
            .map_err(|e| BackendError::Io(format!("Dropbox RPC JSON 직렬화 실패 ({endpoint}): {e}")))?;
        let url = format!("{}/{endpoint}", self.api_base);
        let resp = self
            .send_dropbox_request(
                &self.rpc_client,
                &url,
                &[(CONTENT_TYPE.as_str(), "application/json")],
                bytes::Bytes::from(body),
            )
            .await?;
        if !resp.status().is_success() {
            return Err(parse_dropbox_error(resp).await);
        }
        resp.bytes()
            .await
            .map_err(|e| map_reqwest_err("Dropbox RPC 응답 수신", e))
    }

    // ─── Dropbox API v2 Operations ───────────────────────────────────────

    async fn fetch_space_usage_async(&self) -> BackendResult<BackendSpace> {
        let url = format!("{}/users/get_space_usage", self.api_base);
        // Dropbox Void-input RPC endpoints require literal JSON `"null"` when `Content-Type: application/json` is set.
        let resp = self
            .send_dropbox_request(
                &self.rpc_client,
                &url,
                &[(CONTENT_TYPE.as_str(), "application/json")],
                bytes::Bytes::from_static(b"null"),
            )
            .await?;

        let space = if resp.status().is_success() {
            let body = resp
                .bytes()
                .await
                .map_err(|e| map_reqwest_err("Dropbox 용량 정보 수신", e))?;
            let usage: DropboxSpaceUsage = serde_json::from_slice(&body).unwrap_or_default();
            let used = usage.used.unwrap_or(0);
            let total = usage
                .allocation
                .and_then(|a| a.allocated)
                .unwrap_or(0);
            if total > 0 {
                BackendSpace {
                    total_bytes: total,
                    free_bytes: total.saturating_sub(used),
                }
            } else {
                BackendSpace::default()
            }
        } else {
            // Gracefully fall back to default virtual quota if `account_info.read` wasn't enabled on the user's app.
            BackendSpace::default()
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

    async fn stat_async(&self, rel_path: &str) -> BackendResult<RemoteMetadata> {
        let full_path = self.resolve_full_path(rel_path)?;
        if full_path == "/" {
            // Dropbox `/2/files/get_metadata` explicitly rejects root `""`; root reachability
            // was verified at mount time via `/2/files/list_folder`.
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

        let payload = serde_json::json!({
            "path": full_path,
            "include_deleted": false
        });
        let resp_bytes = self.post_rpc_json("files/get_metadata", &payload).await?;
        let item: DropboxMetadata = serde_json::from_slice(&resp_bytes).map_err(|e| {
            BackendError::Io(format!("Dropbox 메타데이터 JSON 파싱 실패: {e}"))
        })?;

        metadata_from_dropbox_item(&item).ok_or(BackendError::NotFound)
    }

    async fn list_dir_async(&self, rel_path: &str) -> BackendResult<Vec<RemoteEntry>> {
        let full_path = self.resolve_full_path(rel_path)?;
        let api_path = Self::to_dropbox_api_path(&full_path);

        let mut cursor: Option<String> = None;
        let mut by_lower: HashMap<String, RemoteEntry> = HashMap::new();

        for _page in 0..500 {
            let resp_bytes = match cursor.take() {
                None => {
                    let req = serde_json::json!({
                        "path": api_path,
                        "recursive": false,
                        "include_deleted": false,
                        "include_non_downloadable_files": false,
                        "limit": 2000
                    });
                    self.post_rpc_json("files/list_folder", &req).await?
                }
                Some(cur) => {
                    let req = serde_json::json!({ "cursor": cur });
                    self.post_rpc_json("files/list_folder/continue", &req).await?
                }
            };

            let page: DropboxListFolderPage = serde_json::from_slice(&resp_bytes).map_err(|e| {
                BackendError::Io(format!("Dropbox 폴더 목록 JSON 파싱 실패: {e}"))
            })?;

            for item in page.entries {
                let Some(md) = metadata_from_dropbox_item(&item) else {
                    continue;
                };
                let name = item.name.trim();
                if name.is_empty() {
                    continue;
                }
                match check_remote_entry_name(name) {
                    EntryNameCheck::DotOrDotDot => continue,
                    EntryNameCheck::Unsafe => {
                        eprintln!("[velomount-dropbox] dropped unsafe remote filename: {name:?}");
                        continue;
                    }
                    EntryNameCheck::Valid => {}
                }

                by_lower.insert(
                    name.to_lowercase(),
                    RemoteEntry {
                        name: name.to_string(),
                        metadata: md,
                    },
                );
            }

            if page.has_more && !page.cursor.is_empty() {
                cursor = Some(page.cursor);
            } else {
                break;
            }
        }

        let mut out: Vec<RemoteEntry> = by_lower.into_values().collect();
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    /// Checks whether `rel_path` has ANY child on Dropbox **including** non-downloadable cloud
    /// stubs (`.paper`, `.gdoc`, `.gsheet`) and Windows-unsafe filenames (`:`, control chars).
    /// Prevents `files/delete_v2` recursive deletion from silently wiping hidden items.
    async fn has_any_raw_child_async(&self, rel_path: &str) -> BackendResult<bool> {
        let full_path = self.resolve_full_path(rel_path)?;
        let api_path = Self::to_dropbox_api_path(&full_path);
        let mut cursor: Option<String> = None;

        for _page in 0..500 {
            let resp_bytes = match cursor.take() {
                None => {
                    let req = serde_json::json!({
                        "path": api_path,
                        "recursive": false,
                        "include_deleted": false,
                        "include_non_downloadable_files": true,
                        "limit": 5
                    });
                    self.post_rpc_json("files/list_folder", &req).await?
                }
                Some(cur) => {
                    let req = serde_json::json!({ "cursor": cur });
                    self.post_rpc_json("files/list_folder/continue", &req).await?
                }
            };

            let page: DropboxListFolderPage = serde_json::from_slice(&resp_bytes).map_err(|e| {
                BackendError::Io(format!("Dropbox 폴더 목록 JSON 파싱 실패: {e}"))
            })?;

            if !page.entries.is_empty() {
                return Ok(true);
            }
            if page.has_more && !page.cursor.is_empty() {
                cursor = Some(page.cursor);
            } else {
                break;
            }
        }
        Ok(false)
    }

    async fn read_at_async(&self, rel_path: &str, offset: u64, buf: &mut [u8]) -> BackendResult<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let full_path = self.resolve_full_path(rel_path)?;
        if full_path == "/" {
            return Err(BackendError::IsADirectory);
        }

        let end_inclusive = offset.saturating_add(buf.len() as u64 - 1);
        let range_hdr = format!("bytes={offset}-{end_inclusive}");
        let api_arg = to_dropbox_header_json(&serde_json::json!({ "path": full_path }))?;
        let url = format!("{}/files/download", self.content_base);

        let resp = self
            .send_dropbox_request(
                &self.content_client,
                &url,
                &[
                    ("Dropbox-API-Arg", api_arg.as_str()),
                    (RANGE.as_str(), range_hdr.as_str()),
                ],
                bytes::Bytes::new(),
            )
            .await?;

        let status = resp.status();
        if status == StatusCode::RANGE_NOT_SATISFIABLE {
            Ok(0)
        } else if status == StatusCode::PARTIAL_CONTENT || status == StatusCode::OK {
            let bytes = resp
                .bytes()
                .await
                .map_err(|e| map_reqwest_err("Dropbox 파일 Range 수신", e))?;
            Ok(copy_response_slice(status, &bytes, offset, buf))
        } else {
            Err(parse_dropbox_error(resp).await)
        }
    }

    async fn create_dir_async(&self, rel_path: &str) -> BackendResult<RemoteMetadata> {
        let full_path = self.resolve_full_path(rel_path)?;
        if full_path == "/" {
            return Err(BackendError::AlreadyExists);
        }

        let payload = serde_json::json!({
            "path": full_path,
            "autorename": false
        });
        let resp_bytes = self.post_rpc_json("files/create_folder_v2", &payload).await?;
        if let Ok(env) = serde_json::from_slice::<DropboxMetadataEnvelope>(&resp_bytes) {
            let mut item = env.metadata;
            if item.tag.is_empty() {
                item.tag = String::from("folder");
            }
            if let Some(md) = metadata_from_dropbox_item(&item) {
                return Ok(md);
            }
        }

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
    }

    async fn remove_file_async(&self, rel_path: &str) -> BackendResult<()> {
        let full_path = self.resolve_full_path(rel_path)?;
        if full_path == "/" {
            return Err(BackendError::PermissionDenied);
        }
        let payload = serde_json::json!({ "path": full_path });
        let _ = self.post_rpc_json("files/delete_v2", &payload).await?;
        Ok(())
    }

    async fn remove_dir_async(&self, rel_path: &str) -> BackendResult<()> {
        let full_path = self.resolve_full_path(rel_path)?;
        if full_path == "/" {
            return Err(BackendError::PermissionDenied);
        }
        // Dropbox `delete_v2` deletes folders recursively; enforce RAW unfiltered empty-dir check
        // (including non-downloadable `.paper`/`.gdoc` stubs and Windows-unsafe filenames) first!
        if self.has_any_raw_child_async(rel_path).await? {
            return Err(BackendError::DirectoryNotEmpty);
        }
        let payload = serde_json::json!({ "path": full_path });
        let _ = self.post_rpc_json("files/delete_v2", &payload).await?;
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
                // Dropbox `move_v2` has no `overwrite: true` parameter (`autorename: false` rejects
                // existing targets with `to/conflict/file`), so remove the destination file first
                // to support Windows atomic save-via-rename (`MoveFileEx(MOVEFILE_REPLACE_EXISTING)`).
                self.remove_file_async(dst_path).await?;
            }
        }

        let payload = serde_json::json!({
            "from_path": src_full,
            "to_path": dst_full,
            "autorename": false
        });
        let resp_bytes = self.post_rpc_json("files/move_v2", &payload).await?;
        let fresh_md = serde_json::from_slice::<DropboxMetadataEnvelope>(&resp_bytes)
            .ok()
            .and_then(|env| metadata_from_dropbox_item(&env.metadata));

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

        if expected_size <= self.simple_upload_max_bytes {
            self.upload_simple_async(&full_path, staged_path, expected_size, on_progress)
                .await
        } else {
            self.upload_session_async(&full_path, staged_path, expected_size, on_progress)
                .await
        }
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

        let api_arg = to_dropbox_header_json(&serde_json::json!({
            "path": full_path,
            "mode": "overwrite",
            "mute": true
        }))?;
        let url = format!("{}/files/upload", self.content_base);

        let resp = self
            .send_dropbox_request(
                &self.content_client,
                &url,
                &[
                    ("Dropbox-API-Arg", api_arg.as_str()),
                    (CONTENT_TYPE.as_str(), "application/octet-stream"),
                ],
                bytes::Bytes::from(data),
            )
            .await?;

        if !resp.status().is_success() {
            return Err(parse_dropbox_error(resp).await);
        }
        if actual_len > 0 {
            on_progress(actual_len);
        }

        let rbytes = resp.bytes().await.unwrap_or_default();
        if let Ok(mut item) = serde_json::from_slice::<DropboxMetadata>(&rbytes) {
            if item.tag.is_empty() {
                item.tag = String::from("file");
            }
            if let Some(md) = metadata_from_dropbox_item(&item) {
                return Ok(md);
            }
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

    async fn upload_session_async(
        &self,
        full_path: &str,
        staged_path: &Path,
        expected_size: u64,
        on_progress: &(dyn Fn(u64) + Send + Sync),
    ) -> BackendResult<RemoteMetadata> {
        let mut file = tokio::fs::File::open(staged_path)
            .await
            .map_err(|e| BackendError::Io(format!("failed opening staged file: {e}")))?;
        let total_size = file
            .metadata()
            .await
            .map(|m| m.len())
            .unwrap_or(expected_size);

        let chunk_cap = self.upload_chunk_bytes;
        if total_size <= chunk_cap as u64 {
            drop(file);
            return self
                .upload_simple_async(full_path, staged_path, total_size, on_progress)
                .await;
        }

        // 1. Read first chunk and open `/2/files/upload_session/start` (zero-copy `Bytes::from`)
        let first_want = (total_size as usize).min(chunk_cap);
        let mut first_buf = vec![0u8; first_want];
        let first_len = read_chunk_full(&mut file, &mut first_buf).await?;
        if first_len == 0 || first_len as u64 >= total_size {
            drop(file);
            return self
                .upload_simple_async(full_path, staged_path, total_size, on_progress)
                .await;
        }
        first_buf.truncate(first_len);

        let start_arg = to_dropbox_header_json(&serde_json::json!({ "close": false }))?;
        let start_url = format!("{}/files/upload_session/start", self.content_base);
        let sresp = self
            .send_dropbox_request(
                &self.content_client,
                &start_url,
                &[
                    ("Dropbox-API-Arg", start_arg.as_str()),
                    (CONTENT_TYPE.as_str(), "application/octet-stream"),
                ],
                bytes::Bytes::from(first_buf),
            )
            .await?;
        if !sresp.status().is_success() {
            return Err(parse_dropbox_error(sresp).await);
        }
        let sbytes = sresp
            .bytes()
            .await
            .map_err(|e| map_reqwest_err("Dropbox 업로드 세션 시작 응답 수신", e))?;
        let session: DropboxUploadSessionStart = serde_json::from_slice(&sbytes).map_err(|e| {
            BackendError::Io(format!("Dropbox 업로드 세션 JSON 파싱 실패: {e}"))
        })?;
        if session.session_id.is_empty() {
            return Err(BackendError::Io(String::from(
                "Dropbox 업로드 세션 응답에 session_id가 비어 있습니다.",
            )));
        }

        let mut offset = first_len as u64;
        on_progress(offset);

        let append_url = format!("{}/files/upload_session/append_v2", self.content_base);
        let finish_url = format!("{}/files/upload_session/finish", self.content_base);

        // 2. Stream intermediate chunks via `append_v2` and commit final chunk via `finish`
        loop {
            let want = (total_size.saturating_sub(offset) as usize).min(chunk_cap);
            let mut chunk_buf = if want > 0 { vec![0u8; want] } else { Vec::new() };
            let filled = if want > 0 {
                read_chunk_full(&mut file, &mut chunk_buf).await?
            } else {
                0
            };
            chunk_buf.truncate(filled);
            let is_final = filled == 0 || offset + filled as u64 >= total_size;

            if !is_final {
                let append_arg = to_dropbox_header_json(&serde_json::json!({
                    "cursor": {
                        "session_id": session.session_id,
                        "offset": offset
                    },
                    "close": false
                }))?;
                let aresp = self
                    .send_dropbox_request(
                        &self.content_client,
                        &append_url,
                        &[
                            ("Dropbox-API-Arg", append_arg.as_str()),
                            (CONTENT_TYPE.as_str(), "application/octet-stream"),
                        ],
                        bytes::Bytes::from(chunk_buf),
                    )
                    .await?;
                if !aresp.status().is_success() {
                    return Err(parse_dropbox_error(aresp).await);
                }
                let _ = aresp.bytes().await;
                offset += filled as u64;
                on_progress(offset);
            } else {
                let finish_arg = to_dropbox_header_json(&serde_json::json!({
                    "cursor": {
                        "session_id": session.session_id,
                        "offset": offset
                    },
                    "commit": {
                        "path": full_path,
                        "mode": "overwrite",
                        "mute": true
                    }
                }))?;
                let fresp = self
                    .send_dropbox_request(
                        &self.content_client,
                        &finish_url,
                        &[
                            ("Dropbox-API-Arg", finish_arg.as_str()),
                            (CONTENT_TYPE.as_str(), "application/octet-stream"),
                        ],
                        bytes::Bytes::from(chunk_buf),
                    )
                    .await?;
                if !fresp.status().is_success() {
                    return Err(parse_dropbox_error(fresp).await);
                }
                offset += filled as u64;
                on_progress(offset);

                let rbytes = fresp.bytes().await.unwrap_or_default();
                if let Ok(mut item) = serde_json::from_slice::<DropboxMetadata>(&rbytes) {
                    if item.tag.is_empty() {
                        item.tag = String::from("file");
                    }
                    if let Some(md) = metadata_from_dropbox_item(&item) {
                        return Ok(md);
                    }
                }

                let now = now_filetime();
                return Ok(RemoteMetadata {
                    kind: EntryKind::File,
                    size: offset,
                    read_only: false,
                    creation_time: now,
                    last_access_time: now,
                    last_write_time: now,
                    etag: None,
                });
            }
        }
    }
}

impl StorageBackend for DropboxBackend {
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
        self.rt.block_on(self.fetch_space_usage_async())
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
        self.put_staged_file_with_progress(
            rel_path,
            staged_path,
            expected_size,
            None,
            None,
            &|_| {},
        )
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

// ─── Helpers & HTTP-Header-Safe JSON Encoder ─────────────────────────────────

/// Serializes `value` as RFC 8259 JSON with every character `>= 0x7F` escaped into `\uXXXX`
/// UTF-16 escape sequences (including surrogate pairs for non-BMP emojis) as required by
/// Dropbox's `Dropbox-API-Arg` HTTP header specification.
pub fn to_dropbox_header_json<T: Serialize>(value: &T) -> BackendResult<String> {
    let raw = serde_json::to_string(value)
        .map_err(|e| BackendError::Io(format!("Dropbox-API-Arg JSON 직렬화 실패: {e}")))?;
    let mut out = String::with_capacity(raw.len() + 16);
    let mut utf16_pair = [0u16; 2];
    for ch in raw.chars() {
        if (ch as u32) < 0x7F {
            out.push(ch);
        } else {
            for &unit in ch.encode_utf16(&mut utf16_pair).iter() {
                let _ = write!(out, "\\u{unit:04x}");
            }
        }
    }
    Ok(out)
}

async fn read_chunk_full(file: &mut tokio::fs::File, buf: &mut [u8]) -> BackendResult<usize> {
    let mut filled = 0usize;
    while filled < buf.len() {
        match file.read(&mut buf[filled..]).await {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) => return Err(BackendError::Io(format!("staged file read error: {e}"))),
        }
    }
    Ok(filled)
}

fn copy_response_slice(status: StatusCode, bytes: &[u8], offset: u64, buf: &mut [u8]) -> usize {
    if status == StatusCode::OK && offset > 0 {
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

fn map_reqwest_err(context: &str, err: reqwest::Error) -> BackendError {
    if err.is_timeout() {
        BackendError::Timeout
    } else {
        BackendError::Io(format!("{context} 실패: {err}"))
    }
}

// ─── Dropbox API v2 JSON Models ──────────────────────────────────────────────

#[derive(Debug, Deserialize)]
struct DropboxTokenResponse {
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

#[derive(Debug, Default, Deserialize)]
struct DropboxSpaceUsage {
    #[serde(default)]
    used: Option<u64>,
    #[serde(default)]
    allocation: Option<DropboxSpaceAllocation>,
}

#[derive(Debug, Default, Deserialize)]
struct DropboxSpaceAllocation {
    #[serde(default)]
    allocated: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct DropboxListFolderPage {
    #[serde(default)]
    entries: Vec<DropboxMetadata>,
    #[serde(default)]
    cursor: String,
    #[serde(default)]
    has_more: bool,
}

#[derive(Debug, Deserialize)]
struct DropboxMetadataEnvelope {
    metadata: DropboxMetadata,
}

#[derive(Debug, Default, Deserialize)]
struct DropboxMetadata {
    #[serde(rename = ".tag", default)]
    tag: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    size: Option<u64>,
    #[serde(default)]
    rev: Option<String>,
    #[serde(default)]
    client_modified: Option<String>,
    #[serde(default)]
    server_modified: Option<String>,
    #[serde(default)]
    is_downloadable: Option<bool>,
    #[serde(default)]
    sharing_info: Option<DropboxSharingInfo>,
}

#[derive(Debug, Default, Deserialize)]
struct DropboxSharingInfo {
    #[serde(default)]
    read_only: bool,
}

#[derive(Debug, Deserialize)]
struct DropboxUploadSessionStart {
    #[serde(default)]
    session_id: String,
}

#[derive(Debug, Deserialize)]
struct DropboxErrorEnvelope {
    #[serde(default)]
    error_summary: String,
}

fn metadata_from_dropbox_item(item: &DropboxMetadata) -> Option<RemoteMetadata> {
    if item.tag == "deleted" {
        return None;
    }
    let is_dir = match item.tag.as_str() {
        "folder" => true,
        "file" => false,
        "" => item.size.is_none() && item.rev.is_none(),
        _ => return None,
    };
    if !is_dir && item.is_downloadable == Some(false) {
        return None;
    }

    let now = now_filetime();
    let mtime = item
        .server_modified
        .as_deref()
        .and_then(parse_rfc3339_to_filetime)
        .or_else(|| {
            item.client_modified
                .as_deref()
                .and_then(parse_rfc3339_to_filetime)
        })
        .unwrap_or(now);
    let ctime = item
        .client_modified
        .as_deref()
        .and_then(parse_rfc3339_to_filetime)
        .unwrap_or(mtime);

    let read_only = item
        .sharing_info
        .as_ref()
        .is_some_and(|si| si.read_only);

    Some(RemoteMetadata {
        kind: if is_dir {
            EntryKind::Directory
        } else {
            EntryKind::File
        },
        size: if is_dir { 0 } else { item.size.unwrap_or(0) },
        read_only,
        creation_time: ctime,
        last_access_time: mtime,
        last_write_time: mtime,
        etag: if is_dir {
            None
        } else {
            item.rev.clone().filter(|s| !s.is_empty())
        },
    })
}

async fn parse_dropbox_error(resp: reqwest::Response) -> BackendError {
    let status = resp.status();
    let body = resp.bytes().await.unwrap_or_default();
    let summary = match serde_json::from_slice::<DropboxErrorEnvelope>(&body) {
        Ok(env) if !env.error_summary.trim().is_empty() => env.error_summary.trim().to_string(),
        _ => {
            let text = String::from_utf8_lossy(&body).trim().to_string();
            text.chars().take(180).collect()
        }
    };
    let sum_lc = summary.to_ascii_lowercase();

    if sum_lc.contains("not_found") {
        return BackendError::NotFound;
    }
    if sum_lc.contains("not_folder") {
        return BackendError::NotADirectory;
    }
    if sum_lc.contains("not_file") {
        return BackendError::IsADirectory;
    }
    if sum_lc.contains("insufficient_space") || status == StatusCode::INSUFFICIENT_STORAGE {
        return BackendError::DiskFull;
    }
    if sum_lc.contains("conflict") {
        return BackendError::AlreadyExists;
    }
    if sum_lc.contains("malformed_path") || sum_lc.contains("disallowed_name") {
        return BackendError::InvalidPath;
    }
    if sum_lc.contains("no_write_permission") || sum_lc.contains("team_folder") && sum_lc.contains("access") {
        return BackendError::PermissionDenied;
    }

    match status {
        StatusCode::NOT_FOUND => BackendError::NotFound,
        StatusCode::TOO_MANY_REQUESTS => BackendError::Timeout,
        StatusCode::FORBIDDEN if summary.is_empty() => BackendError::PermissionDenied,
        StatusCode::UNAUTHORIZED if summary.is_empty() => BackendError::PermissionDenied,
        _ => {
            let msg = if summary.is_empty() {
                format!("Dropbox HTTP {}", status.as_u16())
            } else {
                format!("Dropbox HTTP {}: {summary}", status.as_u16())
            };
            BackendError::Io(msg)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn dropbox_header_json_escapes_hangul_del_and_emoji_surrogate_pairs_to_pure_ascii() {
        let val = serde_json::json!({
            "path": "/문서함/한글 보고서 🚀.txt",
            "mode": "overwrite"
        });
        let encoded = to_dropbox_header_json(&val).unwrap();
        assert!(
            encoded.bytes().all(|b| (0x20..0x7F).contains(&b)),
            "Dropbox-API-Arg must contain exclusively printable ASCII: {encoded}"
        );
        // Must decode back to the exact original UTF-8 JSON value!
        let roundtrip: serde_json::Value = serde_json::from_str(&encoded).unwrap();
        assert_eq!(roundtrip, val);
    }

    // ─── In-Process Mock Dropbox OAuth2 + RPC v2 + Content v2 Server ─────

    struct MockDropboxServer {
        files: BTreeMap<String, (Vec<u8>, u64)>, // lower_path -> (bytes, rev_num)
        display_names: BTreeMap<String, String>, // lower_path -> display_path
        dirs: BTreeSet<String>,                  // lower_path
        next_rev: u64,
        active_access_token: String,
        active_refresh_token: String,
        expect_pkce_no_secret: bool,
        refresh_requests: usize,
        expire_next_401: bool,
        fail_next_429: usize,
        upload_sessions: HashMap<String, Vec<u8>>,
        upload_session_appends: usize,
        download_range_requests: usize,
    }

    impl Default for MockDropboxServer {
        fn default() -> Self {
            let mut dirs = BTreeSet::new();
            dirs.insert(String::from("/"));
            let mut display_names = BTreeMap::new();
            display_names.insert(String::from("/"), String::from("/"));
            Self {
                files: BTreeMap::new(),
                display_names,
                dirs,
                next_rev: 100,
                active_access_token: String::from("sl.initial_expired"),
                active_refresh_token: String::from("dbx-refresh-v1"),
                expect_pkce_no_secret: true,
                refresh_requests: 0,
                expire_next_401: false,
                fail_next_429: 0,
                upload_sessions: HashMap::new(),
                upload_session_appends: 0,
                download_range_requests: 0,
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
    ) {
        let mut head = format!(
            "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n",
            body.len()
        );
        for (k, v) in headers {
            head.push_str(&format!("{k}: {v}\r\n"));
        }
        head.push_str("\r\n");
        let _ = sock.write_all(head.as_bytes()).await;
        if !body.is_empty() {
            let _ = sock.write_all(body).await;
        }
        let _ = sock.flush().await;
    }

    fn leaf_of(p: &str) -> &str {
        p.rsplit('/').next().unwrap_or(p)
    }

    fn parent_of(p: &str) -> &str {
        match p.rfind('/') {
            Some(0) | None => "/",
            Some(idx) => &p[..idx],
        }
    }

    async fn spawn_mock_dropbox() -> (String, String, String, Arc<Mutex<MockDropboxServer>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let origin = format!("http://127.0.0.1:{port}");
        let api_base = format!("{origin}/2");
        let content_base = format!("{origin}/content/2");
        let token_ep = format!("{origin}/oauth2/token");

        let state = Arc::new(Mutex::new(MockDropboxServer::default()));
        let state_bg = state.clone();

        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let st = state_bg.clone();
                tokio::spawn(async move {
                    let Some((method, target, headers, body)) = read_http_req(&mut sock).await
                    else {
                        return;
                    };
                    if method != "POST" {
                        send_http_resp(&mut sock, 405, "Method Not Allowed", &[], b"").await;
                        return;
                    }

                    // 1. OAuth2 `/oauth2/token`
                    if target == "/oauth2/token" {
                        let form: HashMap<String, String> =
                            url::form_urlencoded::parse(&body).into_owned().collect();
                        let (status, payload) = {
                            let mut s = st.lock().unwrap();
                            s.refresh_requests += 1;
                            if s.expect_pkce_no_secret && form.contains_key("client_secret") {
                                (
                                    400,
                                    serde_json::json!({
                                        "error": "invalid_client",
                                        "error_description": "PKCE client must omit client_secret"
                                    })
                                    .to_string(),
                                )
                            } else if form.get("refresh_token").map(String::as_str)
                                != Some(s.active_refresh_token.as_str())
                            {
                                (
                                    400,
                                    serde_json::json!({
                                        "error": "invalid_grant",
                                        "error_description": "refresh token mismatch"
                                    })
                                    .to_string(),
                                )
                            } else {
                                let n = s.refresh_requests;
                                s.active_access_token = format!("sl.refreshed-{n}");
                                s.active_refresh_token = format!("dbx-refresh-v{}", n + 1);
                                (
                                    200,
                                    serde_json::json!({
                                        "token_type": "bearer",
                                        "access_token": s.active_access_token,
                                        "refresh_token": s.active_refresh_token,
                                        "expires_in": 14400
                                    })
                                    .to_string(),
                                )
                            }
                        };
                        send_http_resp(
                            &mut sock,
                            status,
                            if status == 200 { "OK" } else { "Bad Request" },
                            &[("Content-Type", "application/json")],
                            payload.as_bytes(),
                        )
                        .await;
                        return;
                    }

                    // Verify `Dropbox-API-Arg` header is strictly printable ASCII whenever present
                    if let Some(arg_hdr) = headers.get("dropbox-api-arg") {
                        if !arg_hdr.bytes().all(|b| (0x20..0x7F).contains(&b)) {
                            send_http_resp(
                                &mut sock,
                                400,
                                "Bad Request",
                                &[("Content-Type", "application/json")],
                                br#"{"error_summary":"non_ascii_dropbox_api_arg_header"}"#,
                            )
                            .await;
                            return;
                        }
                    }

                    // Bearer auth & simulated 401 / 429 checks
                    let gate_err = {
                        let mut s = st.lock().unwrap();
                        let want_auth = format!("Bearer {}", s.active_access_token);
                        if s.expire_next_401
                            || headers.get("authorization").map(String::as_str)
                                != Some(want_auth.as_str())
                        {
                            s.expire_next_401 = false;
                            Some(401u16)
                        } else if s.fail_next_429 > 0 {
                            s.fail_next_429 -= 1;
                            Some(429u16)
                        } else {
                            None
                        }
                    };
                    if gate_err == Some(401) {
                        send_http_resp(
                            &mut sock,
                            401,
                            "Unauthorized",
                            &[("Content-Type", "application/json")],
                            br#"{"error_summary":"expired_access_token/."}"#,
                        )
                        .await;
                        return;
                    } else if gate_err == Some(429) {
                        send_http_resp(
                            &mut sock,
                            429,
                            "Too Many Requests",
                            &[
                                ("Content-Type", "application/json"),
                                ("Retry-After", "1"),
                            ],
                            br#"{"error_summary":"too_many_requests/."}"#,
                        )
                        .await;
                        return;
                    }

                    match target.as_str() {
                        "/2/users/get_space_usage" => {
                            // Enforce Dropbox's strict literal `"null"` JSON body rule!
                            if body != b"null" {
                                send_http_resp(
                                    &mut sock,
                                    400,
                                    "Bad Request",
                                    &[],
                                    b"expected literal null JSON body",
                                )
                                .await;
                                return;
                            }
                            let json = serde_json::json!({
                                "used": 2_000_000_000u64,
                                "allocation": {
                                    ".tag": "individual",
                                    "allocated": 10_000_000_000u64
                                }
                            })
                            .to_string();
                            send_http_resp(
                                &mut sock,
                                200,
                                "OK",
                                &[("Content-Type", "application/json")],
                                json.as_bytes(),
                            )
                            .await;
                        }
                        "/2/files/get_metadata" => {
                            let req: serde_json::Value = serde_json::from_slice(&body).unwrap();
                            let p = req["path"].as_str().unwrap_or("");
                            if p.is_empty() || p == "/" {
                                send_http_resp(
                                    &mut sock,
                                    400,
                                    "Bad Request",
                                    &[],
                                    b"root get_metadata unsupported",
                                )
                                .await;
                                return;
                            }
                            let key = p.to_lowercase();
                            let found_json = {
                                let s = st.lock().unwrap();
                                if s.dirs.contains(&key) {
                                    let disp = s
                                        .display_names
                                        .get(&key)
                                        .cloned()
                                        .unwrap_or_else(|| p.to_string());
                                    Some(
                                        serde_json::json!({
                                            ".tag": "folder",
                                            "name": leaf_of(&disp),
                                            "path_display": disp
                                        })
                                        .to_string(),
                                    )
                                } else if let Some((data, rev)) = s.files.get(&key) {
                                    let disp = s
                                        .display_names
                                        .get(&key)
                                        .cloned()
                                        .unwrap_or_else(|| p.to_string());
                                    Some(
                                        serde_json::json!({
                                            ".tag": "file",
                                            "name": leaf_of(&disp),
                                            "path_display": disp,
                                            "size": data.len(),
                                            "rev": format!("{rev:012x}"),
                                            "client_modified": "2026-12-27T06:00:00Z",
                                            "server_modified": "2026-12-27T06:00:00Z",
                                            "is_downloadable": true
                                        })
                                        .to_string(),
                                    )
                                } else {
                                    None
                                }
                            };
                            if let Some(json) = found_json {
                                send_http_resp(
                                    &mut sock,
                                    200,
                                    "OK",
                                    &[("Content-Type", "application/json")],
                                    json.as_bytes(),
                                )
                                .await;
                            } else {
                                send_http_resp(
                                    &mut sock,
                                    409,
                                    "Conflict",
                                    &[("Content-Type", "application/json")],
                                    br#"{"error_summary":"path/not_found/."}"#,
                                )
                                .await;
                            }
                        }
                        "/2/files/list_folder" | "/2/files/list_folder/continue" => {
                            let req: serde_json::Value = serde_json::from_slice(&body).unwrap();
                            let is_cont = target.ends_with("/continue");
                            let (dir_key, page_num) = if is_cont {
                                let cur = req["cursor"].as_str().unwrap_or("/|1");
                                let (d, p) = cur.split_once('|').unwrap_or(("/", "1"));
                                (d.to_string(), p.parse::<usize>().unwrap_or(1))
                            } else {
                                let raw = req["path"].as_str().unwrap_or("");
                                let norm = if raw.is_empty() {
                                    String::from("/")
                                } else {
                                    raw.to_lowercase()
                                };
                                (norm, 0usize)
                            };

                            let resp_opt = {
                                let s = st.lock().unwrap();
                                if !s.dirs.contains(&dir_key) {
                                    if s.files.contains_key(&dir_key) {
                                        Err(br#"{"error_summary":"path/not_folder/."}"#.as_slice())
                                    } else {
                                        Err(br#"{"error_summary":"path/not_found/."}"#.as_slice())
                                    }
                                } else {
                                    let mut all = Vec::new();
                                    for d in &s.dirs {
                                        if d != "/" && parent_of(d) == dir_key {
                                            let disp = s.display_names.get(d).cloned().unwrap_or_else(|| d.clone());
                                            all.push(serde_json::json!({
                                                ".tag": "folder",
                                                "name": leaf_of(&disp),
                                                "path_display": disp
                                            }));
                                        }
                                    }
                                    for (f, (data, rev)) in &s.files {
                                        if parent_of(f) == dir_key {
                                            let disp = s.display_names.get(f).cloned().unwrap_or_else(|| f.clone());
                                            all.push(serde_json::json!({
                                                ".tag": "file",
                                                "name": leaf_of(&disp),
                                                "path_display": disp,
                                                "size": data.len(),
                                                "rev": format!("{rev:012x}"),
                                                "server_modified": "2026-12-27T06:00:00Z",
                                                "is_downloadable": true
                                            }));
                                        }
                                    }
                                    // Inject a non-downloadable Paper stub on page 0 ONLY inside `/paper_only`
                                    // (or when requested via `include_non_downloadable_files` on `/paper_only`),
                                    // plus on `/프로젝트 자료` while it still has files to test listing filter.
                                    let include_non_dl = req
                                        .get("include_non_downloadable_files")
                                        .and_then(|v| v.as_bool())
                                        .unwrap_or(true);
                                    if page_num == 0
                                        && (dir_key == "/paper_only"
                                            || (dir_key == "/프로젝트 자료" && !all.is_empty()))
                                        && (include_non_dl || dir_key == "/프로젝트 자료")
                                    {
                                        all.push(serde_json::json!({
                                            ".tag": "file",
                                            "name": "CloudDoc.paper",
                                            "size": 0,
                                            "is_downloadable": false
                                        }));
                                    }
                                    // Split across 2 pages when > 1 entry to exercise `list_folder/continue`
                                    let chunk_sz = 2usize;
                                    let start = page_num * chunk_sz;
                                    let slice: Vec<_> = all.iter().skip(start).take(chunk_sz).cloned().collect();
                                    let has_more = start + slice.len() < all.len();
                                    let cursor = if has_more {
                                        format!("{dir_key}|{}", page_num + 1)
                                    } else {
                                        String::new()
                                    };
                                    Ok(serde_json::json!({
                                        "entries": slice,
                                        "cursor": cursor,
                                        "has_more": has_more
                                    })
                                    .to_string())
                                }
                            };

                            match resp_opt {
                                Ok(json) => {
                                    send_http_resp(&mut sock, 200, "OK", &[("Content-Type", "application/json")], json.as_bytes()).await;
                                }
                                Err(err_body) => {
                                    send_http_resp(&mut sock, 409, "Conflict", &[("Content-Type", "application/json")], err_body).await;
                                }
                            }
                        }
                        "/2/files/create_folder_v2" => {
                            let req: serde_json::Value = serde_json::from_slice(&body).unwrap();
                            let p = req["path"].as_str().unwrap_or("");
                            let key = p.to_lowercase();
                            let (status, json) = {
                                let mut s = st.lock().unwrap();
                                if s.dirs.contains(&key) || s.files.contains_key(&key) {
                                    (409, String::from(r#"{"error_summary":"path/conflict/folder/."}"#))
                                } else {
                                    s.dirs.insert(key.clone());
                                    s.display_names.insert(key, p.to_string());
                                    (
                                        200,
                                        serde_json::json!({
                                            "metadata": {
                                                "name": leaf_of(p),
                                                "path_display": p
                                            }
                                        })
                                        .to_string(),
                                    )
                                }
                            };
                            send_http_resp(&mut sock, status, if status == 200 { "OK" } else { "Conflict" }, &[("Content-Type", "application/json")], json.as_bytes()).await;
                        }
                        "/2/files/delete_v2" => {
                            let req: serde_json::Value = serde_json::from_slice(&body).unwrap();
                            let p = req["path"].as_str().unwrap_or("");
                            let key = p.to_lowercase();
                            let ok = {
                                let mut s = st.lock().unwrap();
                                let removed_f = s.files.remove(&key).is_some();
                                let removed_d = s.dirs.remove(&key);
                                s.display_names.remove(&key);
                                removed_f || removed_d
                            };
                            if ok {
                                send_http_resp(&mut sock, 200, "OK", &[("Content-Type", "application/json")], br#"{"metadata":{".tag":"deleted"}}"#).await;
                            } else {
                                send_http_resp(&mut sock, 409, "Conflict", &[("Content-Type", "application/json")], br#"{"error_summary":"path_lookup/not_found/."}"#).await;
                            }
                        }
                        "/2/files/move_v2" => {
                            let req: serde_json::Value = serde_json::from_slice(&body).unwrap();
                            let from_p = req["from_path"].as_str().unwrap_or("");
                            let to_p = req["to_path"].as_str().unwrap_or("");
                            let from_k = from_p.to_lowercase();
                            let to_k = to_p.to_lowercase();
                            let (status, json) = {
                                let mut s = st.lock().unwrap();
                                if from_k != to_k && (s.files.contains_key(&to_k) || s.dirs.contains(&to_k)) {
                                    (409, String::from(r#"{"error_summary":"to/conflict/file/."}"#))
                                } else if let Some((data, rev)) = s.files.remove(&from_k) {
                                    s.display_names.remove(&from_k);
                                    s.files.insert(to_k.clone(), (data.clone(), rev));
                                    s.display_names.insert(to_k, to_p.to_string());
                                    (
                                        200,
                                        serde_json::json!({
                                            "metadata": {
                                                ".tag": "file",
                                                "name": leaf_of(to_p),
                                                "path_display": to_p,
                                                "size": data.len(),
                                                "rev": format!("{rev:012x}"),
                                                "server_modified": "2026-12-27T06:00:00Z"
                                            }
                                        })
                                        .to_string(),
                                    )
                                } else if s.dirs.remove(&from_k) {
                                    s.display_names.remove(&from_k);
                                    s.dirs.insert(to_k.clone());
                                    s.display_names.insert(to_k, to_p.to_string());
                                    (
                                        200,
                                        serde_json::json!({
                                            "metadata": {
                                                ".tag": "folder",
                                                "name": leaf_of(to_p),
                                                "path_display": to_p
                                            }
                                        })
                                        .to_string(),
                                    )
                                } else {
                                    (409, String::from(r#"{"error_summary":"from_lookup/not_found/."}"#))
                                }
                            };
                            send_http_resp(&mut sock, status, if status == 200 { "OK" } else { "Conflict" }, &[("Content-Type", "application/json")], json.as_bytes()).await;
                        }
                        "/content/2/files/upload" => {
                            let arg: serde_json::Value =
                                serde_json::from_str(headers.get("dropbox-api-arg").unwrap()).unwrap();
                            let p = arg["path"].as_str().unwrap().to_string();
                            let key = p.to_lowercase();
                            let rev = {
                                let mut s = st.lock().unwrap();
                                s.next_rev += 1;
                                let r = s.next_rev;
                                s.files.insert(key.clone(), (body.clone(), r));
                                s.display_names.insert(key, p.clone());
                                r
                            };
                            let json = serde_json::json!({
                                ".tag": "file",
                                "name": leaf_of(&p),
                                "path_display": p,
                                "size": body.len(),
                                "rev": format!("{rev:012x}"),
                                "server_modified": "2026-12-27T06:00:00Z"
                            })
                            .to_string();
                            send_http_resp(&mut sock, 200, "OK", &[("Content-Type", "application/json")], json.as_bytes()).await;
                        }
                        "/content/2/files/upload_session/start" => {
                            let sid = {
                                let mut s = st.lock().unwrap();
                                let id = format!("sess-{}", s.upload_sessions.len() + 1);
                                s.upload_sessions.insert(id.clone(), body);
                                id
                            };
                            let json = serde_json::json!({ "session_id": sid }).to_string();
                            send_http_resp(&mut sock, 200, "OK", &[("Content-Type", "application/json")], json.as_bytes()).await;
                        }
                        "/content/2/files/upload_session/append_v2" => {
                            let arg: serde_json::Value =
                                serde_json::from_str(headers.get("dropbox-api-arg").unwrap()).unwrap();
                            let sid = arg["cursor"]["session_id"].as_str().unwrap();
                            let off = arg["cursor"]["offset"].as_u64().unwrap() as usize;
                            let ok = {
                                let mut s = st.lock().unwrap();
                                s.upload_session_appends += 1;
                                if let Some(acc) = s.upload_sessions.get_mut(sid) {
                                    assert_eq!(acc.len(), off, "upload_session offset must match accumulated bytes");
                                    acc.extend_from_slice(&body);
                                    true
                                } else {
                                    false
                                }
                            };
                            if ok {
                                send_http_resp(&mut sock, 200, "OK", &[("Content-Type", "application/json")], b"null").await;
                            } else {
                                send_http_resp(&mut sock, 409, "Conflict", &[("Content-Type", "application/json")], br#"{"error_summary":"not_found/."}"#).await;
                            }
                        }
                        "/content/2/files/upload_session/finish" => {
                            let arg: serde_json::Value =
                                serde_json::from_str(headers.get("dropbox-api-arg").unwrap()).unwrap();
                            let sid = arg["cursor"]["session_id"].as_str().unwrap();
                            let off = arg["cursor"]["offset"].as_u64().unwrap() as usize;
                            let p = arg["commit"]["path"].as_str().unwrap().to_string();
                            let key = p.to_lowercase();
                            let res = {
                                let mut s = st.lock().unwrap();
                                if let Some(mut acc) = s.upload_sessions.remove(sid) {
                                    assert_eq!(acc.len(), off);
                                    acc.extend_from_slice(&body);
                                    let len = acc.len();
                                    s.next_rev += 1;
                                    let r = s.next_rev;
                                    s.files.insert(key.clone(), (acc, r));
                                    s.display_names.insert(key, p.clone());
                                    Some((len, r))
                                } else {
                                    None
                                }
                            };
                            if let Some((len, rev)) = res {
                                let json = serde_json::json!({
                                    ".tag": "file",
                                    "name": leaf_of(&p),
                                    "path_display": p,
                                    "size": len,
                                    "rev": format!("{rev:012x}"),
                                    "server_modified": "2026-12-27T06:00:00Z"
                                })
                                .to_string();
                                send_http_resp(&mut sock, 200, "OK", &[("Content-Type", "application/json")], json.as_bytes()).await;
                            } else {
                                send_http_resp(&mut sock, 409, "Conflict", &[("Content-Type", "application/json")], br#"{"error_summary":"not_found/."}"#).await;
                            }
                        }
                        "/content/2/files/download" => {
                            let arg: serde_json::Value =
                                serde_json::from_str(headers.get("dropbox-api-arg").unwrap()).unwrap();
                            let p = arg["path"].as_str().unwrap();
                            let key = p.to_lowercase();
                            let data_opt = {
                                let mut s = st.lock().unwrap();
                                s.download_range_requests += 1;
                                s.files.get(&key).map(|(d, _)| d.clone())
                            };
                            let Some(data) = data_opt else {
                                send_http_resp(&mut sock, 409, "Conflict", &[("Content-Type", "application/json")], br#"{"error_summary":"path/not_found/."}"#).await;
                                return;
                            };
                            if let Some(rng) = headers.get("range").and_then(|r| r.strip_prefix("bytes=")) {
                                let (s_str, e_str) = rng.split_once('-').unwrap();
                                let start: usize = s_str.parse().unwrap();
                                let end_incl: usize = e_str.parse().unwrap();
                                if start >= data.len() {
                                    send_http_resp(&mut sock, 416, "Range Not Satisfiable", &[], b"").await;
                                } else {
                                    let end = (end_incl + 1).min(data.len());
                                    send_http_resp(&mut sock, 206, "Partial Content", &[("Content-Type", "application/octet-stream")], &data[start..end]).await;
                                }
                            } else {
                                send_http_resp(&mut sock, 200, "OK", &[("Content-Type", "application/octet-stream")], &data).await;
                            }
                        }
                        _ => {
                            send_http_resp(&mut sock, 404, "Not Found", &[], b"unknown mock route").await;
                        }
                    }
                });
            }
        });

        (api_base, content_base, token_ep, state)
    }

    #[test]
    fn dropbox_backend_e2e_pkce_refresh_hangul_paths_range_reads_chunked_uploads_and_renames() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let (api_base, content_base, token_ep, srv_state) = rt.block_on(spawn_mock_dropbox());

        let rotated_tokens = Arc::new(Mutex::new(Vec::<String>::new()));
        let rot_capture = rotated_tokens.clone();

        // Start with NO `access_token` and NO `client_secret` (pure PKCE Public Client refresh!)
        let mut cfg = DropboxConfig::new(
            None,
            Some(SecretString::new("dbx-refresh-v1")),
            Some(String::from("dbx-app-key-123")),
            None,
        )
        .with_refresh_token_rotated_hook(Arc::new(move |new_rt| {
            rot_capture.lock().unwrap().push(new_rt.expose().to_string());
        }));
        cfg.api_base_url_override = Some(api_base);
        cfg.content_base_url_override = Some(content_base);
        cfg.token_endpoint_override = Some(token_ep);

        // Use small 64 KiB simple limit / 128 KiB session chunk limit to exercise multi-chunk upload sessions fast!
        let backend =
            DropboxBackend::connect_with_limits(cfg, 64 * 1024, 128 * 1024).expect("connect DropboxBackend");

        // 1. Verify space usage (`10 GB` total, `8 GB` free) & rotated refresh token callback
        let space = backend.space_info().unwrap();
        assert_eq!(space.total_bytes, 10_000_000_000);
        assert_eq!(space.free_bytes, 8_000_000_000);
        assert_eq!(
            rotated_tokens.lock().unwrap().as_slice(),
            &["dbx-refresh-v2"]
        );

        // 2. Create Korean Hangul folder & upload small 0-byte + UTF-8 file (tests `\uXXXX` `Dropbox-API-Arg`!)
        let dir_md = backend.create_dir("/프로젝트 자료").unwrap();
        assert!(dir_md.is_dir());
        assert_eq!(
            backend.create_dir("/프로젝트 자료").unwrap_err(),
            BackendError::AlreadyExists
        );

        let tmp_dir = std::env::temp_dir().join(format!("velomount_dbx_test_{}", now_filetime()));
        std::fs::create_dir_all(&tmp_dir).unwrap();

        let empty_file = tmp_dir.join("empty.bin");
        std::fs::write(&empty_file, b"").unwrap();
        let emd = backend
            .put_staged_file("/프로젝트 자료/빈파일.txt", &empty_file, 0)
            .unwrap();
        assert_eq!(emd.size, 0);

        let small_payload = b"Hello VeloMount Dropbox API v2 with Hangul & Emoji!";
        let small_file = tmp_dir.join("small.txt");
        std::fs::write(&small_file, small_payload).unwrap();
        let smd = backend
            .put_staged_file(
                "/프로젝트 자료/한글 메모 🚀.txt",
                &small_file,
                small_payload.len() as u64,
            )
            .unwrap();
        assert_eq!(smd.size, small_payload.len() as u64);
        assert!(smd.etag.is_some());

        // 3. Simulate mid-session `401 expired_access_token` + `429 Too Many Requests` and verify transparent recovery!
        {
            let mut s = srv_state.lock().unwrap();
            s.expire_next_401 = true;
            s.fail_next_429 = 1;
        }
        let mut slice_buf = [0u8; 16];
        let n = backend
            .read_at("/프로젝트 자료/한글 메모 🚀.txt", 6, &mut slice_buf)
            .unwrap();
        assert_eq!(&slice_buf[..n], b"VeloMount Dropbo");
        // Reading past EOF (`416 Range Not Satisfiable`) returns `Ok(0)` cleanly
        assert_eq!(
            backend
                .read_at("/프로젝트 자료/한글 메모 🚀.txt", 99_999, &mut slice_buf)
                .unwrap(),
            0
        );

        // 4. Multi-chunk streaming upload session (`start` -> `append_v2` -> `finish`) with live progress
        let big_len = 340 * 1024usize; // 340 KiB -> 128K (start) + 128K (append_v2) + 84K (finish)
        let big_data: Vec<u8> = (0..big_len).map(|i| (i % 251) as u8).collect();
        let big_file = tmp_dir.join("big.bin");
        std::fs::write(&big_file, &big_data).unwrap();
        let progress_calls = AtomicUsize::new(0);
        let bmd = backend
            .put_staged_file_with_progress(
                "/프로젝트 자료/대용량.bin",
                &big_file,
                big_len as u64,
                None,
                None,
                &|_sent| {
                    progress_calls.fetch_add(1, Ordering::Relaxed);
                },
            )
            .unwrap();
        assert_eq!(bmd.size, big_len as u64);
        assert_eq!(progress_calls.load(Ordering::Relaxed), 3);
        assert!(srv_state.lock().unwrap().upload_session_appends >= 1);

        let mut verify_mid = vec![0u8; 4096];
        let rn = backend
            .read_at("/프로젝트 자료/대용량.bin", 200_000, &mut verify_mid)
            .unwrap();
        assert_eq!(rn, 4096);
        assert_eq!(&verify_mid[..], &big_data[200_000..204_096]);

        // 5. Paginated `list_folder` + `list_folder/continue` (filters out `CloudDoc.paper` non-downloadable stub)
        let listed = backend.list_dir("/프로젝트 자료").unwrap();
        let names: Vec<&str> = listed.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(
            names,
            vec!["대용량.bin", "빈파일.txt", "한글 메모 🚀.txt"]
        );

        // 6. Non-empty `remove_dir` rejected; atomic overwrite `rename` (`MoveFileEx` style) succeeds
        assert_eq!(
            backend.remove_dir("/프로젝트 자료").unwrap_err(),
            BackendError::DirectoryNotEmpty
        );
        assert_eq!(
            backend
                .rename(
                    "/프로젝트 자료/한글 메모 🚀.txt",
                    "/프로젝트 자료/빈파일.txt",
                    false
                )
                .unwrap_err(),
            BackendError::AlreadyExists
        );
        let renamed_md = backend
            .rename_with_lock_returning_meta(
                "/프로젝트 자료/한글 메모 🚀.txt",
                "/프로젝트 자료/빈파일.txt",
                true,
                None,
                None,
            )
            .unwrap()
            .expect("move_v2 returns updated metadata");
        assert_eq!(renamed_md.size, small_payload.len() as u64);

        // Clean up files and empty directory
        backend.remove_file("/프로젝트 자료/빈파일.txt").unwrap();
        backend.remove_file("/프로젝트 자료/대용량.bin").unwrap();
        backend.remove_dir("/프로젝트 자료").unwrap();
        assert_eq!(
            backend.stat("/프로젝트 자료").unwrap_err(),
            BackendError::NotFound
        );

        // 7. Folder containing ONLY a hidden non-downloadable `.paper` stub must NOT be deleted!
        backend.create_dir("/paper_only").unwrap();
        assert!(
            backend.list_dir("/paper_only").unwrap().is_empty(),
            "non-downloadable .paper stub is hidden in Explorer listing"
        );
        assert!(
            !backend.is_dir_empty_for_delete("/paper_only").unwrap(),
            "raw empty-dir check must detect hidden .paper stub"
        );
        assert_eq!(
            backend.remove_dir("/paper_only"),
            Err(BackendError::DirectoryNotEmpty),
            "remove_dir must block recursive deletion when hidden .paper stub exists"
        );

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }
}
