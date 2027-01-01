// Copyright 2026 VeloMount Contributors
// SPDX-License-Identifier: Apache-2.0

//! RFC 4918 WebDAV Class 2 (`LOCK` / `UNLOCK` / `PROPFIND lockdiscovery`) and conditional
//! `If-Match` / `If` (`PUT`, `MOVE`, `DELETE`) HTTP client built directly on VeloMount's
//! `reqwest` + `TlsCertPolicy` + RFC 7616 Digest pipeline with zero additional dependencies.

use std::path::Path;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use base64::Engine as _;
use bytes::Bytes;
use futures_core::Stream;
use http::header::{AUTHORIZATION, CONTENT_LENGTH, CONTENT_TYPE, ETAG, IF_MATCH};
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use percent_encoding::{percent_decode_str, utf8_percent_encode, AsciiSet, CONTROLS};
use tokio::io::{AsyncRead, ReadBuf};
use winfsp_dl::now_filetime;

use crate::backend::{
    BackendError, BackendResult, BackendSpace, EntryKind, NativeLockOutcome, RemoteLockInfo,
    RemoteMetadata, VolumeSpaceReport,
};
#[cfg(test)]
use crate::cloud::http_transport::build_policy_reqwest_client;
use crate::cloud::http_transport::DigestAuthState;
use crate::security::{check_remote_entry_name, EntryNameCheck, SecretString};
#[cfg(test)]
use crate::tls::{TlsCertPolicy, TlsPeerFingerprintSlot};
use crate::volume_space::{
    aggregate_statvfs_samples, is_skippable_discovery_dir, StatvfsSample,
};

/// RFC 3986 path-segment percent-encoding set matching WebDAV / Apache `mod_dav` / Tomcat expectations.
const PATH_SEGMENT_ENCODE_SET: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'#')
    .add(b'%')
    .add(b'/')
    .add(b'<')
    .add(b'>')
    .add(b'?')
    .add(b'[')
    .add(b'\\')
    .add(b']')
    .add(b'^')
    .add(b'`')
    .add(b'{')
    .add(b'|')
    .add(b'}')
    .add(b'+');

const OWNER_TAG_PREFIX: &str = " [velomount:";
/// Files larger than 256 KiB stream directly from disk via `ProgressFileStream` (64 KiB chunks)
/// with a fixed `Content-Length` header instead of buffering the entire file in memory.
const WEBDAV_STREAMING_THRESHOLD_BYTES: u64 = 256 * 1024;
const WEBDAV_STREAM_CHUNK_BYTES: usize = 64 * 1024;
const WEBDAV_STALL_TIMEOUT_FLOOR: Duration = Duration::from_secs(60);

/// Single-owner async file stream reporting lock-free read progress via an `AtomicU64`.
///
/// Crucially avoids `File::try_clone()` + `stream_position()` on a duplicated Windows handle:
/// on Windows, `SetFilePointerEx(h, 0, FILE_CURRENT)` executes a non-atomic query+set on the
/// shared `FILE_OBJECT->CurrentByteOffset` that races with concurrent `ReadFile`, silently
/// rewinding the stream by one chunk and corrupting uploaded files!
struct ProgressFileStream {
    file: tokio::fs::File,
    buf: Vec<u8>,
    bytes_read: Arc<AtomicU64>,
    remaining: u64,
}

impl ProgressFileStream {
    fn new(file: tokio::fs::File, total_len: u64, bytes_read: Arc<AtomicU64>) -> Self {
        let cap = (total_len as usize).clamp(4096, WEBDAV_STREAM_CHUNK_BYTES);
        Self {
            file,
            buf: vec![0u8; cap],
            bytes_read,
            remaining: total_len,
        }
    }
}

impl Stream for ProgressFileStream {
    type Item = std::io::Result<Bytes>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        if this.remaining == 0 {
            return Poll::Ready(None);
        }
        let max_want = (this.remaining as usize).min(this.buf.len());
        let mut read_buf = ReadBuf::new(&mut this.buf[..max_want]);
        match Pin::new(&mut this.file).poll_read(cx, &mut read_buf) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => {
                this.remaining = 0;
                Poll::Ready(Some(Err(e)))
            }
            Poll::Ready(Ok(())) => {
                let n = read_buf.filled().len();
                if n == 0 {
                    this.remaining = 0;
                    Poll::Ready(None)
                } else {
                    let n_u64 = n as u64;
                    this.remaining = this.remaining.saturating_sub(n_u64);
                    this.bytes_read.fetch_add(n_u64, Ordering::Relaxed);
                    Poll::Ready(Some(Ok(Bytes::copy_from_slice(read_buf.filled()))))
                }
            }
        }
    }
}

#[derive(Clone)]
enum WebDavAuth {
    None,
    Bearer(SecretString),
    BasicOrDigest {
        basic_header: HeaderValue,
        digest: Arc<DigestAuthState>,
    },
}

/// Companion RFC 4918 WebDAV protocol client for locking and conditional conflict-safe writes.
pub(crate) struct WebDavDavClient {
    client: reqwest::Client,
    endpoint_base: String,
    root_prefix: String,
    auth: WebDavAuth,
    supports_class2: AtomicBool,
    /// Tracks whether at least one authenticated HTTP round-trip (e.g. mount-time `OPTIONS`)
    /// has already probed whether the server requires Digest auth, avoiding a wasted `OPTIONS`
    /// RTT before every `> 256 KiB` upload on Basic-Auth WebDAV servers.
    digest_probed: AtomicBool,
    op_timeout: Duration,
    io_timeout: Duration,
}

impl WebDavDavClient {
    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        endpoint: &str,
        root: &str,
        username: Option<&str>,
        password: Option<&SecretString>,
        token: Option<&SecretString>,
        tls_policy: &TlsCertPolicy,
        op_timeout: Duration,
        io_timeout: Duration,
    ) -> BackendResult<(Self, Arc<TlsPeerFingerprintSlot>)> {
        let (client, peer_slot) =
            build_policy_reqwest_client(endpoint, tls_policy, Duration::from_secs(15))?;
        let dav = Self::new_with_shared(
            client,
            None,
            endpoint,
            root,
            username,
            password,
            token,
            op_timeout,
            io_timeout,
        )?;
        Ok((dav, peer_slot))
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new_with_shared(
        client: reqwest::Client,
        shared_digest: Option<Arc<DigestAuthState>>,
        endpoint: &str,
        root: &str,
        username: Option<&str>,
        password: Option<&SecretString>,
        token: Option<&SecretString>,
        op_timeout: Duration,
        io_timeout: Duration,
    ) -> BackendResult<Self> {
        let auth = if let Some(tok) = token.filter(|t| !t.is_empty()) {
            WebDavAuth::Bearer(tok.clone())
        } else if let Some(user) = username.map(str::trim).filter(|u| !u.is_empty()) {
            let pw_owned = password
                .cloned()
                .unwrap_or_else(|| SecretString::new(""));
            let raw_pair = format!("{user}:{}", pw_owned.expose());
            let b64 = base64::engine::general_purpose::STANDARD.encode(raw_pair.as_bytes());
            let basic_header = HeaderValue::from_str(&format!("Basic {b64}"))
                .map_err(|e| BackendError::Io(format!("invalid Basic auth header: {e}")))?;
            let digest = shared_digest
                .unwrap_or_else(|| Arc::new(DigestAuthState::new(user.to_string(), pw_owned)));
            WebDavAuth::BasicOrDigest {
                basic_header,
                digest,
            }
        } else {
            WebDavAuth::None
        };

        let endpoint_base = endpoint.trim_end_matches('/').to_string();
        let root_trim = root.trim_matches('/');
        let root_prefix = if root_trim.is_empty() {
            String::new()
        } else {
            format!("/{}", encode_rel_segments(root_trim))
        };

        Ok(Self {
            client,
            endpoint_base,
            root_prefix,
            auth,
            supports_class2: AtomicBool::new(false),
            digest_probed: AtomicBool::new(false),
            op_timeout,
            io_timeout,
        })
    }

    pub(crate) fn supports_class2(&self) -> bool {
        self.supports_class2.load(Ordering::Acquire)
    }

    /// Probes the server with `OPTIONS` to detect RFC 4918 Class 2 locking (`DAV: 1, 2`).
    pub(crate) async fn probe_capabilities(&self) -> bool {
        let root_url = format!("{}{}/", self.endpoint_base, self.root_prefix);
        let Ok(resp) = self
            .send_authed(
                Method::OPTIONS,
                &root_url,
                HeaderMap::new(),
                Vec::new(),
                self.op_timeout,
            )
            .await
        else {
            return false;
        };

        let mut class2 = false;
        for hv in resp.headers().get_all("dav") {
            if let Ok(s) = hv.to_str() {
                if s.split(',').any(|tok| tok.trim() == "2") {
                    class2 = true;
                    break;
                }
            }
        }
        // Also check `Allow` header as a secondary signal when `DAV` is stripped by a proxy
        if class2 {
            let allow_blocks_lock = resp
                .headers()
                .get_all("allow")
                .iter()
                .filter_map(|hv| hv.to_str().ok())
                .any(|s| !s.is_empty())
                && !resp
                    .headers()
                    .get_all("allow")
                    .iter()
                    .filter_map(|hv| hv.to_str().ok())
                    .any(|s| s.split(',').any(|m| m.trim().eq_ignore_ascii_case("LOCK")));
            if allow_blocks_lock {
                class2 = false;
            }
        }

        self.supports_class2.store(class2, Ordering::Release);
        class2
    }

    fn build_url(&self, rel_path: &str, trailing_slash: bool) -> BackendResult<String> {
        if rel_path.is_empty() || !rel_path.starts_with('/') || rel_path.contains('\0') || rel_path.contains('\\') {
            return Err(BackendError::InvalidPath);
        }
        if rel_path == "/" {
            return Ok(format!("{}{}/", self.endpoint_base, self.root_prefix));
        }
        let mut encoded = String::new();
        for seg in rel_path.split('/').filter(|s| !s.is_empty()) {
            if check_remote_entry_name(seg) != EntryNameCheck::Valid {
                return Err(BackendError::InvalidPath);
            }
            encoded.push('/');
            encoded.push_str(&utf8_percent_encode(seg, PATH_SEGMENT_ENCODE_SET).to_string());
        }
        if trailing_slash {
            encoded.push('/');
        }
        Ok(format!("{}{}{}", self.endpoint_base, self.root_prefix, encoded))
    }

    fn uri_path_and_query(url_str: &str) -> String {
        match url::Url::parse(url_str) {
            Ok(u) => match u.query() {
                Some(q) => format!("{}?{q}", u.path()),
                None => u.path().to_string(),
            },
            Err(_) => String::from("/"),
        }
    }

    async fn send_authed(
        &self,
        method: Method,
        url_str: &str,
        extra_headers: HeaderMap,
        body: Vec<u8>,
        timeout: Duration,
    ) -> BackendResult<reqwest::Response> {
        let method_str = method.as_str().to_string();
        let uri_pq = Self::uri_path_and_query(url_str);

        let initial_auth = match &self.auth {
            WebDavAuth::None => None,
            WebDavAuth::Bearer(tok) => {
                HeaderValue::from_str(&format!("Bearer {}", tok.expose())).ok()
            }
            WebDavAuth::BasicOrDigest {
                basic_header,
                digest,
            } => digest
                .preemptive_header(&method_str, &uri_pq)
                .or_else(|| Some(basic_header.clone())),
        };

        let mut req = self
            .client
            .request(method.clone(), url_str)
            .timeout(timeout)
            .headers(extra_headers.clone());
        if let Some(hv) = initial_auth {
            req = req.header(AUTHORIZATION, hv);
        }
        if !body.is_empty() {
            req = req.body(body.clone());
        }

        let resp = req.send().await.map_err(map_reqwest_err)?;
        self.digest_probed.store(true, Ordering::Release);
        if resp.status() != StatusCode::UNAUTHORIZED {
            return Ok(resp);
        }

        let WebDavAuth::BasicOrDigest { digest, .. } = &self.auth else {
            return Ok(resp);
        };
        let Some(digest_hv) = digest.update_and_sign(resp.headers(), &method_str, &uri_pq) else {
            return Ok(resp);
        };

        let mut retry = self
            .client
            .request(method, url_str)
            .timeout(timeout)
            .headers(extra_headers)
            .header(AUTHORIZATION, digest_hv);
        if !body.is_empty() {
            retry = retry.body(body);
        }
        retry.send().await.map_err(map_reqwest_err)
    }

    /// Acquires an RFC 4918 exclusive write lock on `rel_path`.
    pub(crate) async fn lock_exclusive(
        &self,
        rel_path: &str,
        owner: &str,
        client_id: &str,
        ttl_secs: u64,
    ) -> BackendResult<NativeLockOutcome> {
        let url_str = self.build_url(rel_path, false)?;
        let owner_text = format_owner_tag(owner, client_id);
        let xml_body = format!(
            "<?xml version=\"1.0\" encoding=\"utf-8\" ?>\
             <D:lockinfo xmlns:D=\"DAV:\">\
             <D:lockscope><D:exclusive/></D:lockscope>\
             <D:locktype><D:write/></D:locktype>\
             <D:owner>{}</D:owner>\
             </D:lockinfo>",
            escape_xml(&owner_text)
        );

        let mut headers = HeaderMap::new();
        headers.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("application/xml; charset=utf-8"),
        );
        headers.insert(HeaderName::from_static("depth"), HeaderValue::from_static("0"));
        if let Ok(hv) = HeaderValue::from_str(&format!("Second-{}", ttl_secs.max(30))) {
            headers.insert(HeaderName::from_static("timeout"), hv);
        }

        let lock_method = Method::from_bytes(b"LOCK")
            .map_err(|e| BackendError::Io(format!("invalid LOCK method: {e}")))?;
        let resp = self
            .send_authed(lock_method, &url_str, headers, xml_body.into_bytes(), self.op_timeout)
            .await?;

        let status = resp.status();
        let resp_lock_token = resp
            .headers()
            .get("lock-token")
            .and_then(|v| v.to_str().ok())
            .map(strip_angle_brackets);
        let body_text = resp.text().await.unwrap_or_default();

        match status {
            StatusCode::OK | StatusCode::CREATED => {
                let parsed = parse_activelock_info(&body_text);
                let token = resp_lock_token
                    .or_else(|| parsed.as_ref().and_then(|p| p.token.clone()))
                    .ok_or_else(|| {
                        BackendError::Io(String::from("WebDAV LOCK response omitted lock token"))
                    })?;
                let timeout = parsed.as_ref().map(|p| p.timeout_secs).unwrap_or(ttl_secs);
                Ok(NativeLockOutcome::Acquired(RemoteLockInfo {
                    token: Some(token),
                    owner: owner.to_string(),
                    client_id: Some(client_id.to_string()),
                    timeout_secs: timeout,
                }))
            }
            StatusCode::LOCKED => {
                let info = self.query_lock(rel_path).await.ok().flatten().unwrap_or(RemoteLockInfo {
                    token: None,
                    owner: String::from("another user"),
                    client_id: None,
                    timeout_secs: ttl_secs,
                });
                // If the active lock actually belongs to our own `client_id` and server exposed the token, reuse it.
                if info.client_id.as_deref() == Some(client_id) && info.token.is_some() {
                    Ok(NativeLockOutcome::Acquired(info))
                } else {
                    Ok(NativeLockOutcome::AlreadyLockedByOther(info))
                }
            }
            StatusCode::METHOD_NOT_ALLOWED
            | StatusCode::NOT_IMPLEMENTED
            | StatusCode::BAD_REQUEST => {
                self.supports_class2.store(false, Ordering::Release);
                Ok(NativeLockOutcome::Unsupported)
            }
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => Err(BackendError::PermissionDenied),
            StatusCode::NOT_FOUND => Err(BackendError::NotFound),
            other => Err(BackendError::Io(format!("WebDAV LOCK failed with HTTP {other}"))),
        }
    }

    /// Refreshes an existing RFC 4918 exclusive lock lease using `If: (<token>)`.
    pub(crate) async fn refresh_lock(
        &self,
        rel_path: &str,
        token: &str,
        ttl_secs: u64,
    ) -> BackendResult<()> {
        let url_str = self.build_url(rel_path, false)?;
        let mut headers = HeaderMap::new();
        let if_val = format!("(<{}>)", strip_angle_brackets(token));
        headers.insert(
            HeaderName::from_static("if"),
            HeaderValue::from_str(&if_val)
                .map_err(|e| BackendError::Io(format!("invalid If header: {e}")))?,
        );
        if let Ok(hv) = HeaderValue::from_str(&format!("Second-{}", ttl_secs.max(30))) {
            headers.insert(HeaderName::from_static("timeout"), hv);
        }

        let lock_method = Method::from_bytes(b"LOCK")
            .map_err(|e| BackendError::Io(format!("invalid LOCK method: {e}")))?;
        let resp = self
            .send_authed(lock_method, &url_str, headers, Vec::new(), self.op_timeout)
            .await?;

        match resp.status() {
            StatusCode::OK => Ok(()),
            StatusCode::LOCKED => Err(BackendError::Locked { owner: None }),
            StatusCode::PRECONDITION_FAILED => {
                Err(BackendError::Conflict(String::from("lock token expired")))
            }
            StatusCode::METHOD_NOT_ALLOWED | StatusCode::NOT_IMPLEMENTED => {
                Err(BackendError::Unsupported)
            }
            StatusCode::NOT_FOUND => Err(BackendError::NotFound),
            other => Err(BackendError::Io(format!(
                "WebDAV LOCK refresh failed with HTTP {other}"
            ))),
        }
    }

    /// Releases an RFC 4918 lock via `UNLOCK` + `Lock-Token: <token>`.
    pub(crate) async fn unlock(&self, rel_path: &str, token: &str) -> BackendResult<()> {
        let url_str = self.build_url(rel_path, false)?;
        let mut headers = HeaderMap::new();
        let lt_val = format!("<{}>", strip_angle_brackets(token));
        headers.insert(
            HeaderName::from_static("lock-token"),
            HeaderValue::from_str(&lt_val)
                .map_err(|e| BackendError::Io(format!("invalid Lock-Token header: {e}")))?,
        );

        let unlock_method = Method::from_bytes(b"UNLOCK")
            .map_err(|e| BackendError::Io(format!("invalid UNLOCK method: {e}")))?;
        let resp = self
            .send_authed(unlock_method, &url_str, headers, Vec::new(), self.op_timeout)
            .await?;

        match resp.status() {
            StatusCode::NO_CONTENT
            | StatusCode::OK
            | StatusCode::NOT_FOUND
            | StatusCode::CONFLICT
            | StatusCode::BAD_REQUEST => Ok(()),
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => Err(BackendError::PermissionDenied),
            StatusCode::METHOD_NOT_ALLOWED | StatusCode::NOT_IMPLEMENTED => {
                Err(BackendError::Unsupported)
            }
            other => Err(BackendError::Io(format!("WebDAV UNLOCK failed with HTTP {other}"))),
        }
    }

    /// Queries `<D:lockdiscovery>` on a single resource (`PROPFIND Depth: 0`).
    pub(crate) async fn query_lock(&self, rel_path: &str) -> BackendResult<Option<RemoteLockInfo>> {
        let url_str = self.build_url(rel_path, false)?;
        let xml_body = "<?xml version=\"1.0\" encoding=\"utf-8\" ?>\
            <D:propfind xmlns:D=\"DAV:\"><D:prop><D:lockdiscovery/></D:prop></D:propfind>";
        let mut headers = HeaderMap::new();
        headers.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("application/xml; charset=utf-8"),
        );
        headers.insert(HeaderName::from_static("depth"), HeaderValue::from_static("0"));

        let propfind = Method::from_bytes(b"PROPFIND")
            .map_err(|e| BackendError::Io(format!("invalid PROPFIND method: {e}")))?;
        let resp = self
            .send_authed(
                propfind,
                &url_str,
                headers,
                xml_body.as_bytes().to_vec(),
                self.op_timeout,
            )
            .await?;

        match resp.status() {
            StatusCode::MULTI_STATUS | StatusCode::OK => {
                let text = resp.text().await.unwrap_or_default();
                Ok(parse_activelock_info(&text))
            }
            StatusCode::NOT_FOUND => Err(BackendError::NotFound),
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => Err(BackendError::PermissionDenied),
            _ => Ok(None),
        }
    }

    /// Discovers active locks on all immediate children of `dir_rel_path` in a single `PROPFIND Depth: 1`.
    pub(crate) async fn list_dir_locks(
        &self,
        dir_rel_path: &str,
    ) -> BackendResult<Vec<(String, RemoteLockInfo)>> {
        if !self.supports_class2() {
            return Ok(Vec::new());
        }
        let url_str = self.build_url(dir_rel_path, true)?;
        let xml_body = "<?xml version=\"1.0\" encoding=\"utf-8\" ?>\
            <D:propfind xmlns:D=\"DAV:\"><D:prop><D:lockdiscovery/></D:prop></D:propfind>";
        let mut headers = HeaderMap::new();
        headers.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("application/xml; charset=utf-8"),
        );
        headers.insert(HeaderName::from_static("depth"), HeaderValue::from_static("1"));

        let propfind = Method::from_bytes(b"PROPFIND")
            .map_err(|e| BackendError::Io(format!("invalid PROPFIND method: {e}")))?;
        let resp = self
            .send_authed(
                propfind,
                &url_str,
                headers,
                xml_body.as_bytes().to_vec(),
                self.op_timeout,
            )
            .await?;

        if resp.status() != StatusCode::MULTI_STATUS && resp.status() != StatusCode::OK {
            return Ok(Vec::new());
        }
        let text = resp.text().await.unwrap_or_default();
        let base_url_path = Self::uri_path_and_query(&url_str);
        let base_dir_clean = decode_url_path(base_url_path.split('?').next().unwrap_or("/"));
        let base_dir_norm = base_dir_clean.trim_end_matches('/');

        let mut out = Vec::new();
        for resp_block in extract_all_tag_bodies(&text, "response") {
            let Some(lock_info) = parse_activelock_info(&resp_block) else {
                continue;
            };
            let Some(raw_href) = extract_first_tag_body(&resp_block, "href") else {
                continue;
            };
            let href_path = match url::Url::parse(raw_href.trim()) {
                Ok(u) => decode_url_path(u.path()),
                Err(_) => decode_url_path(raw_href.trim()),
            };
            let trimmed = href_path.trim_end_matches('/');
            let child_name = if base_dir_norm.is_empty() {
                trimmed.trim_start_matches('/')
            } else if let Some(rest) = trimmed
                .strip_prefix(base_dir_norm)
                .and_then(|s| s.strip_prefix('/'))
            {
                rest
            } else {
                continue;
            };
            if child_name.is_empty() || child_name.contains('/') {
                continue;
            }
            if check_remote_entry_name(child_name) == EntryNameCheck::Valid {
                out.push((child_name.to_string(), lock_info));
            }
        }
        Ok(out)
    }

    /// Streams a WebDAV `PUT` directly from `staged_path` with a fixed `Content-Length` header
    /// (avoiding `Transfer-Encoding: chunked` rejections on legacy NAS servers), RFC 7616 Digest
    /// `401` retry (re-opening the file cleanly on retry), real-time progress reporting via the
    /// shared kernel file-offset probe, and idle-stall timeout protection (so multi-GiB uploads on
    /// slow links never falsely trip a 60s total-request timeout).
    async fn send_streaming_put(
        &self,
        url_str: &str,
        extra_headers: HeaderMap,
        staged_path: &Path,
        expected_size: u64,
        on_progress: &(dyn Fn(u64) + Send + Sync),
    ) -> BackendResult<reqwest::Response> {
        let uri_pq = Self::uri_path_and_query(url_str);
        let stall_timeout = self.io_timeout.max(WEBDAV_STALL_TIMEOUT_FLOOR);

        // If Digest auth hasn't been probed yet and no cached nonce exists, warm it once with a
        // 0-byte OPTIONS request before streaming gigabytes. Once Basic auth is confirmed (e.g.
        // by mount-time `probe_capabilities()`), skip the redundant `OPTIONS` RTT on every PUT.
        if let WebDavAuth::BasicOrDigest { digest, .. } = &self.auth {
            if digest.preemptive_header("PUT", &uri_pq).is_none()
                && !self.digest_probed.swap(true, Ordering::AcqRel)
            {
                let root_url = format!("{}{}/", self.endpoint_base, self.root_prefix);
                let _ = self
                    .send_authed(
                        Method::OPTIONS,
                        &root_url,
                        HeaderMap::new(),
                        Vec::new(),
                        self.op_timeout,
                    )
                    .await;
            }
        }

        let mut override_auth: Option<HeaderValue> = None;

        for attempt in 0..2 {
            let auth_hdr = if let Some(hv) = override_auth.take() {
                Some(hv)
            } else {
                match &self.auth {
                    WebDavAuth::None => None,
                    WebDavAuth::Bearer(tok) => {
                        HeaderValue::from_str(&format!("Bearer {}", tok.expose())).ok()
                    }
                    WebDavAuth::BasicOrDigest {
                        basic_header,
                        digest,
                    } => digest
                        .preemptive_header("PUT", &uri_pq)
                        .or_else(|| Some(basic_header.clone())),
                }
            };

            let std_file = std::fs::File::open(staged_path)
                .map_err(|e| BackendError::Io(format!("failed opening staged file: {e}")))?;
            let actual_len = std_file
                .metadata()
                .map(|m| m.len())
                .unwrap_or(expected_size);
            let tokio_file = tokio::fs::File::from_std(std_file);
            let bytes_read = Arc::new(AtomicU64::new(0));
            let stream = ProgressFileStream::new(tokio_file, actual_len, bytes_read.clone());

            let mut req = self
                .client
                .request(Method::PUT, url_str)
                .headers(extra_headers.clone())
                .header(CONTENT_LENGTH, actual_len)
                .body(reqwest::Body::wrap_stream(stream));
            if let Some(hv) = auth_hdr {
                req = req.header(AUTHORIZATION, hv);
            }

            let send_fut = req.send();
            tokio::pin!(send_fut);

            let mut ticker = tokio::time::interval(Duration::from_millis(250));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            let mut last_pos = 0u64;
            let mut last_progress_at = Instant::now();

            let resp = loop {
                tokio::select! {
                    res = &mut send_fut => {
                        break res.map_err(map_reqwest_err)?;
                    }
                    _ = ticker.tick() => {
                        let clamped = bytes_read.load(Ordering::Relaxed).min(actual_len);
                        if clamped > last_pos {
                            last_pos = clamped;
                            last_progress_at = Instant::now();
                            on_progress(clamped);
                        }
                        if last_progress_at.elapsed() >= stall_timeout {
                            return Err(BackendError::Timeout);
                        }
                    }
                }
            };

            if resp.status() == StatusCode::UNAUTHORIZED && attempt == 0 {
                if let WebDavAuth::BasicOrDigest { digest, .. } = &self.auth {
                    if let Some(digest_hv) =
                        digest.update_and_sign(resp.headers(), "PUT", &uri_pq)
                    {
                        override_auth = Some(digest_hv);
                        continue;
                    }
                }
            }
            return Ok(resp);
        }

        Err(BackendError::PermissionDenied)
    }

    /// Performs a WebDAV `PUT` (streaming from disk with fixed `Content-Length` when larger than
    /// 256 KiB so multi-GiB files use ~8 KiB RAM) with optional `If-Match` and/or `If: (<token>)`.
    pub(crate) async fn put_streaming(
        &self,
        rel_path: &str,
        staged_path: &Path,
        expected_size: u64,
        expected_etag: Option<&str>,
        lock_token: Option<&str>,
        on_progress: &(dyn Fn(u64) + Send + Sync),
    ) -> BackendResult<RemoteMetadata> {
        let url_str = self.build_url(rel_path, false)?;

        let mut headers = HeaderMap::new();
        // RFC 7232 §3.1: `If-Match` strictly uses strong comparison; sending a Weak ETag
        // (`W/"..."`, which Apache `mod_dav` emits for same-second writes) unconditionally
        // triggers HTTP 412 Precondition Failed even when nobody else modified the file!
        if let Some(etag) = expected_etag
            .map(str::trim)
            .filter(|s| !s.is_empty() && !is_weak_etag(s))
        {
            let formatted_etag = format_if_match_etag(etag);
            if let Ok(hv) = HeaderValue::from_str(&formatted_etag) {
                headers.insert(IF_MATCH, hv);
            }
        }
        if let Some(tok) = lock_token.map(strip_angle_brackets).filter(|s| !s.is_empty()) {
            if let Ok(hv) = HeaderValue::from_str(&format!("(<{tok}>)")) {
                headers.insert(HeaderName::from_static("if"), hv);
            }
        }

        // Retry transient connection drops (e.g. server closing an idle HTTP/1.1 keep-alive
        // socket at `MaxKeepAliveRequests` right as PUT starts) since PUT is idempotent.
        let mut resp_opt: Option<reqwest::Response> = None;
        for attempt in 0..3u8 {
            let attempt_res = if expected_size > WEBDAV_STREAMING_THRESHOLD_BYTES {
                self.send_streaming_put(
                    &url_str,
                    headers.clone(),
                    staged_path,
                    expected_size,
                    on_progress,
                )
                .await
            } else {
                let data = if expected_size == 0 {
                    Vec::new()
                } else {
                    tokio::fs::read(staged_path)
                        .await
                        .map_err(|e| BackendError::Io(format!("failed reading staged file: {e}")))?
                };
                self.send_authed(Method::PUT, &url_str, headers.clone(), data, self.io_timeout)
                    .await
            };

            match attempt_res {
                Ok(r) => {
                    resp_opt = Some(r);
                    break;
                }
                Err(BackendError::Io(ref msg))
                    if attempt < 2 && msg.starts_with("WebDAV HTTP error:") =>
                {
                    let backoff_ms = if attempt == 0 { 120 } else { 350 };
                    tokio::time::sleep(Duration::from_millis(backoff_ms)).await;
                }
                Err(e) => return Err(e),
            }
        }
        let resp = resp_opt.ok_or_else(|| BackendError::Io(String::from("WebDAV PUT retry exhausted")))?;

        match resp.status() {
            StatusCode::OK | StatusCode::CREATED | StatusCode::NO_CONTENT => {
                if expected_size > 0 {
                    on_progress(expected_size);
                }
                let resp_etag = resp
                    .headers()
                    .get(ETAG)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_string);
                let now = now_filetime();
                Ok(RemoteMetadata {
                    kind: EntryKind::File,
                    size: expected_size,
                    read_only: false,
                    creation_time: now,
                    last_access_time: now,
                    last_write_time: now,
                    etag: resp_etag,
                })
            }
            StatusCode::PRECONDITION_FAILED => Err(BackendError::Conflict(String::from(
                "WebDAV ETag precondition failed (HTTP 412)",
            ))),
            StatusCode::LOCKED => {
                let owner = self
                    .query_lock(rel_path)
                    .await
                    .ok()
                    .flatten()
                    .map(|info| info.owner);
                Err(BackendError::Locked { owner })
            }
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => Err(BackendError::PermissionDenied),
            StatusCode::NOT_FOUND | StatusCode::CONFLICT => Err(BackendError::NotFound),
            StatusCode::INSUFFICIENT_STORAGE => Err(BackendError::DiskFull),
            other => Err(BackendError::Io(format!(
                "WebDAV PUT failed with HTTP {other}"
            ))),
        }
    }

    async fn send_move_once(
        &self,
        src_path: &str,
        dst_path: &str,
        trailing_slash: bool,
        overwrite: bool,
        src_token: Option<&str>,
        dst_token: Option<&str>,
    ) -> BackendResult<StatusCode> {
        let src_url = self.build_url(src_path, trailing_slash)?;
        let dst_url = self.build_url(dst_path, trailing_slash)?;

        let mut headers = HeaderMap::new();
        headers.insert(
            HeaderName::from_static("destination"),
            HeaderValue::from_str(&dst_url)
                .map_err(|e| BackendError::Io(format!("invalid Destination header: {e}")))?,
        );
        headers.insert(
            HeaderName::from_static("overwrite"),
            HeaderValue::from_static(if overwrite { "T" } else { "F" }),
        );

        let mut if_parts = Vec::new();
        if let Some(tok) = src_token.map(strip_angle_brackets).filter(|s| !s.is_empty()) {
            if_parts.push(format!("<{src_url}> (<{tok}>)"));
        }
        if let Some(tok) = dst_token.map(strip_angle_brackets).filter(|s| !s.is_empty()) {
            if_parts.push(format!("<{dst_url}> (<{tok}>)"));
        }
        if !if_parts.is_empty() {
            let joined = if_parts.join(" ");
            if let Ok(hv) = HeaderValue::from_str(&joined) {
                headers.insert(HeaderName::from_static("if"), hv);
            }
        }

        let move_method = Method::from_bytes(b"MOVE")
            .map_err(|e| BackendError::Io(format!("invalid MOVE method: {e}")))?;
        let resp = self
            .send_authed(move_method, &src_url, headers, Vec::new(), self.op_timeout)
            .await?;
        Ok(resp.status())
    }

    /// Performs an RFC 4918 `MOVE` (supporting both files and collections) with optional
    /// caller-owned lock tokens for source and/or destination.
    ///
    /// For directories (`is_dir == true`), tries canonical RFC 4918 trailing-slash URIs first
    /// (`MOVE /old/ -> Destination: .../new/`, required by Nginx and strict Apache setups). If a
    /// server rejects trailing-slash collection `MOVE` (e.g. custom Spring/Tomcat WebDAV servers
    /// returning `400`/`404`/`405`/`409`/`502` or a redirect), automatically retries once without
    /// trailing slashes (`MOVE /old -> Destination: .../new`).
    pub(crate) async fn move_resource(
        &self,
        src_path: &str,
        dst_path: &str,
        is_dir: bool,
        overwrite: bool,
        src_token: Option<&str>,
        dst_token: Option<&str>,
    ) -> BackendResult<()> {
        let had_lock_tokens = src_token
            .map(strip_angle_brackets)
            .is_some_and(|s| !s.is_empty())
            || dst_token
                .map(strip_angle_brackets)
                .is_some_and(|s| !s.is_empty());

        let mut status = self
            .send_move_once(src_path, dst_path, is_dir, overwrite, src_token, dst_token)
            .await?;

        // When `Overwrite: T` is sent together with an `If:` lock-token precondition and the
        // server responds `412 Precondition Failed`, our previously cached lock token was just
        // unlocked/expired (e.g. a deferred upload unlock completed concurrently). Retry once
        // without `If:`: if another user holds a lock, the server will accurately reject with `423`.
        if status == StatusCode::PRECONDITION_FAILED && overwrite && had_lock_tokens {
            status = self
                .send_move_once(src_path, dst_path, is_dir, overwrite, None, None)
                .await?;
        }

        if is_dir
            && (matches!(
                status,
                StatusCode::BAD_REQUEST
                    | StatusCode::NOT_FOUND
                    | StatusCode::METHOD_NOT_ALLOWED
                    | StatusCode::CONFLICT
                    | StatusCode::BAD_GATEWAY
            ) || status.is_redirection())
        {
            status = self
                .send_move_once(src_path, dst_path, false, overwrite, src_token, dst_token)
                .await?;
            if status == StatusCode::PRECONDITION_FAILED && overwrite && had_lock_tokens {
                status = self
                    .send_move_once(src_path, dst_path, false, overwrite, None, None)
                    .await?;
            }
        }

        match status {
            StatusCode::CREATED | StatusCode::NO_CONTENT | StatusCode::OK => Ok(()),
            StatusCode::PRECONDITION_FAILED => Err(BackendError::AlreadyExists),
            StatusCode::LOCKED => {
                let owner = match self.query_lock(dst_path).await.ok().flatten() {
                    Some(info) => Some(info.owner),
                    None => self
                        .query_lock(src_path)
                        .await
                        .ok()
                        .flatten()
                        .map(|info| info.owner),
                };
                Err(BackendError::Locked { owner })
            }
            StatusCode::NOT_FOUND => Err(BackendError::NotFound),
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => Err(BackendError::PermissionDenied),
            StatusCode::INSUFFICIENT_STORAGE => Err(BackendError::DiskFull),
            StatusCode::NOT_IMPLEMENTED => Err(BackendError::Unsupported),
            other => Err(BackendError::Io(format!("WebDAV MOVE failed with HTTP {other}"))),
        }
    }

    /// Performs an RFC 4918 `DELETE` carrying a caller-owned lock token when present.
    pub(crate) async fn delete_with_lock(
        &self,
        rel_path: &str,
        lock_token: Option<&str>,
    ) -> BackendResult<()> {
        let url_str = self.build_url(rel_path, false)?;
        let mut headers = HeaderMap::new();
        if let Some(tok) = lock_token.map(strip_angle_brackets).filter(|s| !s.is_empty()) {
            if let Ok(hv) = HeaderValue::from_str(&format!("(<{tok}>)")) {
                headers.insert(HeaderName::from_static("if"), hv);
            }
        }

        let resp = self
            .send_authed(Method::DELETE, &url_str, headers, Vec::new(), self.op_timeout)
            .await?;

        let status = if resp.status() == StatusCode::PRECONDITION_FAILED
            && lock_token
                .map(strip_angle_brackets)
                .is_some_and(|s| !s.is_empty())
        {
            // Our cached lock token was just unlocked/expired; retry once without `If:`
            // (a lock held by another user will still be rejected with `423 Locked`).
            self.send_authed(Method::DELETE, &url_str, HeaderMap::new(), Vec::new(), self.op_timeout)
                .await?
                .status()
        } else {
            resp.status()
        };

        match status {
            StatusCode::NO_CONTENT | StatusCode::OK | StatusCode::ACCEPTED => Ok(()),
            StatusCode::NOT_FOUND => Err(BackendError::NotFound),
            StatusCode::LOCKED => {
                let owner = self
                    .query_lock(rel_path)
                    .await
                    .ok()
                    .flatten()
                    .map(|info| info.owner);
                Err(BackendError::Locked { owner })
            }
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => Err(BackendError::PermissionDenied),
            other => Err(BackendError::Io(format!("WebDAV DELETE failed with HTTP {other}"))),
        }
    }

    /// Queries RFC 4331 WebDAV storage quotas (`DAV:quota-available-bytes`, `DAV:quota-used-bytes`)
    /// in a single `PROPFIND Depth: 1` round-trip (automatically falling back to `Depth: 0` if a
    /// server rejects `Depth: 1`). Multi-volume NAS roots (e.g. Synology WebDAV at `/`) collapse
    /// shared folders on the same physical volume using byte-fingerprint deduplication, while
    /// servers that omit RFC 4331 or report unlimited (`< 0`, e.g. Nextcloud `-3`) cleanly return
    /// an empty report (`1 PiB` virtual fallback).
    pub(crate) async fn query_volume_space_report(
        &self,
        base_root_is_slash: bool,
    ) -> BackendResult<VolumeSpaceReport> {
        let url_str = self.build_url("/", true)?;
        let xml_body = "<?xml version=\"1.0\" encoding=\"utf-8\" ?>\
            <D:propfind xmlns:D=\"DAV:\">\
            <D:prop><D:resourcetype/><D:quota-available-bytes/><D:quota-used-bytes/></D:prop>\
            </D:propfind>";

        let propfind = Method::from_bytes(b"PROPFIND")
            .map_err(|e| BackendError::Io(format!("invalid PROPFIND method: {e}")))?;

        let mut resp = {
            let mut headers = HeaderMap::new();
            headers.insert(
                CONTENT_TYPE,
                HeaderValue::from_static("application/xml; charset=utf-8"),
            );
            headers.insert(HeaderName::from_static("depth"), HeaderValue::from_static("1"));
            self.send_authed(
                propfind.clone(),
                &url_str,
                headers,
                xml_body.as_bytes().to_vec(),
                self.op_timeout,
            )
            .await?
        };

        if matches!(
            resp.status(),
            StatusCode::FORBIDDEN | StatusCode::BAD_REQUEST | StatusCode::METHOD_NOT_ALLOWED
        ) {
            let mut headers = HeaderMap::new();
            headers.insert(
                CONTENT_TYPE,
                HeaderValue::from_static("application/xml; charset=utf-8"),
            );
            headers.insert(HeaderName::from_static("depth"), HeaderValue::from_static("0"));
            resp = self
                .send_authed(
                    propfind,
                    &url_str,
                    headers,
                    xml_body.as_bytes().to_vec(),
                    self.op_timeout,
                )
                .await?;
        }

        if resp.status() != StatusCode::MULTI_STATUS && resp.status() != StatusCode::OK {
            return Ok(VolumeSpaceReport {
                summary: BackendSpace::default(),
                volumes: Vec::new(),
            });
        }

        let text = resp.text().await.unwrap_or_default();
        let base_url_path = Self::uri_path_and_query(&url_str);
        let base_dir_clean = decode_url_path(base_url_path.split('?').next().unwrap_or("/"));
        let base_dir_norm = base_dir_clean.trim_end_matches('/');

        Ok(parse_webdav_quota_multistatus(
            &text,
            base_dir_norm,
            base_root_is_slash,
        ))
    }
}

/// Returns `true` if `xml` contains any opening or self-closing tag matching `local_name`
/// regardless of namespace prefix (e.g. `<D:collection/>`, `<collection />`, `<d:collection>`).
fn has_xml_element(xml: &str, local_name: &str) -> bool {
    let lower = xml.to_ascii_lowercase();
    let want = local_name.to_ascii_lowercase();
    let mut i = 0usize;
    while i < lower.len() {
        let Some(rel_lt) = lower[i..].find('<') else {
            break;
        };
        let start = i + rel_lt;
        let Some(rel_gt) = lower[start..].find('>') else {
            break;
        };
        let open_end = start + rel_gt;
        let tag_content = lower[start + 1..open_end].trim();
        if !tag_content.starts_with('/')
            && !tag_content.starts_with('!')
            && !tag_content.starts_with('?')
        {
            let tag_name = tag_content
                .trim_end_matches('/')
                .split_whitespace()
                .next()
                .unwrap_or("");
            let local = tag_name.rsplit(':').next().unwrap_or(tag_name);
            if local == want {
                return true;
            }
        }
        i = open_end + 1;
    }
    false
}

fn parse_webdav_quota_entry(resp_block: &str) -> (bool, Option<(u64, u64)>) {
    let mut is_collection = false;
    let mut avail_opt: Option<i64> = None;
    let mut used_opt: Option<i64> = None;

    for propstat in extract_all_tag_bodies(resp_block, "propstat") {
        let status_ok = extract_first_tag_body(&propstat, "status").is_some_and(|st| {
            let clean = strip_xml_tags(&st);
            clean.split_whitespace().any(|tok| tok == "200")
        });
        if !status_ok {
            continue;
        }
        if let Some(rt) = extract_first_tag_body(&propstat, "resourcetype") {
            if has_xml_element(&rt, "collection") {
                is_collection = true;
            }
        }
        if avail_opt.is_none() {
            if let Some(raw) = extract_first_tag_body(&propstat, "quota-available-bytes") {
                if let Ok(v) = strip_xml_tags(&raw).trim().parse::<i64>() {
                    avail_opt = Some(v);
                }
            }
        }
        if used_opt.is_none() {
            if let Some(raw) = extract_first_tag_body(&propstat, "quota-used-bytes") {
                if let Ok(v) = strip_xml_tags(&raw).trim().parse::<i64>() {
                    used_opt = Some(v);
                }
            }
        }
    }

    // Negative values (e.g., Nextcloud/ownCloud `-3` unlimited, `-2` unknown, `-1` uncomputed)
    // mean no finite storage quota applies.
    let quota = match (used_opt, avail_opt) {
        (Some(used), Some(avail)) if used >= 0 && avail >= 0 => {
            let u = used as u64;
            let a = avail as u64;
            if u.saturating_add(a) > 0 {
                Some((u, a))
            } else {
                None
            }
        }
        _ => None,
    };
    (is_collection, quota)
}

/// Parses an RFC 4331 `207 Multi-Status` XML body into a deduplicated `VolumeSpaceReport`.
pub(crate) fn parse_webdav_quota_multistatus(
    xml: &str,
    base_dir_norm: &str,
    base_root_is_slash: bool,
) -> VolumeSpaceReport {
    let mut root_sample: Option<StatvfsSample> = None;
    let mut child_samples: Vec<StatvfsSample> = Vec::new();

    for resp_block in extract_all_tag_bodies(xml, "response") {
        let Some(raw_href) = extract_first_tag_body(&resp_block, "href") else {
            continue;
        };
        let href_path = match url::Url::parse(raw_href.trim()) {
            Ok(u) => decode_url_path(u.path()),
            Err(_) => decode_url_path(raw_href.trim()),
        };
        let trimmed = href_path.trim_end_matches('/');
        let (is_collection, quota_opt) = parse_webdav_quota_entry(&resp_block);
        let Some((used_bytes, avail_bytes)) = quota_opt else {
            continue;
        };

        if trimmed == base_dir_norm {
            root_sample = StatvfsSample::from_webdav_quota(
                String::from("/"),
                String::from("/"),
                used_bytes,
                avail_bytes,
            );
            continue;
        }

        if !is_collection {
            continue;
        }

        let child_name = if base_dir_norm.is_empty() {
            trimmed.trim_start_matches('/')
        } else if let Some(rest) = trimmed
            .strip_prefix(base_dir_norm)
            .and_then(|s| s.strip_prefix('/'))
        {
            rest
        } else {
            continue;
        };
        if child_name.is_empty()
            || child_name.contains('/')
            || check_remote_entry_name(child_name) != EntryNameCheck::Valid
            || is_skippable_discovery_dir(child_name, base_root_is_slash)
        {
            continue;
        }
        let vfs_p = format!("/{child_name}");
        if let Some(sample) =
            StatvfsSample::from_webdav_quota(vfs_p.clone(), vfs_p, used_bytes, avail_bytes)
        {
            child_samples.push(sample);
        }
    }

    let root = root_sample.unwrap_or_else(|| StatvfsSample::empty_root(String::from("/")));
    let (report, _) = aggregate_statvfs_samples(
        base_root_is_slash,
        root,
        child_samples,
        Instant::now(),
    );
    report
}

fn map_reqwest_err(err: reqwest::Error) -> BackendError {
    if err.is_timeout() {
        BackendError::Timeout
    } else {
        BackendError::Io(format!("WebDAV HTTP error: {err}"))
    }
}

fn encode_rel_segments(path: &str) -> String {
    path.split('/')
        .filter(|s| !s.is_empty())
        .map(|seg| utf8_percent_encode(seg, PATH_SEGMENT_ENCODE_SET).to_string())
        .collect::<Vec<_>>()
        .join("/")
}

fn decode_url_path(raw: &str) -> String {
    percent_decode_str(raw).decode_utf8_lossy().into_owned()
}

fn is_weak_etag(raw: &str) -> bool {
    let t = raw.trim();
    t.starts_with("W/") || t.starts_with("w/")
}

fn format_if_match_etag(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed == "*" || trimmed.starts_with('"') || trimmed.starts_with("W/\"") {
        trimmed.to_string()
    } else {
        format!("\"{trimmed}\"")
    }
}

pub(crate) fn strip_angle_brackets(raw: &str) -> String {
    raw.trim()
        .trim_start_matches('<')
        .trim_end_matches('>')
        .trim()
        .to_string()
}

pub(crate) fn format_owner_tag(owner: &str, client_id: &str) -> String {
    format!("{owner}{OWNER_TAG_PREFIX}{client_id}]")
}

pub(crate) fn parse_owner_tag(raw_owner: &str) -> (String, Option<String>) {
    let trimmed = raw_owner.trim();
    if let Some(pos) = trimmed.rfind(OWNER_TAG_PREFIX) {
        let rest = &trimmed[pos + OWNER_TAG_PREFIX.len()..];
        if let Some(cid) = rest.strip_suffix(']') {
            let human = crate::file_lock::sanitize_remote_lock_owner(&trimmed[..pos]);
            return (human, Some(cid.trim().to_string()));
        }
    }
    (crate::file_lock::sanitize_remote_lock_owner(trimmed), None)
}

fn escape_xml(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

fn unescape_xml(input: &str) -> String {
    input
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

/// Strips any inner XML tags (e.g. `<D:href>...</D:href>` inside `<D:owner>`) and unescapes entities.
fn strip_xml_tags(xml: &str) -> String {
    let mut out = String::with_capacity(xml.len());
    let mut in_tag = false;
    for ch in xml.chars() {
        match ch {
            '<' => in_tag = true,
            '>' => in_tag = false,
            _ if !in_tag => out.push(ch),
            _ => {}
        }
    }
    unescape_xml(out.trim())
}

/// Extracts the inner body of the first XML element matching local tag name `local_name`
/// regardless of namespace prefix (`<D:owner>`, `<d:owner>`, `<ns0:owner>`, `<owner>`).
fn extract_first_tag_body(xml: &str, local_name: &str) -> Option<String> {
    extract_all_tag_bodies(xml, local_name).into_iter().next()
}

fn extract_all_tag_bodies(xml: &str, local_name: &str) -> Vec<String> {
    let mut out = Vec::new();
    let lower = xml.to_ascii_lowercase();
    let want = local_name.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() {
        let Some(rel_lt) = lower[i..].find('<') else {
            break;
        };
        let start = i + rel_lt;
        let Some(rel_gt) = lower[start..].find('>') else {
            break;
        };
        let open_end = start + rel_gt;
        let tag_content = lower[start + 1..open_end].trim();

        // Skip closing tags (`</...>`), comments (`<!--`), declarations (`<?`), and self-closing (`<tag/>`)
        if tag_content.starts_with('/')
            || tag_content.starts_with('!')
            || tag_content.starts_with('?')
            || tag_content.ends_with('/')
        {
            i = open_end + 1;
            continue;
        }

        let tag_name = tag_content.split_whitespace().next().unwrap_or("");
        let local = tag_name.rsplit(':').next().unwrap_or(tag_name);
        if local != want {
            i = open_end + 1;
            continue;
        }

        // Find matching closing tag `</...:local_name>` or `</local_name>`
        let body_start = open_end + 1;
        let mut cursor = body_start;
        let mut depth = 1usize;
        let mut close_start = None;
        let mut next_after_close = open_end + 1;

        while cursor < bytes.len() {
            let Some(lt_off) = lower[cursor..].find('<') else {
                break;
            };
            let t_pos = cursor + lt_off;
            let Some(gt_off) = lower[t_pos..].find('>') else {
                break;
            };
            let t_end = t_pos + gt_off;
            let inner = lower[t_pos + 1..t_end].trim();
            if let Some(closing) = inner.strip_prefix('/') {
                let c_name = closing.split_whitespace().next().unwrap_or("");
                let c_local = c_name.rsplit(':').next().unwrap_or(c_name);
                if c_local == want {
                    depth -= 1;
                    if depth == 0 {
                        close_start = Some(t_pos);
                        next_after_close = t_end + 1;
                        break;
                    }
                }
            } else if !inner.starts_with('!') && !inner.starts_with('?') && !inner.ends_with('/') {
                let o_name = inner.split_whitespace().next().unwrap_or("");
                let o_local = o_name.rsplit(':').next().unwrap_or(o_name);
                if o_local == want {
                    depth += 1;
                }
            }
            cursor = t_end + 1;
        }

        if let Some(end_pos) = close_start {
            out.push(xml[body_start..end_pos].to_string());
            i = next_after_close;
        } else {
            i = open_end + 1;
        }
    }
    out
}

/// Parses the first `<activelock>` block in a WebDAV `LOCK` or `PROPFIND` XML response.
pub(crate) fn parse_activelock_info(xml: &str) -> Option<RemoteLockInfo> {
    let active = extract_first_tag_body(xml, "activelock")?;
    let token = extract_first_tag_body(&active, "locktoken")
        .and_then(|lt| extract_first_tag_body(&lt, "href").or(Some(lt)))
        .map(|s| strip_angle_brackets(&strip_xml_tags(&s)))
        .filter(|s| !s.is_empty());

    let raw_owner = extract_first_tag_body(&active, "owner")
        .map(|o| strip_xml_tags(&o))
        .unwrap_or_default();
    let (owner, client_id) = parse_owner_tag(&raw_owner);

    let timeout_secs = extract_first_tag_body(&active, "timeout")
        .and_then(|t| parse_timeout_secs(&strip_xml_tags(&t)))
        .unwrap_or(300);

    Some(RemoteLockInfo {
        token,
        owner,
        client_id,
        timeout_secs,
    })
}

fn parse_timeout_secs(raw: &str) -> Option<u64> {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed
        .strip_prefix("Second-")
        .or_else(|| trimmed.strip_prefix("second-"))
    {
        return rest.trim().parse::<u64>().ok();
    }
    if trimmed.eq_ignore_ascii_case("Infinite") {
        return Some(3600);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_apache_and_sabredav_activelock_xml_with_any_namespace() {
        let apache_xml = r#"<?xml version="1.0" encoding="utf-8"?>
<D:prop xmlns:D="DAV:">
 <D:lockdiscovery>
  <D:activelock>
   <D:locktype><D:write/></D:locktype>
   <D:lockscope><D:exclusive/></D:lockscope>
   <D:depth>0</D:depth>
   <ns0:owner xmlns:ns0="DAV:">alice@OFFICE-PC2 [velomount:deadbeef01]</ns0:owner>
   <D:timeout>Second-300</D:timeout>
   <D:locktoken><D:href>opaquelocktoken:e71d4fae-5dec-22d6-fea5-00a0c91e6be4</D:href></D:locktoken>
  </D:activelock>
 </D:lockdiscovery>
</D:prop>"#;

        let info = parse_activelock_info(apache_xml).expect("must parse activelock");
        assert_eq!(info.owner, "alice@OFFICE-PC2");
        assert_eq!(info.client_id.as_deref(), Some("deadbeef01"));
        assert_eq!(
            info.token.as_deref(),
            Some("opaquelocktoken:e71d4fae-5dec-22d6-fea5-00a0c91e6be4")
        );
        assert_eq!(info.timeout_secs, 300);

        // External non-VeloMount client (e.g. macOS Finder / MS Office native WebDAV)
        let ext_xml = r#"<d:multistatus xmlns:d="DAV:"><d:response><d:href>/doc.xlsx</d:href>
            <d:propstat><d:prop><d:lockdiscovery><d:activelock>
            <d:owner><d:href>mailto:bob@corp.local</d:href></d:owner>
            <d:timeout>Second-180</d:timeout>
            <d:locktoken><d:href>urn:uuid:1234</d:href></d:locktoken>
            </d:activelock></d:lockdiscovery></d:prop></d:propstat></d:response></d:multistatus>"#;
        let ext = parse_activelock_info(ext_xml).expect("must parse external lock");
        assert_eq!(ext.owner, "mailto:bob@corp.local");
        assert_eq!(ext.client_id, None);
        assert_eq!(ext.timeout_secs, 180);
    }

    #[test]
    fn webdav_streaming_put_handles_digest_401_retry_fixed_content_length_and_progress() {
        use sha2::{Digest, Sha256};
        use std::sync::atomic::AtomicU64;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();

        rt.block_on(async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();

            // 1.5 MiB test file (exceeds 256 KiB WEBDAV_STREAMING_THRESHOLD_BYTES)
            let payload_len = 1_572_864usize;
            let mut payload = vec![0u8; payload_len];
            for (i, b) in payload.iter_mut().enumerate() {
                *b = ((i * 31 + 17) & 0xFF) as u8;
            }
            let expected_hash = Sha256::digest(&payload).to_vec();

            let tmp_file = std::env::temp_dir().join(format!(
                "velomount_webdav_stream_put_{}.bin",
                now_filetime()
            ));
            std::fs::write(&tmp_file, &payload).unwrap();

            let saw_chunked = Arc::new(AtomicBool::new(false));
            let saw_content_len = Arc::new(AtomicU64::new(0));
            let saw_digest_put = Arc::new(AtomicBool::new(false));
            let got_hash: Arc<std::sync::Mutex<Option<Vec<u8>>>> =
                Arc::new(std::sync::Mutex::new(None));

            let sc = saw_chunked.clone();
            let scl = saw_content_len.clone();
            let sdp = saw_digest_put.clone();
            let gh = got_hash.clone();

            let srv = tokio::spawn(async move {
                // Handle up to 4 requests (OPTIONS warmup + 401 stale-nonce PUT + retried Digest PUT)
                let mut put_attempts = 0usize;
                for _ in 0..4 {
                    let Ok((mut sock, _)) = listener.accept().await else {
                        break;
                    };
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 4096];
                    let header_end = loop {
                        let n = sock.read(&mut tmp).await.unwrap_or(0);
                        if n == 0 {
                            break None;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break Some(pos + 4);
                        }
                    };
                    let Some(hdr_end) = header_end else {
                        continue;
                    };
                    let hdr_str = String::from_utf8_lossy(&buf[..hdr_end]).to_string();
                    let first_line = hdr_str.lines().next().unwrap_or("");
                    let mut content_len: usize = 0;
                    let mut has_digest = false;
                    for line in hdr_str.lines().skip(1) {
                        let lower = line.to_ascii_lowercase();
                        if lower.starts_with("transfer-encoding:") && lower.contains("chunked") {
                            sc.store(true, Ordering::SeqCst);
                        }
                        if let Some(v) = lower.strip_prefix("content-length:") {
                            content_len = v.trim().parse().unwrap_or(0);
                        }
                        if lower.starts_with("authorization:") && lower.contains("digest ") {
                            has_digest = true;
                        }
                    }

                    // Drain exact request body
                    let mut body = buf[hdr_end..].to_vec();
                    while body.len() < content_len {
                        let n = sock.read(&mut tmp).await.unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        body.extend_from_slice(&tmp[..n]);
                    }
                    body.truncate(content_len);

                    if first_line.starts_with("OPTIONS ") {
                        // Force 401 Digest challenge on OPTIONS warmup
                        let resp = "HTTP/1.1 401 Unauthorized\r\n\
                                    WWW-Authenticate: Digest realm=\"VeloLab\", nonce=\"n1\", qop=\"auth\", algorithm=SHA-256\r\n\
                                    Content-Length: 0\r\nConnection: close\r\n\r\n";
                        let _ = sock.write_all(resp.as_bytes()).await;
                    } else if first_line.starts_with("PUT ") {
                        put_attempts += 1;
                        if put_attempts == 1 {
                            // Simulate a stale Digest nonce on first PUT so streaming retry MUST re-open file!
                            let resp = "HTTP/1.1 401 Unauthorized\r\n\
                                        WWW-Authenticate: Digest realm=\"VeloLab\", nonce=\"n2\", stale=true, qop=\"auth\", algorithm=SHA-256\r\n\
                                        Content-Length: 0\r\nConnection: close\r\n\r\n";
                            let _ = sock.write_all(resp.as_bytes()).await;
                        } else {
                            scl.store(content_len as u64, Ordering::SeqCst);
                            if has_digest {
                                sdp.store(true, Ordering::SeqCst);
                            }
                            *gh.lock().unwrap() = Some(Sha256::digest(&body).to_vec());
                            let resp = "HTTP/1.1 201 Created\r\n\
                                        ETag: \"stream-ok\"\r\n\
                                        Content-Length: 0\r\nConnection: close\r\n\r\n";
                            let _ = sock.write_all(resp.as_bytes()).await;
                            break;
                        }
                    }
                }
            });

            let endpoint = format!("http://{addr}/dav");
            let pw = SecretString::new("s3cr3t");
            let (dav, _) = WebDavDavClient::new(
                &endpoint,
                "/",
                Some("tester"),
                Some(&pw),
                None,
                &TlsCertPolicy::SystemRoots,
                Duration::from_secs(5),
                Duration::from_secs(10),
            )
            .unwrap();

            let max_progress = Arc::new(AtomicU64::new(0));
            let mp_clone = max_progress.clone();
            let md = dav
                .put_streaming(
                    "/big_video.bin",
                    &tmp_file,
                    payload_len as u64,
                    None,
                    None,
                    &move |sent| {
                        mp_clone.fetch_max(sent, Ordering::SeqCst);
                    },
                )
                .await
                .expect("streaming WebDAV PUT with Digest 401 retry must succeed");

            let _ = srv.await;
            let _ = std::fs::remove_file(&tmp_file);

            assert!(!saw_chunked.load(Ordering::SeqCst), "must send fixed Content-Length, never chunked");
            assert_eq!(saw_content_len.load(Ordering::SeqCst), payload_len as u64);
            assert!(saw_digest_put.load(Ordering::SeqCst), "retried PUT must carry Digest auth");
            assert_eq!(got_hash.lock().unwrap().as_deref(), Some(expected_hash.as_slice()));
            assert_eq!(md.etag.as_deref(), Some("\"stream-ok\""));
            assert_eq!(max_progress.load(Ordering::SeqCst), payload_len as u64);
        });
    }

    #[test]
    fn webdav_streaming_put_byte_integrity_under_throttled_link() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .build()
            .unwrap();

        rt.block_on(async {
            let payload_len = 524_288usize;
            let payload: Vec<u8> = (0..payload_len)
                .map(|i| ((i.wrapping_mul(31) ^ (i >> 8).wrapping_mul(17) ^ (i >> 12)) & 0xFF) as u8)
                .collect();
            let tmp_file = std::env::temp_dir().join(format!(
                "velomount_dav_stream_integrity_{}.bin",
                now_filetime()
            ));
            std::fs::write(&tmp_file, &payload).unwrap();

            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let expected = Arc::new(payload);
            let exp_srv = expected.clone();
            let corrupt_report = Arc::new(std::sync::Mutex::new(Option::<String>::None));
            let corr_srv = corrupt_report.clone();
            let rounds = 4usize;

            let srv = tokio::spawn(async move {
                for r in 0..rounds {
                    let (mut sock, _) = listener.accept().await.unwrap();
                    // Handle multiple requests on keep-alive connection or single request
                    let mut buf = Vec::with_capacity(payload_len + 1024);
                    let mut tmp = [0u8; 4096];
                    let hdr_end;
                    loop {
                        let n = sock.read(&mut tmp).await.unwrap();
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            hdr_end = pos + 4;
                            break;
                        }
                    }
                    let hdr_str = String::from_utf8_lossy(&buf[..hdr_end]);
                    let cl: usize = hdr_str
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse::<usize>().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    while buf.len() < hdr_end + cl {
                        tokio::time::sleep(Duration::from_millis(2)).await;
                        let n = sock.read(&mut tmp).await.unwrap();
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                    }
                    let body = &buf[hdr_end..buf.len().min(hdr_end + cl)];
                    if body != &exp_srv[..] {
                        let diff = body
                            .iter()
                            .zip(exp_srv.iter())
                            .position(|(a, b)| a != b);
                        *corr_srv.lock().unwrap() = Some(format!(
                            "round {r}: len={} vs {}, first_diff={diff:?}",
                            body.len(),
                            exp_srv.len()
                        ));
                    }
                    let resp = "HTTP/1.1 201 Created\r\nETag: \"ok\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    let _ = sock.write_all(resp.as_bytes()).await;
                }
            });

            let endpoint = format!("http://{addr}/dav");
            let pw = SecretString::new("s3cr3t");
            let (dav, _) = WebDavDavClient::new(
                &endpoint,
                "/",
                Some("tester"),
                Some(&pw),
                None,
                &TlsCertPolicy::SystemRoots,
                Duration::from_secs(5),
                Duration::from_secs(30),
            )
            .unwrap();
            dav.digest_probed.store(true, Ordering::Release);

            for r in 0..rounds {
                dav.put_streaming(
                    &format!("/f_{r}.bin"),
                    &tmp_file,
                    payload_len as u64,
                    None,
                    None,
                    &|_| {},
                )
                .await
                .unwrap();
            }

            let _ = srv.await;
            let _ = std::fs::remove_file(&tmp_file);
            let msg_opt = corrupt_report.lock().unwrap().take();
            if let Some(msg) = msg_opt {
                panic!("send_streaming_put corrupted wire payload: {msg}");
            }
        });
    }

    #[test]
    fn webdav_rfc4331_quota_parses_single_unlimited_and_multivolume_synology() {
        const GIB: u64 = 1024 * 1024 * 1024;
        const TIB: u64 = 1024 * GIB;

        // 1. Nextcloud single-volume quota (root + subfolders report identical quota -> 1 volume)
        let nc_xml = format!(
            "<?xml version=\"1.0\"?>\
             <d:multistatus xmlns:d=\"DAV:\">\
               <d:response>\
                 <d:href>/remote.php/dav/files/alice/</d:href>\
                 <d:propstat>\
                   <d:prop><d:resourcetype><d:collection/></d:resourcetype>\
                     <d:quota-used-bytes>{}</d:quota-used-bytes>\
                     <d:quota-available-bytes>{}</d:quota-available-bytes>\
                   </d:prop><d:status>HTTP/1.1 200 OK</d:status>\
                 </d:propstat>\
               </d:response>\
               <d:response>\
                 <d:href>/remote.php/dav/files/alice/Documents/</d:href>\
                 <d:propstat>\
                   <d:prop><d:resourcetype><d:collection/></d:resourcetype>\
                     <d:quota-used-bytes>{}</d:quota-used-bytes>\
                     <d:quota-available-bytes>{}</d:quota-available-bytes>\
                   </d:prop><d:status>HTTP/1.1 200 OK</d:status>\
                 </d:propstat>\
               </d:response>\
             </d:multistatus>",
            40 * GIB,
            60 * GIB,
            40 * GIB,
            60 * GIB
        );
        let nc_rep = parse_webdav_quota_multistatus(&nc_xml, "/remote.php/dav/files/alice", true);
        assert_eq!(nc_rep.volumes.len(), 1);
        assert_eq!(nc_rep.summary.total_bytes, 100 * GIB);
        assert_eq!(nc_rep.summary.free_bytes, 60 * GIB);

        // 2. Nextcloud unlimited quota (`-3`) cleanly falls back to virtual 1 PiB with empty volumes
        let unlim_xml = "<?xml version=\"1.0\"?>\
            <d:multistatus xmlns:d=\"DAV:\"><d:response><d:href>/dav/</d:href>\
            <d:propstat><d:prop><d:resourcetype><d:collection/></d:resourcetype>\
            <d:quota-used-bytes>12345</d:quota-used-bytes>\
            <d:quota-available-bytes>-3</d:quota-available-bytes>\
            </d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response></d:multistatus>";
        let unlim_rep = parse_webdav_quota_multistatus(unlim_xml, "/dav", true);
        assert!(unlim_rep.volumes.is_empty());
        assert_eq!(unlim_rep.summary, BackendSpace::default());

        // 3. Synology WebDAV multi-volume root: small OS root + 2 shared folders on 16 TiB vol1
        //    + 1 folder on 12 TiB vol2 + a plain file ignored -> 2 unique volumes, zero double-count
        let syno_xml = format!(
            "<?xml version=\"1.0\"?>\
             <D:multistatus xmlns:D=\"DAV:\">\
               <D:response><D:href>/</D:href>\
                 <D:propstat><D:prop><D:resourcetype><D:collection/></D:resourcetype></D:prop>\
                 <D:status>HTTP/1.1 200 OK</D:status></D:propstat>\
                 <D:propstat><D:prop><D:quota-available-bytes/><D:quota-used-bytes/></D:prop>\
                 <D:status>HTTP/1.1 404 Not Found</D:status></D:propstat>\
               </D:response>\
               <D:response><D:href>/Media/</D:href>\
                 <D:propstat><D:prop><D:resourcetype><D:collection/></D:resourcetype>\
                   <D:quota-used-bytes>{}</D:quota-used-bytes>\
                   <D:quota-available-bytes>{}</D:quota-available-bytes>\
                 </D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat>\
               </D:response>\
               <D:response><D:href>/Backup/</D:href>\
                 <D:propstat><D:prop><D:resourcetype><D:collection/></D:resourcetype>\
                   <D:quota-used-bytes>{}</D:quota-used-bytes>\
                   <D:quota-available-bytes>{}</D:quota-available-bytes>\
                 </D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat>\
               </D:response>\
               <D:response><D:href>/Archive/</D:href>\
                 <D:propstat><D:prop><D:resourcetype><D:collection/></D:resourcetype>\
                   <D:quota-used-bytes>{}</D:quota-used-bytes>\
                   <D:quota-available-bytes>{}</D:quota-available-bytes>\
                 </D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat>\
               </D:response>\
               <D:response><D:href>/readme.txt</D:href>\
                 <D:propstat><D:prop><D:resourcetype/>\
                   <D:quota-used-bytes>{}</D:quota-used-bytes>\
                   <D:quota-available-bytes>{}</D:quota-available-bytes>\
                 </D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat>\
               </D:response>\
             </D:multistatus>",
            9 * TIB,
            7 * TIB,
            9 * TIB,
            7 * TIB,
            8 * TIB,
            4 * TIB,
            TIB,
            TIB,
        );
        let syno_rep = parse_webdav_quota_multistatus(&syno_xml, "", true);
        assert_eq!(syno_rep.volumes.len(), 2);
        assert_eq!(syno_rep.summary.total_bytes, 28 * TIB);
        assert_eq!(syno_rep.summary.free_bytes, 11 * TIB);
        let vol1 = syno_rep
            .volumes
            .iter()
            .find(|v| v.total_bytes == 16 * TIB)
            .expect("vol1 present");
        assert_eq!(vol1.paths, vec!["/Backup", "/Media"]);
    }

    #[test]
    fn webdav_rfc4331_propfind_depth1_fallback_to_depth0() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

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
                    let req = String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase();
                    if req.contains("depth: 1") {
                        let resp = "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                        let _ = sock.write_all(resp.as_bytes()).await;
                    } else {
                        let body = "<?xml version=\"1.0\"?><D:multistatus xmlns:D=\"DAV:\">\
                            <D:response><D:href>/dav/</D:href><D:propstat>\
                            <D:prop><D:resourcetype><D:collection/></D:resourcetype>\
                            <D:quota-used-bytes>2147483648</D:quota-used-bytes>\
                            <D:quota-available-bytes>8589934592</D:quota-available-bytes>\
                            </D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat>\
                            </D:response></D:multistatus>";
                        let resp = format!(
                            "HTTP/1.1 207 Multi-Status\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                        break;
                    }
                }
            });

            let endpoint = format!("http://{addr}/dav");
            let (dav, _) = WebDavDavClient::new(
                &endpoint,
                "/",
                None,
                None,
                None,
                &TlsCertPolicy::SystemRoots,
                Duration::from_secs(5),
                Duration::from_secs(10),
            )
            .unwrap();
            let rep = dav.query_volume_space_report(true).await.unwrap();
            let _ = srv.await;

            assert_eq!(rep.volumes.len(), 1);
            assert_eq!(rep.summary.total_bytes, 10 * 1024 * 1024 * 1024);
            assert_eq!(rep.summary.free_bytes, 8 * 1024 * 1024 * 1024);
        });
    }
}
