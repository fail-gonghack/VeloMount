// Copyright 2026 VeloMount Contributors
// SPDX-License-Identifier: Apache-2.0

//! Read-Only `HTTP / HTTPS` Directory Index (`Autoindex`) `StorageBackend`
//! built strictly under `#![forbid(unsafe_code)]` with zero additional crate dependencies.
//!
//! Mounts any internal build/release server, ISO mirror, Nginx `autoindex`, Apache `mod_autoindex`,
//! Caddy `file_server browse`, `dufs`, `miniserve`, or Python `http.server` as a native Windows
//! virtual drive (`Z:\`), fetching only requested byte chunks via `Range: bytes=start-end`
//! without ever downloading full multi-gigabyte ISOs or archives!
//!
//! Supports:
//! - HTML `<a href="...">` directory listings (Apache, Nginx, Python, Caddy, dufs, lighttpd)
//! - Nginx `autoindex_format json;` JSON directory arrays
//! - Optional Basic / Bearer / RFC 7616 Digest authentication
//! - LAN Self-Signed TLS certificate TOFU & SHA-256 pinning (`TlsCertPolicy`)

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use http::header::{AUTHORIZATION, CONTENT_LENGTH, CONTENT_RANGE, RANGE};
use http::{HeaderValue, StatusCode};
use percent_encoding::{percent_decode_str, utf8_percent_encode, AsciiSet, CONTROLS};
use serde::Deserialize;
use tokio::runtime::Runtime;
use winfsp_dl::now_filetime;

use crate::backend::{
    BackendError, BackendResult, EntryKind, RemoteEntry, RemoteMetadata, StorageBackend,
    WriteStrategy,
};
use crate::cloud::http_transport::{build_policy_reqwest_client, DigestAuthState};
use crate::security::{
    check_remote_entry_name, normalize_base_root, validate_http_endpoint, EntryNameCheck,
    SecretString,
};
use crate::tls::{TlsCertPolicy, TlsPeerFingerprintSlot};

const PATH_SEG_ENCODE_SET: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'#')
    .add(b'%')
    .add(b'?')
    .add(b'<')
    .add(b'>')
    .add(b'`')
    .add(b'{')
    .add(b'}')
    .add(b'[')
    .add(b']');

/// Authentication options for `HttpDirBackend`.
#[derive(Clone, Debug, Default)]
pub enum HttpDirAuth {
    #[default]
    None,
    /// Automatically uses Basic or upgrades to RFC 7616 Digest when challenged with `401 Digest`.
    UsernamePassword {
        username: String,
        password: SecretString,
    },
    BearerToken(SecretString),
}

/// Configuration for [`HttpDirBackend`].
#[derive(Clone, Debug)]
pub struct HttpDirConfig {
    /// Base HTTP/HTTPS URL (e.g. `"http://192.168.0.11:8088"` or `"https://192.168.0.11:8443/pub"`).
    pub endpoint: String,
    /// Optional subpath inside `endpoint` (default `"/"`).
    pub remote_root: String,
    pub auth: HttpDirAuth,
    pub tls_policy: TlsCertPolicy,
    pub request_timeout: Duration,
}

impl HttpDirConfig {
    pub fn new(endpoint: impl Into<String>) -> Self {
        Self {
            endpoint: endpoint.into(),
            remote_root: String::from("/"),
            auth: HttpDirAuth::None,
            tls_policy: TlsCertPolicy::SystemRoots,
            request_timeout: Duration::from_secs(30),
        }
    }

    pub fn with_remote_root(mut self, root: impl Into<String>) -> Self {
        self.remote_root = root.into();
        self
    }

    pub fn with_auth(mut self, auth: HttpDirAuth) -> Self {
        self.auth = auth;
        self
    }

    pub fn with_tls_policy(mut self, policy: TlsCertPolicy) -> Self {
        self.tls_policy = policy;
        self
    }
}

/// Read-only HTTP/HTTPS directory index `StorageBackend`.
pub struct HttpDirBackend {
    base_url: url::Url,
    base_path_prefix: String,
    auth: HttpDirAuth,
    digest_state: Option<DigestAuthState>,
    request_timeout: Duration,
    client: reqwest::Client,
    tls_peer_slot: Arc<TlsPeerFingerprintSlot>,
    rt: Runtime,
}

enum ProbeOutcome {
    File(u64),
    Directory,
    NotFound,
}

impl HttpDirBackend {
    pub fn connect(cfg: HttpDirConfig) -> BackendResult<Self> {
        let validated_ep = validate_http_endpoint(&cfg.endpoint)?;
        let sub_root = normalize_base_root(&cfg.remote_root)?;

        let mut parsed =
            url::Url::parse(&validated_ep).map_err(|_| BackendError::InvalidPath)?;
        let mut combined_path = parsed.path().trim_end_matches('/').to_string();
        if sub_root != "/" {
            for seg in sub_root.split('/').filter(|s| !s.is_empty()) {
                combined_path.push('/');
                combined_path.push_str(&utf8_percent_encode(seg, PATH_SEG_ENCODE_SET).to_string());
            }
        }
        combined_path.push('/');
        parsed.set_path(&combined_path);
        parsed.set_query(None);
        parsed.set_fragment(None);

        let (client, tls_peer_slot) =
            build_policy_reqwest_client(parsed.as_str(), &cfg.tls_policy, Duration::from_secs(15))?;

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("velomount-httpdir-io")
            .enable_all()
            .build()
            .map_err(|e| BackendError::Io(format!("failed creating HTTP Tokio runtime: {e}")))?;

        let base_path_prefix = parsed.path().to_string();
        let digest_state = match &cfg.auth {
            HttpDirAuth::UsernamePassword { username, password } => {
                Some(DigestAuthState::new(username.clone(), password.clone()))
            }
            _ => None,
        };
        let backend = Self {
            base_url: parsed,
            base_path_prefix,
            auth: cfg.auth,
            digest_state,
            request_timeout: cfg.request_timeout,
            client,
            tls_peer_slot,
            rt,
        };

        // Eagerly verify root listing reachability & credentials
        if let Err(err) = backend.list_dir("/") {
            if let Some(rej) = backend.tls_peer_slot.take_rejection() {
                return Err(BackendError::TlsUntrusted(rej));
            }
            return Err(err);
        }
        Ok(backend)
    }

    pub fn peer_tls_sha256(&self) -> Option<String> {
        self.tls_peer_slot.observed_sha256_string()
    }

    fn build_target_url(&self, rel_path: &str, trailing_slash: bool) -> BackendResult<url::Url> {
        if rel_path.is_empty()
            || !rel_path.starts_with('/')
            || rel_path.contains('\0')
            || rel_path.contains('\\')
        {
            return Err(BackendError::InvalidPath);
        }
        let mut u = self.base_url.clone();
        if rel_path == "/" {
            return Ok(u);
        }
        let mut p = self.base_path_prefix.trim_end_matches('/').to_string();
        for seg in rel_path.split('/').filter(|s| !s.is_empty()) {
            if check_remote_entry_name(seg) != EntryNameCheck::Valid {
                return Err(BackendError::InvalidPath);
            }
            p.push('/');
            p.push_str(&utf8_percent_encode(seg, PATH_SEG_ENCODE_SET).to_string());
        }
        if trailing_slash {
            p.push('/');
        }
        u.set_path(&p);
        Ok(u)
    }

    async fn send_authed(
        &self,
        method: reqwest::Method,
        target: &url::Url,
        range_header: Option<String>,
    ) -> BackendResult<reqwest::Response> {
        let uri_pq = match target.query() {
            Some(q) => format!("{}?{q}", target.path()),
            None => target.path().to_string(),
        };

        let make_req = |override_digest: Option<HeaderValue>| -> reqwest::RequestBuilder {
            let mut rb = self
                .client
                .request(method.clone(), target.clone())
                .timeout(self.request_timeout);
            if let Some(ref rng) = range_header {
                rb = rb.header(RANGE, rng.as_str());
            }
            if let Some(hv) = override_digest {
                rb = rb.header(AUTHORIZATION, hv);
            } else {
                match &self.auth {
                    HttpDirAuth::None => {}
                    HttpDirAuth::BearerToken(tok) => {
                        rb = rb.bearer_auth(tok.expose());
                    }
                    HttpDirAuth::UsernamePassword { username, password } => {
                        rb = rb.basic_auth(username, Some(password.expose()));
                    }
                }
            }
            rb
        };

        let map_http_err = |ctx: &str, e: reqwest::Error| -> BackendError {
            if e.is_timeout() {
                BackendError::Timeout
            } else {
                BackendError::Io(format!("{ctx}: {e}"))
            }
        };

        // Preemptive Digest header if server previously challenged with Digest
        let preemptive = self
            .digest_state
            .as_ref()
            .and_then(|d| d.preemptive_header(method.as_str(), &uri_pq));

        let resp = make_req(preemptive)
            .send()
            .await
            .map_err(|e| map_http_err("HTTP request failed", e))?;

        if resp.status() != StatusCode::UNAUTHORIZED {
            return Ok(resp);
        }

        if let Some(ref digest) = self.digest_state {
            if let Some(retry_hv) = digest.update_and_sign(resp.headers(), method.as_str(), &uri_pq)
            {
                return make_req(Some(retry_hv))
                    .send()
                    .await
                    .map_err(|e| map_http_err("HTTP Digest retry failed", e));
            }
        }

        Ok(resp)
    }

    async fn probe_resource(&self, file_url: &url::Url) -> BackendResult<ProbeOutcome> {
        // 1. Fast `HEAD` -> `Content-Length` or trailing-slash directory redirect
        let head = self
            .send_authed(reqwest::Method::HEAD, file_url, None)
            .await?;
        match head.status() {
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => {
                return Err(BackendError::PermissionDenied);
            }
            StatusCode::NOT_FOUND => return Ok(ProbeOutcome::NotFound),
            st if st.is_success() => {
                // If `HEAD` redirected to a trailing-slash directory URL, confirm Directory in 1 RTT
                // without issuing a redundant full HTML `GET`!
                if head.url().path().ends_with('/') {
                    return Ok(ProbeOutcome::Directory);
                }
                if let Some(len) = head
                    .headers()
                    .get(CONTENT_LENGTH)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| s.trim().parse::<u64>().ok())
                {
                    return Ok(ProbeOutcome::File(len));
                }
            }
            _ => {}
        }

        // 2. Fallback: `GET` with `Range: bytes=0-0` -> `Content-Range: bytes 0-0/TOTAL`
        let rng = self
            .send_authed(
                reqwest::Method::GET,
                file_url,
                Some(String::from("bytes=0-0")),
            )
            .await?;
        if rng.status() == StatusCode::PARTIAL_CONTENT {
            if let Some(total) = rng
                .headers()
                .get(CONTENT_RANGE)
                .and_then(|v| v.to_str().ok())
                .and_then(parse_content_range_total)
            {
                return Ok(ProbeOutcome::File(total));
            }
        } else if rng.status() == StatusCode::RANGE_NOT_SATISFIABLE {
            // 0-byte empty file returns 416 on `bytes=0-0`!
            return Ok(ProbeOutcome::File(0));
        } else if rng.status().is_success() && rng.url().path().ends_with('/') {
            return Ok(ProbeOutcome::Directory);
        }

        Ok(ProbeOutcome::NotFound)
    }

    async fn probe_exact_file_size(&self, file_url: &url::Url) -> BackendResult<Option<u64>> {
        match self.probe_resource(file_url).await? {
            ProbeOutcome::File(sz) => Ok(Some(sz)),
            ProbeOutcome::Directory | ProbeOutcome::NotFound => Ok(None),
        }
    }
}

impl StorageBackend for HttpDirBackend {
    fn write_strategy(&self) -> WriteStrategy {
        WriteStrategy::StageAndUpload
    }

    fn stat(&self, rel_path: &str) -> BackendResult<RemoteMetadata> {
        let now = now_filetime();
        if rel_path == "/" {
            return Ok(RemoteMetadata {
                kind: EntryKind::Directory,
                size: 0,
                read_only: true,
                creation_time: now,
                last_access_time: now,
                last_write_time: now,
                etag: None,
            });
        }

        let file_url = self.build_target_url(rel_path, false)?;
        let dir_url = self.build_target_url(rel_path, true)?;

        self.rt.block_on(async {
            match self.probe_resource(&file_url).await? {
                ProbeOutcome::File(sz) => {
                    return Ok(RemoteMetadata {
                        kind: EntryKind::File,
                        size: sz,
                        read_only: true,
                        creation_time: now,
                        last_access_time: now,
                        last_write_time: now,
                        etag: None,
                    });
                }
                ProbeOutcome::Directory => {
                    return Ok(RemoteMetadata {
                        kind: EntryKind::Directory,
                        size: 0,
                        read_only: true,
                        creation_time: now,
                        last_access_time: now,
                        last_write_time: now,
                        etag: None,
                    });
                }
                ProbeOutcome::NotFound => {}
            }

            // Probe `dir_url` with `HEAD` first (0 HTML body download, preserves HTTP keep-alive);
            // fall back to `GET` only if the server rejects `HEAD` (`405`/`501`).
            let mut dresp = self
                .send_authed(reqwest::Method::HEAD, &dir_url, None)
                .await?;
            if matches!(
                dresp.status(),
                StatusCode::METHOD_NOT_ALLOWED | StatusCode::NOT_IMPLEMENTED
            ) {
                dresp = self
                    .send_authed(reqwest::Method::GET, &dir_url, None)
                    .await?;
            }
            match dresp.status() {
                StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => Err(BackendError::PermissionDenied),
                st if st.is_success() => Ok(RemoteMetadata {
                    kind: EntryKind::Directory,
                    size: 0,
                    read_only: true,
                    creation_time: now,
                    last_access_time: now,
                    last_write_time: now,
                    etag: None,
                }),
                _ => Err(BackendError::NotFound),
            }
        })
    }

    fn list_dir(&self, rel_path: &str) -> BackendResult<Vec<RemoteEntry>> {
        let dir_url = self.build_target_url(rel_path, true)?;

        self.rt.block_on(async {
            let resp = self
                .send_authed(reqwest::Method::GET, &dir_url, None)
                .await?;
            match resp.status() {
                StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => {
                    return Err(BackendError::PermissionDenied);
                }
                StatusCode::NOT_FOUND => return Err(BackendError::NotFound),
                st if !st.is_success() => {
                    return Err(BackendError::Io(format!(
                        "HTTP directory listing returned status {}",
                        st.as_u16()
                    )));
                }
                _ => {}
            }

            let dir_path = dir_url.path().to_string();
            let body = resp
                .text()
                .await
                .map_err(|e| BackendError::Io(format!("failed reading HTTP index body: {e}")))?;

            let mut entries = parse_autoindex_payload(&body, &dir_path);

            // For files whose exact byte size wasn't present in the HTML table (or was human-rounded
            // like `6.0M`), probe exact `Content-Length` via `HEAD` so Windows Explorer and `ChunkCache`
            // never truncate a rounded file size!
            for entry in &mut entries {
                if !entry.metadata.is_dir() && entry.metadata.size == u64::MAX {
                    let child_rel = if rel_path == "/" {
                        format!("/{}", entry.name)
                    } else {
                        format!("{}/{}", rel_path.trim_end_matches('/'), entry.name)
                    };
                    if let Ok(furl) = self.build_target_url(&child_rel, false) {
                        entry.metadata.size = self
                            .probe_exact_file_size(&furl)
                            .await
                            .ok()
                            .flatten()
                            .unwrap_or(0);
                    } else {
                        entry.metadata.size = 0;
                    }
                }
            }

            Ok(entries)
        })
    }

    fn read_at(&self, rel_path: &str, offset: u64, buf: &mut [u8]) -> BackendResult<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let file_url = self.build_target_url(rel_path, false)?;
        let end_inclusive = offset.saturating_add(buf.len() as u64 - 1);
        let range_val = format!("bytes={offset}-{end_inclusive}");

        self.rt.block_on(async {
            let mut resp = self
                .send_authed(reqwest::Method::GET, &file_url, Some(range_val))
                .await?;

            match resp.status() {
                StatusCode::RANGE_NOT_SATISFIABLE => Ok(0),
                StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => {
                    Err(BackendError::PermissionDenied)
                }
                StatusCode::NOT_FOUND => Err(BackendError::NotFound),
                StatusCode::PARTIAL_CONTENT => {
                    let mut filled = 0usize;
                    while filled < buf.len() {
                        let Some(chunk) = resp.chunk().await.map_err(|e| {
                            BackendError::Io(format!("HTTP Range body read error: {e}"))
                        })?
                        else {
                            break;
                        };
                        let take = chunk.len().min(buf.len() - filled);
                        buf[filled..filled + take].copy_from_slice(&chunk[..take]);
                        filled += take;
                        if take < chunk.len() {
                            break;
                        }
                    }
                    Ok(filled)
                }
                StatusCode::OK => {
                    // Server ignored `Range` header: allow streaming ONLY from offset 0 (or small skip <= 4 MiB)
                    // so a non-Range server can never trick us into buffering 50 GB in memory!
                    if offset > 4 * 1024 * 1024 {
                        return Err(BackendError::Unsupported);
                    }
                    let mut skipped = 0u64;
                    let mut filled = 0usize;
                    while filled < buf.len() {
                        let Some(chunk) = resp.chunk().await.map_err(|e| {
                            BackendError::Io(format!("HTTP body read error: {e}"))
                        })?
                        else {
                            break;
                        };
                        let mut slice = &chunk[..];
                        if skipped < offset {
                            let need_skip = ((offset - skipped) as usize).min(slice.len());
                            skipped += need_skip as u64;
                            slice = &slice[need_skip..];
                        }
                        if !slice.is_empty() {
                            let take = slice.len().min(buf.len() - filled);
                            buf[filled..filled + take].copy_from_slice(&slice[..take]);
                            filled += take;
                        }
                    }
                    Ok(filled)
                }
                st => Err(BackendError::Io(format!(
                    "HTTP GET returned unexpected status {}",
                    st.as_u16()
                ))),
            }
        })
    }

    fn create_dir(&self, _rel_path: &str) -> BackendResult<RemoteMetadata> {
        Err(BackendError::ReadOnly)
    }

    fn remove_file(&self, _rel_path: &str) -> BackendResult<()> {
        Err(BackendError::ReadOnly)
    }

    fn remove_dir(&self, _rel_path: &str) -> BackendResult<()> {
        Err(BackendError::ReadOnly)
    }

    fn is_dir_empty_for_delete(&self, _rel_path: &str) -> BackendResult<bool> {
        Err(BackendError::ReadOnly)
    }

    fn rename(&self, _src_path: &str, _dst_path: &str, _overwrite: bool) -> BackendResult<()> {
        Err(BackendError::ReadOnly)
    }

    fn put_staged_file(
        &self,
        _rel_path: &str,
        _staged_path: &std::path::Path,
        _expected_size: u64,
    ) -> BackendResult<RemoteMetadata> {
        Err(BackendError::ReadOnly)
    }
}

// ─── HTML & Nginx JSON Autoindex Parsers ─────────────────────────────────────

#[derive(Deserialize)]
struct NginxJsonEntry {
    name: String,
    #[serde(rename = "type")]
    entry_type: String,
    size: Option<u64>,
}

fn parse_content_range_total(val: &str) -> Option<u64> {
    let (_, total_str) = val.split_once('/')?;
    total_str.trim().parse::<u64>().ok()
}

/// Parses either Nginx JSON autoindex (`[{ "name": ..., "type": "file", "size": 123 }]`)
/// or standard HTML `<a href="...">` directory index tables (Apache, Nginx, Python, Caddy, dufs).
pub fn parse_autoindex_payload(body: &str, current_dir_url_path: &str) -> Vec<RemoteEntry> {
    let trimmed = body.trim_start();
    let now = now_filetime();

    // 1. Nginx `autoindex_format json;`
    if trimmed.starts_with('[') {
        if let Ok(json_items) = serde_json::from_str::<Vec<NginxJsonEntry>>(trimmed) {
            let mut out = Vec::with_capacity(json_items.len());
            for item in json_items {
                if check_remote_entry_name(&item.name) != EntryNameCheck::Valid {
                    continue;
                }
                let is_dir = item.entry_type.eq_ignore_ascii_case("directory");
                out.push(RemoteEntry {
                    name: item.name,
                    metadata: RemoteMetadata {
                        kind: if is_dir {
                            EntryKind::Directory
                        } else {
                            EntryKind::File
                        },
                        size: if is_dir { 0 } else { item.size.unwrap_or(u64::MAX) },
                        read_only: true,
                        creation_time: now,
                        last_access_time: now,
                        last_write_time: now,
                        etag: None,
                    },
                });
            }
            return out;
        }
    }

    // 2. HTML `<a ... href="...">` autoindex parser
    let mut by_lower: HashMap<String, RemoteEntry> = HashMap::new();
    let lower_body = body.to_ascii_lowercase();
    let mut search_from = 0usize;

    while let Some(a_rel) = lower_body[search_from..].find("<a") {
        let a_pos = search_from + a_rel;
        let after_a = a_pos + 2;
        if after_a >= lower_body.len()
            || !lower_body.as_bytes()[after_a].is_ascii_whitespace()
        {
            search_from = after_a;
            continue;
        }
        let Some(tag_end_rel) = lower_body[after_a..].find('>') else {
            break;
        };
        let tag_end = after_a + tag_end_rel;
        let tag_slice = &body[after_a..tag_end];
        search_from = tag_end + 1;

        let Some(raw_href) = extract_href_attr(tag_slice) else {
            continue;
        };
        let href = decode_basic_html_entities(raw_href.trim());
        if href.is_empty()
            || href.starts_with('?')
            || href.starts_with('#')
            || href.starts_with("mailto:")
            || href.starts_with("javascript:")
        {
            continue;
        }

        // Strip query/fragment if any; skip sort links (`?C=N;O=D`)
        if href.contains('?') {
            continue;
        }
        let path_part = if href.starts_with("http://") || href.starts_with("https://") {
            match url::Url::parse(&href) {
                Ok(u) => u.path().to_string(),
                Err(_) => continue,
            }
        } else {
            href.split('#').next().unwrap_or("").to_string()
        };

        let rel_seg = if path_part.starts_with('/') {
            let Some(rest) = path_part.strip_prefix(current_dir_url_path) else {
                continue;
            };
            rest
        } else {
            path_part.strip_prefix("./").unwrap_or(&path_part)
        };

        if rel_seg.is_empty() || rel_seg == "." || rel_seg == ".." || rel_seg == "../" {
            continue;
        }

        let is_dir = rel_seg.ends_with('/');
        let clean_seg = rel_seg.trim_end_matches('/');
        if clean_seg.is_empty() || clean_seg.contains('/') {
            continue;
        }

        let Ok(decoded) = percent_decode_str(clean_seg).decode_utf8() else {
            continue;
        };
        let name = decoded.into_owned();
        if check_remote_entry_name(&name) != EntryNameCheck::Valid {
            continue;
        }

        // Look ahead on the same HTML line (`</a> ... \n` or `</tr>`) for an exact integer byte count
        // (e.g. Nginx `<pre><a href="file.bin">file.bin</a>   25-Dec-2026 18:00   6291456`)
        let line_end = body[search_from..]
            .find('\n')
            .map(|i| search_from + i)
            .unwrap_or(body.len());
        let trailing_line = &body[search_from..line_end];
        let exact_size = if is_dir {
            0
        } else {
            extract_exact_byte_size_from_row(trailing_line).unwrap_or(u64::MAX)
        };

        let key = name.to_lowercase();
        by_lower.entry(key).or_insert(RemoteEntry {
            name,
            metadata: RemoteMetadata {
                kind: if is_dir {
                    EntryKind::Directory
                } else {
                    EntryKind::File
                },
                size: exact_size,
                read_only: true,
                creation_time: now,
                last_access_time: now,
                last_write_time: now,
                etag: None,
            },
        });
    }

    let mut entries: Vec<RemoteEntry> = by_lower.into_values().collect();
    entries.sort_by(|a, b| a.name.cmp(&b.name));
    entries
}

fn extract_href_attr(tag_attrs: &str) -> Option<&str> {
    let lower = tag_attrs.to_ascii_lowercase();
    let mut pos = 0usize;
    while let Some(rel) = lower[pos..].find("href") {
        let idx = pos + rel;
        if idx > 0 {
            let prev = lower.as_bytes()[idx - 1];
            if !prev.is_ascii_whitespace() && prev != b'"' && prev != b'\'' {
                pos = idx + 4;
                continue;
            }
        }
        let mut cur = idx + 4;
        while cur < lower.len() && lower.as_bytes()[cur].is_ascii_whitespace() {
            cur += 1;
        }
        if cur >= lower.len() || lower.as_bytes()[cur] != b'=' {
            pos = cur;
            continue;
        }
        cur += 1;
        while cur < lower.len() && lower.as_bytes()[cur].is_ascii_whitespace() {
            cur += 1;
        }
        if cur >= tag_attrs.len() {
            return None;
        }
        let q = tag_attrs.as_bytes()[cur];
        if q == b'"' || q == b'\'' {
            let start = cur + 1;
            let end = tag_attrs[start..].find(q as char)? + start;
            return Some(&tag_attrs[start..end]);
        } else {
            let start = cur;
            let end = tag_attrs[start..]
                .find(char::is_whitespace)
                .map(|i| start + i)
                .unwrap_or(tag_attrs.len());
            return Some(&tag_attrs[start..end]);
        }
    }
    None
}

fn decode_basic_html_entities(s: &str) -> String {
    if !s.contains('&') {
        return s.to_string();
    }
    s.replace("&amp;", "&")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&apos;", "'")
}

/// Extracts an exact integer byte count ONLY when the trailing token on an Nginx / Python autoindex
/// row is pure ASCII digits (`6291456`). Human-rounded values (`6.0M`, `4.2K`) intentionally return
/// `None` (`u64::MAX` sentinel) so `list_dir` resolves the exact byte length via `HEAD`!
fn extract_exact_byte_size_from_row(row_tail: &str) -> Option<u64> {
    let after_close_a = match row_tail.find("</a>") {
        Some(i) => &row_tail[i + 4..],
        None => match row_tail.find("</A>") {
            Some(i) => &row_tail[i + 4..],
            None => row_tail,
        },
    };

    // Strip simple HTML table tags (`</td>`, `<td>`, etc.) into spaces
    let mut plain = String::with_capacity(after_close_a.len());
    let mut in_tag = false;
    for ch in after_close_a.chars() {
        if ch == '<' {
            in_tag = true;
            plain.push(' ');
        } else if ch == '>' {
            in_tag = false;
            plain.push(' ');
        } else if !in_tag {
            plain.push(ch);
        }
    }

    let last_tok = plain.split_whitespace().last()?;
    if !last_tok.is_empty() && last_tok.chars().all(|c| c.is_ascii_digit()) {
        last_tok.parse::<u64>().ok()
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_apache_fancy_indexing_nginx_html_and_nginx_json_autoindex() {
        // 1. Apache FancyIndexing HTML with percent-encoded Korean folder & rounded `6.0M` size
        let apache_html = r#"
<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 3.2 Final//EN">
<html><head><title>Index of /releases</title></head><body>
<table>
<tr><th><a href="?C=N;O=D">Name</a></th><th><a href="?C=S;O=A">Size</a></th></tr>
<tr><td><a href="/">Parent Directory</a></td><td>-</td></tr>
<tr><td><a href="%ED%95%9C%EA%B8%80%ED%8F%B4%EB%8D%94/">한글폴더/</a></td><td>-</td></tr>
<tr><td><a href="firmware.bin">firmware.bin</a></td><td align="right">6.0M</td></tr>
</table></body></html>"#;

        let e1 = parse_autoindex_payload(apache_html, "/releases/");
        assert_eq!(e1.len(), 2);
        assert_eq!(e1[0].name, "firmware.bin");
        assert!(!e1[0].metadata.is_dir());
        assert_eq!(e1[0].metadata.size, u64::MAX); // triggers exact HEAD Content-Length!
        assert_eq!(e1[1].name, "한글폴더");
        assert!(e1[1].metadata.is_dir());

        // 2. Nginx `<pre>` exact byte count
        let nginx_html = r#"<html><body><pre><a href="../">../</a>
<a href="readme.txt">readme.txt</a>                                         25-Dec-2026 09:30                  39
</pre></body></html>"#;
        let e2 = parse_autoindex_payload(nginx_html, "/");
        assert_eq!(e2.len(), 1);
        assert_eq!(e2[0].name, "readme.txt");
        assert_eq!(e2[0].metadata.size, 39);

        // 3. Nginx JSON autoindex
        let nginx_json = r#"[{"name":"iso","type":"directory"},{"name":"ubuntu.iso","type":"file","size":4294967296}]"#;
        let e3 = parse_autoindex_payload(nginx_json, "/");
        assert_eq!(e3.len(), 2);
        assert!(e3[0].metadata.is_dir());
        assert_eq!(e3[1].metadata.size, 4_294_967_296);
    }
}
