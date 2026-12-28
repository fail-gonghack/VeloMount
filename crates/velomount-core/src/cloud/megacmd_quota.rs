// Copyright 2026 VeloMount Contributors
// SPDX-License-Identifier: Apache-2.0

//! Windows-only, fail-closed local MEGAcmd Named Pipe IPC fallback for reporting
//! byte-exact MEGA cloud storage quota on loopback WebDAV mounts when RFC 4331
//! WebDAV quota attributes are absent.
//!
//! Implemented strictly under `#![forbid(unsafe_code)]` using safe asynchronous
//! Windows Named Pipe client I/O (`tokio::net::windows::named_pipe::ClientOptions`)
//! with zero external process spawning and zero additional crate dependencies.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::windows::named_pipe::{ClientOptions, NamedPipeClient};

use crate::backend::{BackendSpace, VolumeSpaceEntry, VolumeSpaceReport};

/// Fresh cache TTL for a verified MEGAcmd quota report (3 minutes).
pub(crate) const MEGACMD_SPACE_CACHE_TTL: Duration = Duration::from_secs(180);
/// Negative cache TTL when MEGAcmd is absent, unreachable, mismatched, or fails (45 seconds).
pub(crate) const MEGACMD_NEGATIVE_CACHE_TTL: Duration = Duration::from_secs(45);

const DEFAULT_WEBDAV_CMD_TIMEOUT: Duration = Duration::from_millis(1_500);
const DEFAULT_DF_CMD_TIMEOUT: Duration = Duration::from_millis(2_500);
const PIPE_RETRY_INTERVAL: Duration = Duration::from_millis(5);
const MAX_PIPE_RESPONSE_BYTES: usize = 256 * 1024;

// Windows Win32 error codes observed on named pipe I/O.
const ERROR_FILE_NOT_FOUND: i32 = 2;
const ERROR_BROKEN_PIPE: i32 = 109;
const ERROR_PIPE_BUSY: i32 = 231;
const ERROR_PIPE_NOT_CONNECTED: i32 = 233;

// Binary response frame tags for Phase 2 stream decoding.
const FRAME_TAG_STDOUT: i32 = -62;
const FRAME_TAG_STDERR: i32 = -63;

const CANONICAL_LOOPBACK_HOST: &str = "127.0.0.1";

/// Canonical match key for comparing loopback HTTP/HTTPS WebDAV endpoints regardless of
/// `127.0.0.1` / `localhost` / `[::1]`, explicit vs implicit default port, percent-encoding,
/// repeated slashes, or trailing slashes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct NormalizedWebDavKey {
    pub scheme: String,
    pub host: &'static str,
    pub port: u16,
    pub path: String,
}

/// Decoded Phase 2 binary response stream from the local MEGAcmd named pipe.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DecodedPipeResponse {
    pub outcode: i32,
    pub stdout: String,
    #[allow(dead_code)]
    pub stderr: String,
}

/// Outcome of consulting `MegaCmdQuotaClient`'s cache + SWR pipeline.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum MegaQuotaLookup {
    /// Freshly verified or within `fresh_ttl` cache window.
    Fresh(VolumeSpaceReport),
    /// Previously valid report returned immediately on TTL expiry while at most one
    /// background Tokio task refreshes live capacity from the pipe.
    StaleRefreshing(VolumeSpaceReport),
    /// MEGAcmd pipe unavailable, endpoint unmatched, not logged in, timed out, or negative-cached.
    Unavailable,
}

/// Returns `true` strictly when `endpoint` is a valid `http://` or `https://` URL targeting
/// a loopback host (`localhost`, IPv4 loopback `127.0.0.0/8`, or IPv6 loopback `::1`).
pub(crate) fn is_loopback_webdav_endpoint(endpoint: &str) -> bool {
    let trimmed = endpoint.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_control()) {
        return false;
    }
    let Ok(parsed) = url::Url::parse(trimmed) else {
        return false;
    };
    if !matches!(parsed.scheme(), "http" | "https") {
        return false;
    }
    is_url_host_loopback(&parsed)
}

/// Normalizes a loopback `http://` / `https://` WebDAV URL into a canonical comparison key.
/// Returns `None` for non-loopback hosts, non-HTTP(S) schemes, or malformed URLs.
pub(crate) fn normalize_webdav_match_key(raw_url: &str) -> Option<NormalizedWebDavKey> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_control()) {
        return None;
    }
    let parsed = url::Url::parse(trimmed).ok()?;
    let scheme = parsed.scheme();
    if !matches!(scheme, "http" | "https") {
        return None;
    }
    if !is_url_host_loopback(&parsed) {
        return None;
    }
    let port = parsed.port_or_known_default()?;
    let path = normalize_webdav_path(parsed.path());
    Some(NormalizedWebDavKey {
        scheme: scheme.to_string(),
        host: CANONICAL_LOOPBACK_HOST,
        port,
        path,
    })
}

fn is_url_host_loopback(parsed: &url::Url) -> bool {
    match parsed.host() {
        Some(url::Host::Domain(host)) => host.eq_ignore_ascii_case("localhost"),
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    }
}

fn normalize_webdav_path(raw_path: &str) -> String {
    let decoded = percent_encoding::percent_decode_str(raw_path).decode_utf8_lossy();
    let mut collapsed = String::with_capacity(decoded.len().max(1));
    let mut prev_slash = false;
    for ch in decoded.chars() {
        if ch == '/' {
            if !prev_slash {
                collapsed.push('/');
                prev_slash = true;
            }
        } else {
            if collapsed.is_empty() {
                collapsed.push('/');
            }
            collapsed.push(ch);
            prev_slash = false;
        }
    }
    if collapsed.len() > 1 {
        let trimmed = collapsed.trim_end_matches('/');
        if trimmed.is_empty() {
            String::from("/")
        } else {
            trimmed.to_string()
        }
    } else if collapsed.is_empty() {
        String::from("/")
    } else {
        collapsed
    }
}

/// Extracts all served HTTP/HTTPS URLs from MEGAcmd `webdav` command output lines of the form
/// `<remote_path>: http(s)://...`, ignoring headers, local-cache lines, and help text while
/// safely handling colons inside remote folder names.
pub(crate) fn parse_megacmd_webdav_list(output: &str) -> Vec<String> {
    let mut urls = Vec::new();
    for raw_line in output.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(url) = extract_served_url_from_line(line) {
            urls.push(url);
        }
    }
    urls
}

fn extract_served_url_from_line(line: &str) -> Option<String> {
    let bytes = line.as_bytes();
    let mut matched: Option<&str> = None;

    for (idx, &b) in bytes.iter().enumerate() {
        if b != b':' {
            continue;
        }
        let prefix = line[..idx].trim();
        if prefix.is_empty() {
            continue;
        }
        let after_colon = &line[idx + 1..];
        let first_after = after_colon.as_bytes().first().copied();
        if !matches!(first_after, Some(b' ' | b'\t')) {
            continue;
        }
        let candidate = after_colon.trim_start_matches([' ', '\t']);
        if starts_with_http_scheme_ignore_ascii_case(candidate) {
            matched = Some(candidate);
        }
    }

    let cand = matched?.trim();
    if cand.is_empty()
        || cand
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '"' | '\'' | '<' | '>'))
    {
        return None;
    }
    let parsed = url::Url::parse(cand).ok()?;
    if !matches!(parsed.scheme(), "http" | "https") || parsed.host().is_none() {
        return None;
    }
    Some(cand.to_string())
}

fn starts_with_http_scheme_ignore_ascii_case(s: &str) -> bool {
    s.get(..7).is_some_and(|p| p.eq_ignore_ascii_case("http://"))
        || s.get(..8)
            .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
}

/// Parses byte-exact `(used_bytes, total_bytes)` strictly from the `USED STORAGE:` line of
/// MEGAcmd's `df` output (without `-h`).
///
/// Rejects `total == 0`, negative values, non-numeric values, `u64` overflow, and human-readable
/// unit suffixes (`B`, `KB`, `MB`, `GB`, `TB`, `KiB`, `MiB`, `GiB`, `TiB`, etc.).
/// Allows `used == 0` (empty account) and `used > total` (over-quota account).
pub(crate) fn parse_megacmd_df(output: &str) -> Option<(u64, u64)> {
    const PREFIX: &str = "USED STORAGE:";
    for raw_line in output.lines() {
        let trimmed = raw_line.trim();
        let Some(rest) = trimmed
            .get(..PREFIX.len())
            .filter(|p| p.eq_ignore_ascii_case(PREFIX))
            .map(|_| &trimmed[PREFIX.len()..])
        else {
            continue;
        };

        let tokens: Vec<&str> = rest.split_ascii_whitespace().collect();
        let used_tok = *tokens.first()?;
        let used_bytes = parse_strict_u64(used_tok)?;

        // Reject human-readable `-h` unit suffixes immediately following `used_bytes`.
        if tokens
            .get(1)
            .is_some_and(|next| is_human_size_unit_token(next))
        {
            return None;
        }

        let of_rel_idx = tokens
            .get(1..)?
            .iter()
            .position(|tok| tok.eq_ignore_ascii_case("of"))?;
        let total_idx = 1 + of_rel_idx + 1;
        let total_tok = *tokens.get(total_idx)?;
        let total_bytes = parse_strict_u64(total_tok)?;
        if total_bytes == 0 {
            return None;
        }

        // Reject human-readable `-h` unit suffixes immediately following `total_bytes`.
        if tokens
            .get(total_idx + 1)
            .is_some_and(|next| is_human_size_unit_token(next))
        {
            return None;
        }

        return Some((used_bytes, total_bytes));
    }
    None
}

fn parse_strict_u64(token: &str) -> Option<u64> {
    if token.is_empty() || !token.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    token.parse::<u64>().ok()
}

fn is_human_size_unit_token(token: &str) -> bool {
    let clean = token.trim_end_matches([',', ';', '.']);
    matches!(
        clean.to_ascii_uppercase().as_str(),
        "B" | "BYTE"
            | "BYTES"
            | "K"
            | "KB"
            | "KIB"
            | "M"
            | "MB"
            | "MIB"
            | "G"
            | "GB"
            | "GIB"
            | "T"
            | "TB"
            | "TIB"
            | "P"
            | "PB"
            | "PIB"
            | "E"
            | "EB"
            | "EIB"
    )
}

/// Decodes a Phase 2 binary response stream according to the 64-bit Windows wire framing:
/// `(tag: i32 LE == -62|-63, byte_len: u64 LE, payload)*` followed by a terminal `outcode: i32 LE`
/// and optional trailing bytes (any non-NUL UTF-8 prefix before the first `0x00` is appended to stdout).
pub(crate) fn decode_pipe_response_frames(raw: &[u8]) -> Option<DecodedPipeResponse> {
    if raw.len() > MAX_PIPE_RESPONSE_BYTES {
        return None;
    }

    let mut pos = 0usize;
    let mut stdout_bytes = Vec::new();
    let mut stderr_bytes = Vec::new();

    loop {
        if raw.len().saturating_sub(pos) < 4 {
            return None;
        }
        let tag_bytes: [u8; 4] = raw[pos..pos + 4].try_into().ok()?;
        let tag = i32::from_le_bytes(tag_bytes);
        pos += 4;

        if tag == FRAME_TAG_STDOUT || tag == FRAME_TAG_STDERR {
            if raw.len().saturating_sub(pos) < 8 {
                return None;
            }
            let len_bytes: [u8; 8] = raw[pos..pos + 8].try_into().ok()?;
            let len_u64 = u64::from_le_bytes(len_bytes);
            pos += 8;

            let len = usize::try_from(len_u64).ok()?;
            if len > MAX_PIPE_RESPONSE_BYTES || len > raw.len().saturating_sub(pos) {
                return None;
            }
            let payload = &raw[pos..pos + len];
            pos += len;

            if tag == FRAME_TAG_STDOUT {
                stdout_bytes.extend_from_slice(payload);
            } else {
                stderr_bytes.extend_from_slice(payload);
            }
        } else {
            let trailing = &raw[pos..];
            let non_nul = match trailing.iter().position(|&b| b == 0) {
                Some(nul_idx) => &trailing[..nul_idx],
                None => trailing,
            };
            if !non_nul.is_empty() {
                stdout_bytes.extend_from_slice(non_nul);
            }
            return Some(DecodedPipeResponse {
                outcode: tag,
                stdout: String::from_utf8_lossy(&stdout_bytes).into_owned(),
                stderr: String::from_utf8_lossy(&stderr_bytes).into_owned(),
            });
        }
    }
}

fn encode_utf16le(cmd: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(cmd.len().saturating_mul(2));
    for unit in cmd.encode_utf16() {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out
}

fn build_volume_space_report(used_bytes: u64, total_bytes: u64) -> VolumeSpaceReport {
    let summary = BackendSpace {
        total_bytes,
        free_bytes: total_bytes.saturating_sub(used_bytes),
    };
    VolumeSpaceReport {
        summary,
        volumes: vec![VolumeSpaceEntry {
            paths: vec![String::from("/")],
            total_bytes: summary.total_bytes,
            free_bytes: summary.free_bytes,
        }],
    }
}

enum CacheEntry {
    Empty,
    Valid {
        fetched_at: Instant,
        report: VolumeSpaceReport,
    },
    Negative {
        fetched_at: Instant,
    },
}

struct CacheState {
    entry: CacheEntry,
    generation: u64,
}

/// RAII guard ensuring `refreshing` is always released even if the spawned Tokio task panics
/// or is dropped before polling during runtime shutdown.
struct RefreshingGuard {
    flag: Arc<AtomicBool>,
}

impl Drop for RefreshingGuard {
    fn drop(&mut self) {
        self.flag.store(false, Ordering::Release);
    }
}

/// Fail-closed, cached, Stale-While-Revalidate client for querying local MEGAcmd storage quota
/// over Windows Named Pipes (`\\.\pipe\megacmdpipe_<USERNAME>`).
pub(crate) struct MegaCmdQuotaClient {
    base_pipe_name: String,
    target_key: NormalizedWebDavKey,
    fresh_ttl: Duration,
    negative_ttl: Duration,
    webdav_timeout: Duration,
    df_timeout: Duration,
    cache: Mutex<CacheState>,
    refreshing: Arc<AtomicBool>,
}

impl MegaCmdQuotaClient {
    /// Creates a client ONLY when `endpoint` is a loopback HTTP/HTTPS WebDAV URL and the current
    /// Windows session `USERNAME` environment variable is non-empty.
    pub(crate) fn new_for_endpoint(endpoint: &str) -> Option<Arc<Self>> {
        if !is_loopback_webdav_endpoint(endpoint) {
            return None;
        }
        let target_key = normalize_webdav_match_key(endpoint)?;
        let username = std::env::var("USERNAME").ok()?;
        if username.is_empty() || username.contains(['\\', '/', '\0']) {
            return None;
        }
        let base_pipe_name = format!(r"\\.\pipe\megacmdpipe_{username}");
        Some(Arc::new(Self {
            base_pipe_name,
            target_key,
            fresh_ttl: MEGACMD_SPACE_CACHE_TTL,
            negative_ttl: MEGACMD_NEGATIVE_CACHE_TTL,
            webdav_timeout: DEFAULT_WEBDAV_CMD_TIMEOUT,
            df_timeout: DEFAULT_DF_CMD_TIMEOUT,
            cache: Mutex::new(CacheState {
                entry: CacheEntry::Empty,
                generation: 0,
            }),
            refreshing: Arc::new(AtomicBool::new(false)),
        }))
    }

    #[cfg(test)]
    pub(crate) fn with_test_config(
        base_pipe_name: impl Into<String>,
        target_endpoint: &str,
        fresh_ttl: Duration,
        negative_ttl: Duration,
        webdav_timeout: Duration,
        df_timeout: Duration,
    ) -> Arc<Self> {
        let target_key = normalize_webdav_match_key(target_endpoint)
            .expect("test target_endpoint must be a valid loopback HTTP/HTTPS WebDAV URL");
        Arc::new(Self {
            base_pipe_name: base_pipe_name.into(),
            target_key,
            fresh_ttl,
            negative_ttl,
            webdav_timeout,
            df_timeout,
            cache: Mutex::new(CacheState {
                entry: CacheEntry::Empty,
                generation: 0,
            }),
            refreshing: Arc::new(AtomicBool::new(false)),
        })
    }

    /// Returns the configured fresh cache TTL (`MEGACMD_SPACE_CACHE_TTL` in production).
    pub(crate) fn fresh_ttl(&self) -> Duration {
        self.fresh_ttl
    }

    /// Clears cached quota state so the next query performs a fresh synchronous lookup without
    /// interfering with any in-flight SWR singleflight guard.
    pub(crate) fn invalidate(&self) {
        let mut guard = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        guard.entry = CacheEntry::Empty;
        guard.generation = guard.generation.wrapping_add(1);
    }

    /// Queries the cached or live MEGAcmd storage quota with Stale-While-Revalidate and
    /// negative caching.
    pub(crate) fn query_volume_space_report(
        self: &Arc<Self>,
        rt_handle: &tokio::runtime::Handle,
    ) -> MegaQuotaLookup {
        let (stale_opt, captured_gen) = {
            let guard = self.cache.lock().unwrap_or_else(|e| e.into_inner());
            match &guard.entry {
                CacheEntry::Valid { fetched_at, report } => {
                    if fetched_at.elapsed() < self.fresh_ttl {
                        return MegaQuotaLookup::Fresh(report.clone());
                    }
                    (Some(report.clone()), guard.generation)
                }
                CacheEntry::Negative { fetched_at } => {
                    if fetched_at.elapsed() < self.negative_ttl {
                        return MegaQuotaLookup::Unavailable;
                    }
                    (None, guard.generation)
                }
                CacheEntry::Empty => (None, guard.generation),
            }
        };

        if let Some(old_report) = stale_opt {
            if self
                .refreshing
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                let refresh_guard = RefreshingGuard {
                    flag: Arc::clone(&self.refreshing),
                };
                let this = Arc::clone(self);
                rt_handle.spawn(async move {
                    let _guard = refresh_guard;
                    let fetched = this.fetch_live_report().await;
                    let mut cache_guard = this.cache.lock().unwrap_or_else(|e| e.into_inner());
                    if cache_guard.generation == captured_gen {
                        cache_guard.entry = match fetched {
                            Some(report) => CacheEntry::Valid {
                                fetched_at: Instant::now(),
                                report,
                            },
                            None => CacheEntry::Negative {
                                fetched_at: Instant::now(),
                            },
                        };
                    }
                });
            }
            return MegaQuotaLookup::StaleRefreshing(old_report);
        }

        // Cold miss or expired negative entry: perform a bounded synchronous fetch.
        let this = Arc::clone(self);
        let fetched = rt_handle.block_on(async move { this.fetch_live_report().await });
        {
            let mut cache_guard = self.cache.lock().unwrap_or_else(|e| e.into_inner());
            if cache_guard.generation == captured_gen {
                cache_guard.entry = match &fetched {
                    Some(report) => CacheEntry::Valid {
                        fetched_at: Instant::now(),
                        report: report.clone(),
                    },
                    None => CacheEntry::Negative {
                        fetched_at: Instant::now(),
                    },
                };
            }
        }
        match fetched {
            Some(report) => MegaQuotaLookup::Fresh(report),
            None => MegaQuotaLookup::Unavailable,
        }
    }

    async fn fetch_live_report(&self) -> Option<VolumeSpaceReport> {
        // Step A: Query local `webdav` served locations and require an exact normalized match
        // before ever issuing `df` (which triggers a live WAN RPC).
        let webdav_resp = self.run_pipe_command("webdav", self.webdav_timeout).await?;
        if webdav_resp.outcode != 0 {
            return None;
        }
        let served_urls = parse_megacmd_webdav_list(&webdav_resp.stdout);
        let endpoint_matched = served_urls.iter().any(|u| {
            normalize_webdav_match_key(u).is_some_and(|key| key == self.target_key)
        });
        if !endpoint_matched {
            return None;
        }

        // Step B: Query byte-exact storage usage via `df`.
        let df_resp = self.run_pipe_command("df", self.df_timeout).await?;
        if df_resp.outcode != 0 {
            return None;
        }
        let (used_bytes, total_bytes) = parse_megacmd_df(&df_resp.stdout)?;
        Some(build_volume_space_report(used_bytes, total_bytes))
    }

    async fn run_pipe_command(&self, cmd: &str, timeout: Duration) -> Option<DecodedPipeResponse> {
        let deadline = tokio::time::Instant::now() + timeout;
        let raw = tokio::time::timeout(timeout, self.exchange_pipe_bytes(cmd, deadline))
            .await
            .ok()??;
        decode_pipe_response_frames(&raw)
    }

    async fn exchange_pipe_bytes(
        &self,
        cmd: &str,
        deadline: tokio::time::Instant,
    ) -> Option<Vec<u8>> {
        // Phase 1: Open primary pipe, send UTF-16LE command, read 4-byte LE positive pipe_id,
        // and immediately drop the primary handle.
        let mut primary = open_pipe_with_retry(&self.base_pipe_name, false, deadline).await?;
        let encoded = encode_utf16le(cmd);
        primary.write_all(&encoded).await.ok()?;
        primary.flush().await.ok()?;

        let mut id_buf = [0u8; 4];
        primary.read_exact(&mut id_buf).await.ok()?;
        drop(primary);

        let pipe_id = i32::from_le_bytes(id_buf);
        if pipe_id <= 0 {
            return None;
        }

        // Phase 2: Open secondary response pipe (`<base_pipe><pipe_id>`), read bounded framed
        // response bytes until EOF / peer disconnect, and immediately drop the secondary handle.
        let secondary_pipe_name = format!("{}{}", self.base_pipe_name, pipe_id);
        let mut secondary = open_pipe_with_retry(&secondary_pipe_name, true, deadline).await?;

        let mut raw = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            match secondary.read(&mut chunk).await {
                Ok(0) => break,
                Ok(n) => {
                    if raw.len().saturating_add(n) > MAX_PIPE_RESPONSE_BYTES {
                        drop(secondary);
                        return None;
                    }
                    raw.extend_from_slice(&chunk[..n]);
                }
                Err(err)
                    if matches!(
                        err.raw_os_error(),
                        Some(ERROR_BROKEN_PIPE) | Some(ERROR_PIPE_NOT_CONNECTED)
                    ) =>
                {
                    break;
                }
                Err(_) => {
                    drop(secondary);
                    return None;
                }
            }
        }
        drop(secondary);
        Some(raw)
    }
}

async fn open_pipe_with_retry(
    pipe_name: &str,
    retry_not_found: bool,
    deadline: tokio::time::Instant,
) -> Option<NamedPipeClient> {
    loop {
        match ClientOptions::new().open(pipe_name) {
            Ok(client) => return Some(client),
            Err(err) => {
                let code = err.raw_os_error();
                let retryable = code == Some(ERROR_PIPE_BUSY)
                    || (retry_not_found && code == Some(ERROR_FILE_NOT_FOUND));
                if !retryable {
                    return None;
                }
                let now = tokio::time::Instant::now();
                if now >= deadline {
                    return None;
                }
                let sleep_for = PIPE_RETRY_INTERVAL.min(deadline.saturating_duration_since(now));
                tokio::time::sleep(sleep_for).await;
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod test_helpers {
    use super::*;
    use std::sync::atomic::{AtomicI32, AtomicU64};
    use tokio::net::windows::named_pipe::ServerOptions;

    static TEST_PIPE_SEQ: AtomicU64 = AtomicU64::new(1);

    pub(crate) fn unique_test_pipe_name(tag: &str) -> String {
        let pid = std::process::id();
        let seq = TEST_PIPE_SEQ.fetch_add(1, Ordering::Relaxed);
        let ts = winfsp_dl::now_filetime();
        format!(r"\\.\pipe\velomount_test_megacmd_{tag}_{pid}_{seq}_{ts}")
    }

    pub(crate) fn encode_mock_pipe_response(
        stdout_chunks: &[&[u8]],
        stderr_chunks: &[&[u8]],
        outcode: i32,
        trailing: &[u8],
    ) -> Vec<u8> {
        let mut out = Vec::new();
        for chunk in stdout_chunks {
            out.extend_from_slice(&FRAME_TAG_STDOUT.to_le_bytes());
            out.extend_from_slice(&(chunk.len() as u64).to_le_bytes());
            out.extend_from_slice(chunk);
        }
        for chunk in stderr_chunks {
            out.extend_from_slice(&FRAME_TAG_STDERR.to_le_bytes());
            out.extend_from_slice(&(chunk.len() as u64).to_le_bytes());
            out.extend_from_slice(chunk);
        }
        out.extend_from_slice(&outcode.to_le_bytes());
        out.extend_from_slice(trailing);
        out
    }

    pub(crate) fn decode_utf16le(bytes: &[u8]) -> Option<String> {
        let (pairs, remainder) = bytes.as_chunks::<2>();
        if !remainder.is_empty() {
            return None;
        }
        let units: Vec<u16> = pairs.iter().map(|&c| u16::from_le_bytes(c)).collect();
        String::from_utf16(&units).ok()
    }

    pub(crate) enum MockPipeAction {
        RespondRaw(Vec<u8>),
        RespondRawAfterDelay {
            delay: Duration,
            bytes: Vec<u8>,
        },
        HangPhase1,
        HangPhase2,
    }

    /// Spawns a local Windows Named Pipe mock server that speaks the exact 2-phase MEGAcmd wire
    /// protocol and delegates each decoded command to `handler`.
    pub(crate) fn spawn_mock_megacmd_pipe_server<F>(
        rt: &tokio::runtime::Handle,
        base_pipe_name: String,
        handler: F,
    ) -> tokio::task::JoinHandle<()>
    where
        F: Fn(String) -> MockPipeAction + Send + Sync + 'static,
    {
        let handler = Arc::new(handler);
        let next_pipe_id = Arc::new(AtomicI32::new(100));
        let first_server = {
            let _enter = rt.enter();
            ServerOptions::new()
                .first_pipe_instance(true)
                .create(&base_pipe_name)
                .expect("create initial mock named pipe server instance")
        };

        rt.spawn(async move {
            let mut server = first_server;
            loop {
                if server.connect().await.is_err() {
                    break;
                }
                let mut connected = server;
                match ServerOptions::new().create(&base_pipe_name) {
                    Ok(next) => server = next,
                    Err(_) => break,
                }

                let handler_conn = Arc::clone(&handler);
                let pipe_base = base_pipe_name.clone();
                let pipe_id = next_pipe_id.fetch_add(1, Ordering::Relaxed);
                tokio::spawn(async move {
                    let mut cmd_buf = [0u8; 256];
                    let Ok(n) = connected.read(&mut cmd_buf).await else {
                        return;
                    };
                    let Some(cmd) = decode_utf16le(&cmd_buf[..n]) else {
                        return;
                    };
                    let action = handler_conn(cmd);
                    match action {
                        MockPipeAction::HangPhase1 => {
                            tokio::time::sleep(Duration::from_secs(10)).await;
                        }
                        MockPipeAction::HangPhase2 => {
                            let sec_name = format!("{pipe_base}{pipe_id}");
                            let Ok(sec_server) = ServerOptions::new()
                                .first_pipe_instance(true)
                                .create(&sec_name)
                            else {
                                return;
                            };
                            let _ = connected.write_all(&pipe_id.to_le_bytes()).await;
                            let _ = connected.flush().await;
                            drop(connected);
                            if sec_server.connect().await.is_ok() {
                                tokio::time::sleep(Duration::from_secs(10)).await;
                            }
                        }
                        MockPipeAction::RespondRaw(raw_bytes) => {
                            let sec_name = format!("{pipe_base}{pipe_id}");
                            let Ok(mut sec_server) = ServerOptions::new()
                                .first_pipe_instance(true)
                                .create(&sec_name)
                            else {
                                return;
                            };
                            let _ = connected.write_all(&pipe_id.to_le_bytes()).await;
                            let _ = connected.flush().await;
                            drop(connected);

                            if sec_server.connect().await.is_ok() {
                                let _ = sec_server.write_all(&raw_bytes).await;
                                let _ = sec_server.flush().await;
                            }
                            drop(sec_server);
                        }
                        MockPipeAction::RespondRawAfterDelay { delay, bytes } => {
                            let sec_name = format!("{pipe_base}{pipe_id}");
                            let Ok(mut sec_server) = ServerOptions::new()
                                .first_pipe_instance(true)
                                .create(&sec_name)
                            else {
                                return;
                            };
                            let _ = connected.write_all(&pipe_id.to_le_bytes()).await;
                            let _ = connected.flush().await;
                            drop(connected);

                            if sec_server.connect().await.is_ok() {
                                tokio::time::sleep(delay).await;
                                let _ = sec_server.write_all(&bytes).await;
                                let _ = sec_server.flush().await;
                            }
                            drop(sec_server);
                        }
                    }
                });
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, AtomicUsize};
    use std::sync::Barrier;
    use test_helpers::{
        encode_mock_pipe_response, spawn_mock_megacmd_pipe_server, unique_test_pipe_name,
        MockPipeAction,
    };

    const SAMPLE_WEBDAV_OUT: &str = "\
WEBDAV SERVED LOCATIONS:\n\
/: http://127.0.0.1:4443/AbCdEf12/Cloud%20Drive\n\
Local cache: 0.00  B used in total. See \"mega-help --streaming\".\n";

    const SAMPLE_DF_OUT: &str = "\
Cloud drive:           31773958103 in     634 file(s) and      53 folder(s)\n\
Inbox:                           0 in       0 file(s) and       0 folder(s)\n\
Rubbish bin:                     0 in       0 file(s) and       0 folder(s)\n\
---------------------------------------------------------------------------\n\
USED STORAGE:          31773958103                    59.18% of 53687091200\n\
---------------------------------------------------------------------------\n\
Total size taken up by file versions:     11313157\n";

    #[test]
    fn parse_megacmd_df_handles_valid_capacities_and_edge_cases() {
        // Anonymized live sample (50 GiB)
        assert_eq!(
            parse_megacmd_df(SAMPLE_DF_OUT),
            Some((31_773_958_103, 53_687_091_200))
        );

        // 20 GiB, 50 GiB, 2 TiB, 16 TiB exact u64 values
        let twenty_gb: u64 = 20 * 1024 * 1024 * 1024;
        let fifty_gb: u64 = 50 * 1024 * 1024 * 1024;
        let two_tb: u64 = 2 * 1024 * 1024 * 1024 * 1024;
        let sixteen_tb: u64 = 16 * 1024 * 1024 * 1024 * 1024;

        for (used, total) in [
            (0u64, twenty_gb),
            (12_345_678_901, fifty_gb),
            (1_500_000_000_000, two_tb),
            (15_999_999_999_999, sixteen_tb),
        ] {
            let text = format!("USED STORAGE:   {used}    50.00% of {total}");
            assert_eq!(parse_megacmd_df(&text), Some((used, total)));
        }

        // Over-quota (used > total) preserves total_bytes and saturates free_bytes to 0
        let over_used = fifty_gb + 123_456_789;
        let over_text = format!("USED STORAGE: {over_used} 100.23% of {fifty_gb}");
        assert_eq!(parse_megacmd_df(&over_text), Some((over_used, fifty_gb)));
        let rep = build_volume_space_report(over_used, fifty_gb);
        assert_eq!(rep.summary.total_bytes, fifty_gb);
        assert_eq!(rep.summary.free_bytes, 0);
        assert_eq!(rep.volumes.len(), 1);
        assert_eq!(rep.volumes[0].total_bytes, fifty_gb);
        assert_eq!(rep.volumes[0].free_bytes, 0);

        // CRLF, extra spaces/tabs, case-insensitive, warnings/banners, trailing parenthetical note
        let noisy = "WARNING: session notice\r\n\
                     \tused storage:\t  0  \t 0.00%   OF   21474836480  (free tier)\r\n\
                     footer text\r\n";
        assert_eq!(parse_megacmd_df(noisy), Some((0, twenty_gb)));
    }

    #[test]
    fn parse_megacmd_df_rejects_malformed_zero_negative_overflow_and_human_units() {
        for bad in [
            "",
            "[API:err: Not logged in]",
            "Cloud drive: 12345 in 1 file(s)",
            "USED STORAGE: 100 0.00% of 0",
            "USED STORAGE: -100 0.00% of 53687091200",
            "USED STORAGE: 100 0.00% of -53687091200",
            "USED STORAGE: +100 0.00% of 53687091200",
            "USED STORAGE: 100 0.00% of +53687091200",
            "USED STORAGE: abc 0.00% of 53687091200",
            "USED STORAGE: 100 0.00% of xyz",
            "USED STORAGE: 12.34 0.00% of 53687091200",
            "USED STORAGE: 99999999999999999999999999 50% of 53687091200",
            "USED STORAGE: 100 50% of 99999999999999999999999999",
            // `-h` human-readable outputs MUST be rejected
            "USED STORAGE: 29.59 GB 59.18% of 50.00 GB",
            "USED STORAGE: 30GB 60% of 50GB",
            "USED STORAGE: 0 B 0.00% of 50 GB",
            "USED STORAGE: 0 0.00% of 50 GiB",
            "USED STORAGE: 100 KB 50.00% of 200 KB",
            "USED STORAGE: 500 50.00% of 1000 MB",
            "USED STORAGE: 1000",
            "USED STORAGE: 1000 50% of",
        ] {
            assert_eq!(
                parse_megacmd_df(bad),
                None,
                "expected parse_megacmd_df to reject {bad:?}"
            );
        }
    }

    #[test]
    fn loopback_and_url_key_normalization_edge_cases() {
        assert!(is_loopback_webdav_endpoint("http://127.0.0.1:4443/abc"));
        assert!(is_loopback_webdav_endpoint("https://localhost:8443/abc"));
        assert!(is_loopback_webdav_endpoint("http://LOCALHOST/abc"));
        assert!(is_loopback_webdav_endpoint("http://[::1]:4443/abc"));

        for non_loopback in [
            "",
            "http://192.168.1.50:4443/abc",
            "https://10.0.0.2:4443/abc",
            "https://dav.example.com/remote.php/dav",
            "http://127.0.0.1.evil.com:4443/abc",
            "http://localhost.evil.com:4443/abc",
            "ftp://127.0.0.1:4443/abc",
            "file:///C:/Windows",
            "http://127.0.0.1:4443/bad\r\npath",
        ] {
            assert!(
                !is_loopback_webdav_endpoint(non_loopback),
                "expected non-loopback rejection for {non_loopback:?}"
            );
            assert_eq!(
                normalize_webdav_match_key(non_loopback),
                None,
                "expected None key for {non_loopback:?}"
            );
        }

        // Loopback host aliases, `%20` vs space, repeated & trailing slashes all normalize identically
        let k1 = normalize_webdav_match_key("http://127.0.0.1:4443/AbCdEf12/Cloud%20Drive").unwrap();
        let k2 =
            normalize_webdav_match_key("http://localhost:4443/AbCdEf12/Cloud Drive/").unwrap();
        let k3 =
            normalize_webdav_match_key("http://[::1]:4443//AbCdEf12//Cloud%20Drive///").unwrap();
        assert_eq!(k1, k2);
        assert_eq!(k2, k3);
        assert_eq!(k1.path, "/AbCdEf12/Cloud Drive");

        // Default port equivalence (80 for http, 443 for https)
        assert_eq!(
            normalize_webdav_match_key("http://127.0.0.1/share"),
            normalize_webdav_match_key("http://localhost:80/share/")
        );
        assert_eq!(
            normalize_webdav_match_key("https://[::1]/share"),
            normalize_webdav_match_key("https://127.0.0.1:443/share")
        );

        // Scheme mismatch, port mismatch, and path mismatch MUST NOT match
        assert_ne!(
            normalize_webdav_match_key("http://127.0.0.1:4443/abc/Photos"),
            normalize_webdav_match_key("https://127.0.0.1:4443/abc/Photos")
        );
        assert_ne!(
            normalize_webdav_match_key("http://127.0.0.1:4443/abc/Photos"),
            normalize_webdav_match_key("http://127.0.0.1:5443/abc/Photos")
        );
        assert_ne!(
            normalize_webdav_match_key("http://127.0.0.1:4443/abc/Photos"),
            normalize_webdav_match_key("http://127.0.0.1:4443/abc/Docs")
        );
        assert_ne!(
            normalize_webdav_match_key("http://127.0.0.1:4443/abc/Cloud%20Drive"),
            normalize_webdav_match_key("http://127.0.0.1:4443/abc/Cloud%20Drive/Sub")
        );
    }

    #[test]
    fn parse_megacmd_webdav_list_handles_multi_url_colons_and_ignores_noise() {
        assert_eq!(
            parse_megacmd_webdav_list(SAMPLE_WEBDAV_OUT),
            vec!["http://127.0.0.1:4443/AbCdEf12/Cloud%20Drive"]
        );

        let multi = "\
WEBDAV SERVED LOCATIONS:\r\n\
/: http://127.0.0.1:4443/tok1/Cloud%20Drive\r\n\
/Archive:2026/My: Photos: https://localhost:8443/tok2/Archive%3A2026/My%3A%20Photos\r\n\
/Docs: HTTP://[::1]:5443/tok3/Docs\r\n\
Local cache: 12.34 MB used in total. See \"https://127.0.0.1:4443/not-a-location\".\r\n\
Warning: http://127.0.0.1:4443/ignored because trailing words exist\r\n";

        let urls = parse_megacmd_webdav_list(multi);
        assert_eq!(
            urls,
            vec![
                "http://127.0.0.1:4443/tok1/Cloud%20Drive",
                "https://localhost:8443/tok2/Archive%3A2026/My%3A%20Photos",
                "HTTP://[::1]:5443/tok3/Docs",
            ]
        );

        // Exact matching against multi-URL list
        let target_ok =
            normalize_webdav_match_key("https://127.0.0.1:8443/tok2/Archive:2026/My: Photos/")
                .unwrap();
        let target_wrong_port =
            normalize_webdav_match_key("http://127.0.0.1:4443/tok3/Docs").unwrap();
        let target_wrong_path =
            normalize_webdav_match_key("http://127.0.0.1:4443/tok1/Other").unwrap();
        assert!(urls
            .iter()
            .any(|u| normalize_webdav_match_key(u).as_ref() == Some(&target_ok)));
        assert!(!urls
            .iter()
            .any(|u| normalize_webdav_match_key(u).as_ref() == Some(&target_wrong_port)));
        assert!(!urls
            .iter()
            .any(|u| normalize_webdav_match_key(u).as_ref() == Some(&target_wrong_path)));

        // Empty / disabled output
        assert!(parse_megacmd_webdav_list("No WebDAV locations served.\n").is_empty());
        assert!(parse_megacmd_webdav_list("").is_empty());
    }

    #[test]
    fn decode_pipe_response_frames_handles_valid_and_malformed_streams() {
        // Multi-frame stdout + stderr + outcode 0 + trailing NUL
        let valid = encode_mock_pipe_response(
            &[b"line1\n", b"line2\n"],
            &[b"warn: minor\n"],
            0,
            b"\0",
        );
        let decoded = decode_pipe_response_frames(&valid).unwrap();
        assert_eq!(decoded.outcode, 0);
        assert_eq!(decoded.stdout, "line1\nline2\n");
        assert_eq!(decoded.stderr, "warn: minor\n");

        // Non-NUL trailing UTF-8 prefix before NUL appended to stdout
        let with_tail = encode_mock_pipe_response(&[b"hello "], &[], 0, b"world\0ignored");
        let decoded_tail = decode_pipe_response_frames(&with_tail).unwrap();
        assert_eq!(decoded_tail.outcode, 0);
        assert_eq!(decoded_tail.stdout, "hello world");

        // Non-zero outcode preserved cleanly
        let err_frame = encode_mock_pipe_response(&[], &[b"unknown cmd"], -51, b"\0");
        let decoded_err = decode_pipe_response_frames(&err_frame).unwrap();
        assert_eq!(decoded_err.outcode, -51);
        assert_eq!(decoded_err.stderr, "unknown cmd");

        // Empty / truncated header (< 4 bytes)
        assert_eq!(decode_pipe_response_frames(b""), None);
        assert_eq!(decode_pipe_response_frames(&[0xC2, 0xFF]), None);

        // Truncated 8-byte length header after -62
        let mut trunc_len = Vec::new();
        trunc_len.extend_from_slice(&FRAME_TAG_STDOUT.to_le_bytes());
        trunc_len.extend_from_slice(&[5, 0, 0, 0]);
        assert_eq!(decode_pipe_response_frames(&trunc_len), None);

        // Oversized / 32-bit-style length (e.g., 4-byte len followed by ASCII payload) rejected safely
        let mut fake_32bit = Vec::new();
        fake_32bit.extend_from_slice(&FRAME_TAG_STDOUT.to_le_bytes());
        fake_32bit.extend_from_slice(&10u32.to_le_bytes());
        fake_32bit.extend_from_slice(b"hello12345");
        fake_32bit.extend_from_slice(&0i32.to_le_bytes());
        assert_eq!(decode_pipe_response_frames(&fake_32bit), None);

        // Payload claims more bytes than remaining buffer
        let mut short_payload = Vec::new();
        short_payload.extend_from_slice(&FRAME_TAG_STDOUT.to_le_bytes());
        short_payload.extend_from_slice(&100u64.to_le_bytes());
        short_payload.extend_from_slice(b"only-ten!!");
        assert_eq!(decode_pipe_response_frames(&short_payload), None);

        // Missing terminal outcode after valid -62 frame
        let mut no_terminal = Vec::new();
        no_terminal.extend_from_slice(&FRAME_TAG_STDOUT.to_le_bytes());
        no_terminal.extend_from_slice(&4u64.to_le_bytes());
        no_terminal.extend_from_slice(b"test");
        assert_eq!(decode_pipe_response_frames(&no_terminal), None);
    }

    fn build_test_rt() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap()
    }

    #[test]
    fn mock_pipe_normal_webdav_match_and_df_returns_exact_quota() {
        let rt = build_test_rt();
        let pipe_name = unique_test_pipe_name("normal");
        let commands = Arc::new(Mutex::new(Vec::<String>::new()));
        let cmds_bg = Arc::clone(&commands);

        let server = spawn_mock_megacmd_pipe_server(rt.handle(), pipe_name.clone(), move |cmd| {
            cmds_bg.lock().unwrap().push(cmd.clone());
            match cmd.as_str() {
                "webdav" => MockPipeAction::RespondRaw(encode_mock_pipe_response(
                    &[
                        b"WEBDAV SERVED LOCATIONS:\n",
                        b"/: http://127.0.0.1:4443/AbCdEf12/Cloud%20Drive\n",
                        b"Local cache: 0.00  B used in total.\n",
                    ],
                    &[],
                    0,
                    b"\0",
                )),
                "df" => MockPipeAction::RespondRaw(encode_mock_pipe_response(
                    &[SAMPLE_DF_OUT.as_bytes()],
                    &[],
                    0,
                    b"\0",
                )),
                _ => MockPipeAction::RespondRaw(encode_mock_pipe_response(&[], &[], -51, b"\0")),
            }
        });

        let client = MegaCmdQuotaClient::with_test_config(
            pipe_name,
            "http://localhost:4443/AbCdEf12/Cloud Drive/",
            Duration::from_secs(60),
            Duration::from_secs(30),
            Duration::from_secs(2),
            Duration::from_secs(2),
        );

        let expected_total = 53_687_091_200u64;
        let expected_free = expected_total - 31_773_958_103u64;

        let res1 = client.query_volume_space_report(rt.handle());
        match res1 {
            MegaQuotaLookup::Fresh(rep) => {
                assert_eq!(rep.summary.total_bytes, expected_total);
                assert_eq!(rep.summary.free_bytes, expected_free);
                assert_eq!(rep.volumes.len(), 1);
                assert_eq!(rep.volumes[0].paths, vec!["/"]);
                assert_eq!(rep.volumes[0].total_bytes, expected_total);
                assert_eq!(rep.volumes[0].free_bytes, expected_free);
            }
            other => panic!("expected Fresh report, got {other:?}"),
        }
        assert_eq!(*commands.lock().unwrap(), vec!["webdav", "df"]);

        // Second call hits fresh cache with 0 additional pipe commands
        let res2 = client.query_volume_space_report(rt.handle());
        assert!(matches!(res2, MegaQuotaLookup::Fresh(_)));
        assert_eq!(commands.lock().unwrap().len(), 2);

        server.abort();
    }

    #[test]
    fn mock_pipe_webdav_mismatch_returns_unavailable_and_never_calls_df() {
        let rt = build_test_rt();
        let pipe_name = unique_test_pipe_name("mismatch");
        let commands = Arc::new(Mutex::new(Vec::<String>::new()));
        let cmds_bg = Arc::clone(&commands);

        let server = spawn_mock_megacmd_pipe_server(rt.handle(), pipe_name.clone(), move |cmd| {
            cmds_bg.lock().unwrap().push(cmd.clone());
            match cmd.as_str() {
                "webdav" => MockPipeAction::RespondRaw(encode_mock_pipe_response(
                    &[b"WEBDAV SERVED LOCATIONS:\n/: http://127.0.0.1:4443/AbCdEf12/Docs\n"],
                    &[],
                    0,
                    b"\0",
                )),
                "df" => MockPipeAction::RespondRaw(encode_mock_pipe_response(
                    &[SAMPLE_DF_OUT.as_bytes()],
                    &[],
                    0,
                    b"\0",
                )),
                _ => MockPipeAction::RespondRaw(encode_mock_pipe_response(&[], &[], -51, b"\0")),
            }
        });

        let client = MegaCmdQuotaClient::with_test_config(
            pipe_name,
            "http://127.0.0.1:4443/AbCdEf12/Photos",
            Duration::from_secs(60),
            Duration::from_secs(30),
            Duration::from_secs(2),
            Duration::from_secs(2),
        );

        assert_eq!(
            client.query_volume_space_report(rt.handle()),
            MegaQuotaLookup::Unavailable
        );
        assert_eq!(
            *commands.lock().unwrap(),
            vec!["webdav"],
            "df command MUST NOT be issued when webdav endpoint does not match"
        );

        server.abort();
    }

    #[test]
    fn mock_pipe_hanging_server_times_out_cleanly() {
        let rt = build_test_rt();
        let pipe_p1 = unique_test_pipe_name("hang_p1");
        let srv_p1 = spawn_mock_megacmd_pipe_server(rt.handle(), pipe_p1.clone(), |_| {
            MockPipeAction::HangPhase1
        });

        let client_p1 = MegaCmdQuotaClient::with_test_config(
            pipe_p1,
            "http://127.0.0.1:4443/tok/Cloud%20Drive",
            Duration::from_secs(60),
            Duration::from_secs(30),
            Duration::from_millis(200),
            Duration::from_millis(200),
        );
        let t0 = Instant::now();
        assert_eq!(
            client_p1.query_volume_space_report(rt.handle()),
            MegaQuotaLookup::Unavailable
        );
        assert!(
            t0.elapsed() < Duration::from_secs(2),
            "Phase 1 hang should time out near 200ms, took {:?}",
            t0.elapsed()
        );
        srv_p1.abort();

        // Also test hang during Phase 2 secondary stream read
        let pipe_p2 = unique_test_pipe_name("hang_p2");
        let srv_p2 = spawn_mock_megacmd_pipe_server(rt.handle(), pipe_p2.clone(), |_| {
            MockPipeAction::HangPhase2
        });
        let client_p2 = MegaCmdQuotaClient::with_test_config(
            pipe_p2,
            "http://127.0.0.1:4443/tok/Cloud%20Drive",
            Duration::from_secs(60),
            Duration::from_secs(30),
            Duration::from_millis(200),
            Duration::from_millis(200),
        );
        let t1 = Instant::now();
        assert_eq!(
            client_p2.query_volume_space_report(rt.handle()),
            MegaQuotaLookup::Unavailable
        );
        assert!(
            t1.elapsed() < Duration::from_secs(2),
            "Phase 2 hang should time out near 200ms, took {:?}",
            t1.elapsed()
        );
        srv_p2.abort();
    }

    #[test]
    fn mock_pipe_corrupted_frames_and_premature_eof_fail_closed() {
        let rt = build_test_rt();

        // Case 1: Corrupted oversized length header
        let pipe_corrupt = unique_test_pipe_name("corrupt");
        let srv_corrupt =
            spawn_mock_megacmd_pipe_server(rt.handle(), pipe_corrupt.clone(), |_| {
                let mut bad = Vec::new();
                bad.extend_from_slice(&FRAME_TAG_STDOUT.to_le_bytes());
                bad.extend_from_slice(&999_999_999u64.to_le_bytes());
                bad.extend_from_slice(b"junk");
                MockPipeAction::RespondRaw(bad)
            });
        let client_corrupt = MegaCmdQuotaClient::with_test_config(
            pipe_corrupt,
            "http://127.0.0.1:4443/tok/Cloud%20Drive",
            Duration::from_secs(60),
            Duration::from_secs(30),
            Duration::from_secs(2),
            Duration::from_secs(2),
        );
        assert_eq!(
            client_corrupt.query_volume_space_report(rt.handle()),
            MegaQuotaLookup::Unavailable
        );
        srv_corrupt.abort();

        // Case 2: Premature EOF (0 bytes on secondary pipe)
        let pipe_eof = unique_test_pipe_name("eof");
        let srv_eof = spawn_mock_megacmd_pipe_server(rt.handle(), pipe_eof.clone(), |_| {
            MockPipeAction::RespondRaw(Vec::new())
        });
        let client_eof = MegaCmdQuotaClient::with_test_config(
            pipe_eof,
            "http://127.0.0.1:4443/tok/Cloud%20Drive",
            Duration::from_secs(60),
            Duration::from_secs(30),
            Duration::from_secs(2),
            Duration::from_secs(2),
        );
        assert_eq!(
            client_eof.query_volume_space_report(rt.handle()),
            MegaQuotaLookup::Unavailable
        );
        srv_eof.abort();

        // Case 3: Non-zero outcode (-51)
        let pipe_err = unique_test_pipe_name("nonzero");
        let srv_err = spawn_mock_megacmd_pipe_server(rt.handle(), pipe_err.clone(), |_| {
            MockPipeAction::RespondRaw(encode_mock_pipe_response(&[], &[b"err"], -51, b"\0"))
        });
        let client_err = MegaCmdQuotaClient::with_test_config(
            pipe_err,
            "http://127.0.0.1:4443/tok/Cloud%20Drive",
            Duration::from_secs(60),
            Duration::from_secs(30),
            Duration::from_secs(2),
            Duration::from_secs(2),
        );
        assert_eq!(
            client_err.query_volume_space_report(rt.handle()),
            MegaQuotaLookup::Unavailable
        );
        srv_err.abort();
    }

    #[test]
    fn mock_pipe_missing_pipe_negative_cache_suppresses_retries() {
        let rt = build_test_rt();
        let pipe_name = unique_test_pipe_name("negcache");
        let client = MegaCmdQuotaClient::with_test_config(
            pipe_name.clone(),
            "http://127.0.0.1:4443/AbCdEf12/Cloud%20Drive",
            Duration::from_secs(60),
            Duration::from_millis(180),
            Duration::from_secs(2),
            Duration::from_secs(2),
        );

        // First call: pipe does not exist -> immediate ERROR_FILE_NOT_FOUND -> negative-cached
        assert_eq!(
            client.query_volume_space_report(rt.handle()),
            MegaQuotaLookup::Unavailable
        );

        // Now bring a server up on the exact same pipe name and count connections
        let connects = Arc::new(AtomicUsize::new(0));
        let connects_bg = Arc::clone(&connects);
        let server = spawn_mock_megacmd_pipe_server(rt.handle(), pipe_name, move |cmd| {
            connects_bg.fetch_add(1, Ordering::SeqCst);
            match cmd.as_str() {
                "webdav" => MockPipeAction::RespondRaw(encode_mock_pipe_response(
                    &[SAMPLE_WEBDAV_OUT.as_bytes()],
                    &[],
                    0,
                    b"\0",
                )),
                "df" => MockPipeAction::RespondRaw(encode_mock_pipe_response(
                    &[SAMPLE_DF_OUT.as_bytes()],
                    &[],
                    0,
                    b"\0",
                )),
                _ => MockPipeAction::RespondRaw(encode_mock_pipe_response(&[], &[], -51, b"\0")),
            }
        });

        // Second call within negative_ttl MUST make 0 pipe connection attempts
        assert_eq!(
            client.query_volume_space_report(rt.handle()),
            MegaQuotaLookup::Unavailable
        );
        assert_eq!(connects.load(Ordering::SeqCst), 0);

        // Wait past negative_ttl -> third call connects and recovers cleanly
        std::thread::sleep(Duration::from_millis(220));
        assert!(matches!(
            client.query_volume_space_report(rt.handle()),
            MegaQuotaLookup::Fresh(_)
        ));
        assert!(connects.load(Ordering::SeqCst) >= 2);

        server.abort();
    }

    #[test]
    fn mock_pipe_stale_while_revalidate_singleflight_and_invalidate() {
        let rt = build_test_rt();
        let pipe_name = unique_test_pipe_name("swr");
        let total = 50_000_000_000u64;
        let current_used = Arc::new(AtomicU64::new(10_000_000_000));
        let df_delay_ms = Arc::new(AtomicU64::new(0));
        let df_calls = Arc::new(AtomicUsize::new(0));

        let used_bg = Arc::clone(&current_used);
        let delay_bg = Arc::clone(&df_delay_ms);
        let calls_bg = Arc::clone(&df_calls);

        let server = spawn_mock_megacmd_pipe_server(rt.handle(), pipe_name.clone(), move |cmd| {
            match cmd.as_str() {
                "webdav" => MockPipeAction::RespondRaw(encode_mock_pipe_response(
                    &[SAMPLE_WEBDAV_OUT.as_bytes()],
                    &[],
                    0,
                    b"\0",
                )),
                "df" => {
                    calls_bg.fetch_add(1, Ordering::SeqCst);
                    let used = used_bg.load(Ordering::SeqCst);
                    let out = format!("USED STORAGE: {used} 20.00% of {total}\n");
                    let bytes = encode_mock_pipe_response(&[out.as_bytes()], &[], 0, b"\0");
                    let delay = delay_bg.load(Ordering::SeqCst);
                    if delay > 0 {
                        MockPipeAction::RespondRawAfterDelay {
                            delay: Duration::from_millis(delay),
                            bytes,
                        }
                    } else {
                        MockPipeAction::RespondRaw(bytes)
                    }
                }
                _ => MockPipeAction::RespondRaw(encode_mock_pipe_response(&[], &[], -51, b"\0")),
            }
        });

        let client = MegaCmdQuotaClient::with_test_config(
            pipe_name,
            "http://127.0.0.1:4443/AbCdEf12/Cloud%20Drive",
            Duration::from_millis(120),
            Duration::from_secs(5),
            Duration::from_secs(2),
            Duration::from_secs(2),
        );

        // Cold miss fetches V1 (free = 40 GB)
        match client.query_volume_space_report(rt.handle()) {
            MegaQuotaLookup::Fresh(rep) => {
                assert_eq!(rep.summary.total_bytes, total);
                assert_eq!(rep.summary.free_bytes, total - 10_000_000_000);
            }
            other => panic!("expected Fresh V1, got {other:?}"),
        }
        assert_eq!(df_calls.load(Ordering::SeqCst), 1);

        // Switch server to V2 (free = 25 GB) with a 150ms delay so concurrent callers overlap
        current_used.store(25_000_000_000, Ordering::SeqCst);
        df_delay_ms.store(150, Ordering::SeqCst);
        std::thread::sleep(Duration::from_millis(150));

        // 6 concurrent callers hit expired cache simultaneously -> ALL return StaleRefreshing(V1)
        // immediately while triggering EXACTLY 1 background refresh!
        let barrier = Arc::new(Barrier::new(6));
        let mut handles = Vec::new();
        for _ in 0..6 {
            let c = Arc::clone(&client);
            let h = rt.handle().clone();
            let b = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                b.wait();
                let start = Instant::now();
                let res = c.query_volume_space_report(&h);
                (res, start.elapsed())
            }));
        }

        for th in handles {
            let (res, elapsed) = th.join().unwrap();
            match res {
                MegaQuotaLookup::StaleRefreshing(rep) => {
                    assert_eq!(rep.summary.free_bytes, total - 10_000_000_000);
                }
                other => panic!("expected StaleRefreshing(V1), got {other:?}"),
            }
            assert!(
                elapsed < Duration::from_millis(120),
                "SWR caller should return immediately without waiting on 150ms df, took {elapsed:?}"
            );
        }

        // Wait for background SWR task to finish updating cache to V2
        let wait_deadline = Instant::now() + Duration::from_secs(2);
        let mut got_v2 = false;
        while Instant::now() < wait_deadline {
            if let MegaQuotaLookup::Fresh(rep) = client.query_volume_space_report(rt.handle()) {
                if rep.summary.free_bytes == total - 25_000_000_000 {
                    got_v2 = true;
                    break;
                }
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        assert!(got_v2, "background SWR refresh should publish V2");
        assert_eq!(
            df_calls.load(Ordering::SeqCst),
            2,
            "singleflight must trigger exactly 1 background refresh across 6 concurrent callers"
        );

        // Explicit invalidate() forces an immediate synchronous fetch of V3 (free = 20 GB)
        current_used.store(30_000_000_000, Ordering::SeqCst);
        df_delay_ms.store(0, Ordering::SeqCst);
        client.invalidate();

        match client.query_volume_space_report(rt.handle()) {
            MegaQuotaLookup::Fresh(rep) => {
                assert_eq!(rep.summary.free_bytes, total - 30_000_000_000);
            }
            other => panic!("expected immediate Fresh V3 after invalidate(), got {other:?}"),
        }
        assert_eq!(df_calls.load(Ordering::SeqCst), 3);

        server.abort();
    }
}
