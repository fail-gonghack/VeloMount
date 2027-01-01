// Copyright 2026 VeloMount Contributors
// SPDX-License-Identifier: Apache-2.0

//! High-performance, security-hardened SFTP storage backend built on `russh 0.67+` and
//! `russh-sftp 4.0` (`RawSftpSession`).
//!
//! Architecture highlights:
//! - **Dual-Plane TCP Session Separation**:
//!   - Dedicated **Metadata/Control TCP+SSH session** (`stat`, `list_dir`, `mkdir`, `remove`,
//!     `rename`, `statvfs`) never blocked by multi-megabyte data transfers.
//!   - Dedicated **Data Transfer TCP+SSH session pool** (`data_connections`, default 3, lazily
//!     opened on demand with automatic `MaxStartups` fallback) running independent TCP sockets,
//!     independent SSH AEAD loops, and 8 MiB SSH channel windows.
//! - **Persistent Open SFTP Handles & Write Pipelining**:
//!   - Per-lane LRU cache of open read handles (`SSH_FXP_READ` reuses open handles across chunks).
//!   - Persistent open write handles with contiguous write coalescing + sliding-window
//!     `raw.write_nowait` pipelining (zero per-write `OPEN`/`CLOSE`/`STAT`/`fsync` round-trips).
//! - **Raw `SSH_FXP_READ` Multi-Pipelining** (`pipeline.rs`):
//!   - Up to `read_pipeline_depth` concurrent in-flight `SSH_FXP_READ` packets strictly scoped to
//!     the requested byte range, with short-read gap recovery and adaptive server-cap learning.
//! - **Immediate Timeout Discard & Fast Transparent Reconnect**:
//!   - Independent fast metadata timeout and per-progress data stall timeout immediately evict and
//!     disconnect dead/half-open TCP sessions without blocking callers, then reconnect cleanly.
//! - **Hardened SSH Security**:
//!   - Mandatory host-key verification (`PinSha256` / `StrictKnownHosts` / `TrustOnFirstUse`) plus
//!     anti-split-MITM session host-key pinning across all Data TCP connections and reconnects.
//!   - Legacy RSA-SHA1 / DSA / unverified host certificates rejected; `zeroize` credential
//!     scrubbing; jailed remote paths & malicious filename filtering; strict SFTP packet caps.

mod pipeline;
pub mod security;

use std::borrow::Cow;
use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, UNIX_EPOCH};

use russh::client::{self, Handle};
use russh::keys::{
    decode_secret_key, load_secret_key, ssh_key, HashAlg, PrivateKeyWithHashAlg,
    PublicKeyOrCertificate,
};
use russh::{cipher, Names, Preferred};
use russh_sftp::client::rawsession::{Limits, PendingWrite};
use russh_sftp::client::{Config as SftpClientConfig, RawSftpSession};
use russh_sftp::extensions;
use russh_sftp::protocol::{FileAttributes, OpenFlags, SftpHandle, Status, StatusCode};
use tokio::net::TcpStream;
use tokio::runtime::Runtime;
use tokio::sync::{Mutex as AsyncMutex, Notify, Semaphore as AsyncSemaphore};

use winfsp_dl::now_filetime;

use self::pipeline::{pipelined_read_range, PipelineReadError};
use self::security::{
    check_remote_entry_name, normalize_base_root, normalize_sha256_pin, resolve_jailed_sftp_path,
    verify_host_key_material, EntryNameCheck, HostKeyPolicy, HostKeyVerdict, SecretString,
};
use crate::volume_space::{
    aggregate_statvfs_samples, is_mount_container_name, is_skippable_discovery_dir,
    same_filesystem, vfs_parent_dir, SpaceState, StatvfsSample, MAX_DEPTH1_DIRS,
    MAX_DEPTH2_PER_CONTAINER, MAX_DISCOVERY_PROBES, PRECHECK_HEADROOM_BYTES,
    PRECHECK_UNMATCHED_MIN_BYTES, SPACE_CACHE_TTL,
};
use crate::backend::{
    system_time_to_filetime, BackendError, BackendResult, BackendSpace, EntryKind, RemoteEntry,
    RemoteMetadata, StorageBackend, VolumeSpaceEntry, VolumeSpaceReport, WriteStrategy,
};

/// Strict security ceiling on received SFTP packet length (256 KiB).
const CLIENT_MAX_SFTP_PACKET: u32 = 262_144;
/// Default read/write packet size when the remote server does not advertise `limits@openssh.com`.
const DEFAULT_DATA_PKT_LEN: u32 = 65_536;
/// Framing overhead for `SSH_FXP_READ` response (`len(4) + type(1) + id(4) + data_len(4)`).
const READ_OVERHEAD_BYTES: u32 = 13;
/// Framing overhead for `SSH_FXP_WRITE` excluding handle (`len(4)+type(1)+id(4)+hlen(4)+off(8)+dlen(4)`).
const WRITE_OVERHEAD_BYTES: u32 = 25;
/// Maximum unacknowledged in-flight write bytes per open write handle (8 MiB, matching SSH window).
const MAX_INFLIGHT_WRITE_BYTES: usize = 8 * 1024 * 1024;
/// Reduced in-flight write byte cap (2 MiB) for low-spec remote hosts.
const LOW_SPEC_MAX_INFLIGHT_WRITE_BYTES: usize = 2 * 1024 * 1024;
/// SSH flow-control channel window for Data TCP sessions (8 MiB for high-BDP WAN pipelining).
const SSH_DATA_WINDOW_SIZE: u32 = 8 * 1024 * 1024;
/// Reduced SSH channel window (2 MiB) for low-spec remote hosts (routers / Raspberry Pi 3·4 / <=512 MB RAM).
const SSH_LOW_SPEC_DATA_WINDOW_SIZE: u32 = 2 * 1024 * 1024;
/// SSH flow-control channel window for the dedicated Metadata TCP session (1 MiB, lean memory).
const SSH_META_WINDOW_SIZE: u32 = 1024 * 1024;

/// Default high-throughput cipher preference: 256-bit hardware-accelerated AES-GCM first,
/// followed by AES-128-GCM, ChaCha20-Poly1305, and CTR fallbacks (zero legacy CBC/3DES/SHA-1).
const STANDARD_CIPHER_ORDER: &[cipher::Name] = &[
    cipher::AES_256_GCM,
    cipher::AES_128_GCM,
    cipher::CHACHA20_POLY1305,
    cipher::AES_256_CTR,
    cipher::AES_192_CTR,
    cipher::AES_128_CTR,
];

/// Low-spec remote host cipher preference (for CPUs without AES-NI / ARMv8 Crypto extensions,
/// such as Raspberry Pi 1~4, MIPS/ARMv7 routers, or older entry ARM NAS): pure ARX software
/// ChaCha20-Poly1305 first.
const LOW_SPEC_CIPHER_ORDER: &[cipher::Name] = &[
    cipher::CHACHA20_POLY1305,
    cipher::AES_128_GCM,
    cipher::AES_256_GCM,
    cipher::AES_128_CTR,
    cipher::AES_192_CTR,
    cipher::AES_256_CTR,
];
/// Internal `russh` channel message queue depth to absorb pipelined bursts without backpressure stalls.
const SSH_CHANNEL_BUFFER_SIZE: usize = 512;
/// How long an idle write handle waits before background flush pushes dirty tail bytes.
const WRITE_IDLE_FLUSH_AGE: Duration = Duration::from_secs(3);
/// How long an idle write handle stays open before being closed to conserve server FDs.
const WRITE_IDLE_CLOSE_AGE: Duration = Duration::from_secs(30);
/// How long an idle cached read handle stays open before being closed.
const READ_IDLE_CLOSE_AGE: Duration = Duration::from_secs(45);

/// SSH authentication credentials (passwords and passphrases use memory-zeroizing `SecretString`).
#[derive(Clone, Debug)]
pub enum SftpAuth {
    /// SSH password authentication.
    Password(SecretString),
    /// Private key file on disk (OpenSSH, PEM, PKCS#8, Ed25519, ECDSA, RSA-SHA2) with optional passphrase.
    PrivateKeyFile {
        key_path: PathBuf,
        passphrase: Option<SecretString>,
    },
    /// In-memory PEM / OpenSSH private key string with optional passphrase.
    PrivateKeyPem {
        pem: SecretString,
        passphrase: Option<SecretString>,
    },
}

/// Configuration for `SftpBackend`.
#[derive(Clone, Debug)]
pub struct SftpConfig {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub auth: SftpAuth,
    /// Mandatory host-key verification policy (PinSha256, StrictKnownHosts, or TrustOnFirstUse).
    pub host_key_policy: HostKeyPolicy,
    /// Jailed remote root directory (e.g. `"/"` or `"/home/deploy/data"`).
    pub remote_root: String,
    /// Max concurrent data I/O operations allowed in flight across the data pool (default: 4).
    pub pool_size: usize,
    /// Maximum independent TCP+SSH connections reserved for data transfers (default: 3, clamped 1..=8),
    /// kept completely separate from the dedicated Metadata TCP+SSH connection.
    pub data_connections: usize,
    /// Max concurrent in-flight raw `SSH_FXP_READ` packets per pipelined read (default: 32).
    pub read_pipeline_depth: usize,
    /// Max concurrent in-flight `SSH_FXP_WRITE` packets per open write handle (default: 32).
    pub write_pipeline_depth: usize,
    /// Max cached persistent read handles per Data TCP session (default: 16).
    pub max_open_read_handles: usize,
    /// Max cached persistent write handles across the backend (default: 16).
    pub max_open_write_handles: usize,
    /// TCP + SSH handshake + authentication timeout (default: 15s).
    pub connect_timeout: Duration,
    /// Upper-bound timeout for SFTP operations (default: 30s).
    pub operation_timeout: Duration,
    /// Fast timeout for Metadata TCP lane operations before immediate discard & reconnect (default: 10s).
    pub meta_timeout: Duration,
    /// Per-progress stall timeout for Data TCP lane pipelined packets before immediate discard (default: 12s).
    pub stall_timeout: Duration,
    /// SSH transport keepalive interval (default: 10s).
    pub keepalive_interval: Option<Duration>,
    /// Pre-warms 1 Data TCP+SSH session asynchronously in the background right after `connect()`
    /// so the very first file read/write starts with zero SSH handshake latency (default: true).
    pub prewarm_data_session: bool,
    /// Optimizes cipher & concurrency for low-spec remote servers lacking hardware AES acceleration
    /// or having tight RAM/CPU budgets (e.g. Raspberry Pi 1~4, OpenWrt routers, <=512 MB RAM SBCs):
    /// prefers `ChaCha20-Poly1305`, limits Data TCP sessions to `1` (no idle pre-warm), reduces
    /// SSH channel window to `2 MiB`, and caps pipeline depth to `16` (default: false).
    pub low_spec_server: bool,
}

impl SftpConfig {
    pub fn new(
        host: impl Into<String>,
        port: u16,
        username: impl Into<String>,
        auth: SftpAuth,
        host_key_policy: HostKeyPolicy,
    ) -> Self {
        Self {
            host: host.into(),
            port,
            username: username.into(),
            auth,
            host_key_policy,
            remote_root: String::from("/"),
            pool_size: 4,
            data_connections: 3,
            read_pipeline_depth: 64,
            write_pipeline_depth: 64,
            max_open_read_handles: 16,
            max_open_write_handles: 16,
            connect_timeout: Duration::from_secs(15),
            operation_timeout: Duration::from_secs(30),
            meta_timeout: Duration::from_secs(10),
            stall_timeout: Duration::from_secs(12),
            keepalive_interval: Some(Duration::from_secs(10)),
            prewarm_data_session: true,
            low_spec_server: false,
        }
    }

    pub fn with_remote_root(mut self, remote_root: impl Into<String>) -> Self {
        self.remote_root = remote_root.into();
        self
    }

    pub fn with_pool_size(mut self, pool_size: usize) -> Self {
        let clamped = pool_size.max(1);
        self.pool_size = clamped;
        self.data_connections = clamped.clamp(1, 8);
        self
    }

    pub fn with_data_connections(mut self, data_connections: usize) -> Self {
        self.data_connections = data_connections.clamp(1, 8);
        self
    }

    pub fn with_pipeline_depths(mut self, read_depth: usize, write_depth: usize) -> Self {
        self.read_pipeline_depth = read_depth.clamp(1, 128);
        self.write_pipeline_depth = write_depth.clamp(1, 128);
        self
    }

    pub fn with_prewarm_data_session(mut self, prewarm: bool) -> Self {
        self.prewarm_data_session = prewarm;
        self
    }

    pub fn with_low_spec_server(mut self, low_spec: bool) -> Self {
        self.low_spec_server = low_spec;
        self
    }

    #[inline]
    fn effective_data_connections(&self) -> usize {
        if self.low_spec_server {
            1
        } else {
            self.data_connections.clamp(1, 8)
        }
    }

    #[inline]
    fn effective_read_pipeline(&self) -> usize {
        if self.low_spec_server {
            self.read_pipeline_depth.clamp(1, 16)
        } else {
            self.read_pipeline_depth.clamp(1, 128)
        }
    }

    #[inline]
    fn effective_write_pipeline(&self) -> usize {
        if self.low_spec_server {
            self.write_pipeline_depth.clamp(1, 16)
        } else {
            self.write_pipeline_depth.clamp(1, 128)
        }
    }

    #[inline]
    fn effective_max_read_handles(&self) -> usize {
        if self.low_spec_server {
            self.max_open_read_handles.min(4)
        } else {
            self.max_open_read_handles
        }
    }

    #[inline]
    fn effective_max_write_handles(&self) -> usize {
        if self.low_spec_server {
            self.max_open_write_handles.clamp(1, 4)
        } else {
            self.max_open_write_handles.max(1)
        }
    }

    #[inline]
    fn effective_prewarm(&self) -> bool {
        self.prewarm_data_session && !self.low_spec_server
    }

    #[inline]
    fn effective_inflight_write_cap(&self) -> usize {
        if self.low_spec_server {
            LOW_SPEC_MAX_INFLIGHT_WRITE_BYTES
        } else {
            MAX_INFLIGHT_WRITE_BYTES
        }
    }

    #[inline]
    fn effective_meta_timeout(&self) -> Duration {
        self.meta_timeout
            .min(self.operation_timeout)
            .max(Duration::from_millis(150))
    }

    #[inline]
    fn effective_stall_timeout(&self) -> Duration {
        self.stall_timeout
            .min(self.operation_timeout)
            .max(Duration::from_millis(150))
    }
}

/// Hardened `russh::client::Handler` enforcing strict host-key verification, anti-split-MITM
/// fingerprint pinning across dual-plane sessions, and refusing unsolicited server channels.
struct HardenedClientHandler {
    host: String,
    port: u16,
    policy: HostKeyPolicy,
    pinned_session_fp: Option<String>,
    verified_fp_out: Arc<std::sync::Mutex<Option<String>>>,
    negotiated_cipher_out: Arc<std::sync::Mutex<Option<String>>>,
    rejection_reason: Arc<std::sync::Mutex<Option<String>>>,
}

fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

impl client::Handler for HardenedClientHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let pk = match server_public_key {
            PublicKeyOrCertificate::PublicKey { key: pk, hash_alg } => {
                // On RSA keys, `hash_alg == None` indicates legacy `ssh-rsa` (SHA-1); require SHA-256/512!
                if pk.algorithm().is_rsa() && hash_alg.is_none() {
                    *self
                        .rejection_reason
                        .lock()
                        .unwrap_or_else(|e| e.into_inner()) =
                        Some(String::from("legacy ssh-rsa (SHA-1) host-key signature rejected"));
                    return Ok(false);
                }
                pk
            }
            PublicKeyOrCertificate::Certificate { .. } => {
                *self
                    .rejection_reason
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()) = Some(String::from(
                    "unverified OpenSSH host certificate rejected (raw host public key required)",
                ));
                return Ok(false);
            }
        };

        let alg = pk.algorithm().as_str().to_string();
        let openssh_str = pk
            .to_openssh()
            .map_err(|_| russh::Error::InvalidConfig("invalid server public key encoding".into()))?;
        let key_b64 = openssh_str
            .split_whitespace()
            .nth(1)
            .unwrap_or("")
            .to_string();
        let sha256_fp = pk.fingerprint(HashAlg::Sha256).to_string();

        // Anti-split-MITM check: every Data TCP connection and reconnect MUST present the exact
        // same server host key verified at initial mount time.
        if let Some(ref pinned) = self.pinned_session_fp {
            let norm_actual = normalize_sha256_pin(&sha256_fp);
            let norm_pinned = normalize_sha256_pin(pinned);
            if !ct_eq_bytes(norm_actual.as_bytes(), norm_pinned.as_bytes()) {
                *self
                    .rejection_reason
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()) = Some(format!(
                    "split-session MITM blocked: server host key changed mid-mount (got SHA256:{norm_actual})"
                ));
                return Ok(false);
            }
        }

        match verify_host_key_material(
            &self.policy,
            &self.host,
            self.port,
            &alg,
            &key_b64,
            &sha256_fp,
        ) {
            HostKeyVerdict::Verified => {
                *self
                    .verified_fp_out
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()) = Some(sha256_fp);
                Ok(true)
            }
            HostKeyVerdict::Rejected { reason } => {
                *self
                    .rejection_reason
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()) = Some(reason);
                Ok(false)
            }
        }
    }

    async fn kex_done(
        &mut self,
        _shared_secret: Option<&[u8]>,
        names: &Names,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        *self
            .negotiated_cipher_out
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(names.server_cipher.as_ref().to_string());
        Ok(())
    }
}

#[derive(Clone, Copy, Debug)]
struct SessionCaps {
    max_packet_len: u32,
    max_read_len: u32,
    max_write_len: u32,
    max_open_handles: usize,
    posix_rename: bool,
    statvfs: bool,
}

struct CachedReadHandle {
    handle: SftpHandle,
    last_used: Instant,
    proven_large: bool,
}

/// One independent TCP + SSH + `RawSftpSession` lane (either the Metadata lane or a Data lane).
struct SftpLaneSession {
    /// `0` = dedicated Metadata lane; `1..=N` = independent Data Transfer lanes.
    lane_id: usize,
    generation: u64,
    ssh_handle: Arc<Handle<HardenedClientHandler>>,
    raw: Arc<RawSftpSession>,
    caps: SessionCaps,
    learned_read_len: AtomicU32,
    active_ops: AtomicUsize,
    dead: AtomicBool,
    read_handles: AsyncMutex<HashMap<String, CachedReadHandle>>,
    max_read_handles: usize,
}

impl SftpLaneSession {
    #[inline]
    fn is_healthy(&self) -> bool {
        !self.dead.load(Ordering::Acquire) && !self.ssh_handle.is_closed()
    }

    /// Immediately marks this session dead, closes its SFTP pipe to unblock any waiting futures,
    /// and dispatches a fire-and-forget SSH disconnect so callers never stall on half-open sockets.
    fn terminate(&self) {
        if self.dead.swap(true, Ordering::AcqRel) {
            return;
        }
        let _ = self.raw.close_session();
        let ssh = self.ssh_handle.clone();
        tokio::spawn(async move {
            let _ = tokio::time::timeout(
                Duration::from_secs(1),
                ssh.disconnect(
                    russh::Disconnect::ByApplication,
                    "velomount session recycled",
                    "en",
                ),
            )
            .await;
        });
    }

    async fn acquire_read_handle(
        &self,
        remote_path: &str,
        timeout: Duration,
    ) -> Result<(SftpHandle, bool, bool), PipelineReadError> {
        {
            let mut guard = self.read_handles.lock().await;
            if let Some(entry) = guard.get_mut(remote_path) {
                entry.last_used = Instant::now();
                return Ok((entry.handle.clone(), entry.proven_large, true));
            }
        }

        let open_res = tokio::time::timeout(
            timeout,
            self.raw
                .open(remote_path.to_string(), OpenFlags::READ, FileAttributes::empty()),
        )
        .await
        .map_err(|_| PipelineReadError::Transport(BackendError::Timeout))?;

        let handle = match open_res {
            Ok(pkt) => pkt.handle,
            Err(e) if is_reusable_error(&e) => {
                return Err(PipelineReadError::Reusable(map_sftp_err(e)));
            }
            Err(e) => return Err(PipelineReadError::Transport(map_sftp_err(e))),
        };

        let evicted = {
            let mut guard = self.read_handles.lock().await;
            let mut to_close = None;
            if self.max_read_handles > 0 && guard.len() >= self.max_read_handles {
                if let Some(oldest_key) = guard
                    .iter()
                    .min_by_key(|(_, v)| v.last_used)
                    .map(|(k, _)| k.clone())
                {
                    to_close = guard.remove(&oldest_key).map(|v| v.handle);
                }
            }
            if self.max_read_handles > 0 {
                guard.insert(
                    remote_path.to_string(),
                    CachedReadHandle {
                        handle: handle.clone(),
                        last_used: Instant::now(),
                        proven_large: false,
                    },
                );
            }
            to_close
        };

        if let Some(old_h) = evicted {
            let raw = self.raw.clone();
            tokio::spawn(async move {
                let _ = tokio::time::timeout(Duration::from_secs(2), raw.close(old_h)).await;
            });
        }

        Ok((handle, false, false))
    }

    async fn mark_read_handle_large(&self, remote_path: &str) {
        let mut guard = self.read_handles.lock().await;
        if let Some(entry) = guard.get_mut(remote_path) {
            entry.proven_large = true;
            entry.last_used = Instant::now();
        }
    }

    async fn evict_read_handles(&self, remote_path: &str, include_prefix: bool) {
        let prefix = if remote_path == "/" {
            String::from("/")
        } else {
            format!("{remote_path}/")
        };
        let to_close: Vec<SftpHandle> = {
            let mut guard = self.read_handles.lock().await;
            let keys: Vec<String> = guard
                .keys()
                .filter(|k| {
                    k.as_str() == remote_path
                        || (include_prefix && (remote_path == "/" || k.starts_with(&prefix)))
                })
                .cloned()
                .collect();
            keys.into_iter()
                .filter_map(|k| guard.remove(&k).map(|v| v.handle))
                .collect()
        };

        for h in to_close {
            let _ = tokio::time::timeout(Duration::from_secs(2), self.raw.close(h)).await;
        }
    }

    async fn reap_idle_read_handles(&self, max_age: Duration) {
        let now = Instant::now();
        let to_close: Vec<SftpHandle> = {
            let mut guard = self.read_handles.lock().await;
            let keys: Vec<String> = guard
                .iter()
                .filter(|(_, v)| now.duration_since(v.last_used) >= max_age)
                .map(|(k, _)| k.clone())
                .collect();
            keys.into_iter()
                .filter_map(|k| guard.remove(&k).map(|v| v.handle))
                .collect()
        };
        for h in to_close {
            let _ = tokio::time::timeout(Duration::from_secs(2), self.raw.close(h)).await;
        }
    }

    async fn close_all_read_handles(&self) {
        let handles: Vec<SftpHandle> = {
            let mut guard = self.read_handles.lock().await;
            guard.drain().map(|(_, v)| v.handle).collect()
        };
        for h in handles {
            let _ = tokio::time::timeout(Duration::from_secs(1), self.raw.close(h)).await;
        }
    }
}

/// RAII tracker decrementing `SftpLaneSession::active_ops` when an operation finishes.
struct LaneActivityGuard {
    lane: Arc<SftpLaneSession>,
}

impl LaneActivityGuard {
    fn new(lane: Arc<SftpLaneSession>) -> Self {
        lane.active_ops.fetch_add(1, Ordering::Relaxed);
        Self { lane }
    }
}

impl Drop for LaneActivityGuard {
    fn drop(&mut self) {
        self.lane.active_ops.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Persistent open SFTP write handle with contiguous coalescing buffer and sliding-window
/// pipelined `SSH_FXP_WRITE` acknowledgements.
struct ActiveWriteHandle {
    session: Arc<SftpLaneSession>,
    handle: SftpHandle,
    /// Coalescing buffer collecting contiguous small writes up to `max_write_pkt`.
    buf_offset: u64,
    buf: Vec<u8>,
    /// FIFO queue of in-flight `SSH_FXP_WRITE` ACKs `(offset, len, PendingWrite)`.
    pending_acks: VecDeque<(u64, usize, PendingWrite)>,
    /// Total unacknowledged payload bytes currently in `pending_acks`.
    inflight_bytes: usize,
    known_size: u64,
    creation_time: u64,
    last_write_time: u64,
    max_write_pkt: usize,
    max_inflight: usize,
    max_inflight_bytes: usize,
    last_used: Instant,
    sticky_error: Option<BackendError>,
}

impl ActiveWriteHandle {
    fn new(
        session: Arc<SftpLaneSession>,
        handle: SftpHandle,
        known_size: u64,
        creation_time: u64,
        last_write_time: u64,
        max_inflight: usize,
        max_inflight_bytes: usize,
    ) -> Self {
        let overhead = WRITE_OVERHEAD_BYTES.saturating_add(handle.as_bytes().len() as u32);
        let max_write_pkt = session
            .caps
            .max_write_len
            .min(session.caps.max_packet_len.saturating_sub(overhead))
            .max(4096) as usize;
        Self {
            session,
            handle,
            buf_offset: 0,
            buf: Vec::with_capacity(max_write_pkt),
            pending_acks: VecDeque::with_capacity(max_inflight.clamp(1, 128)),
            inflight_bytes: 0,
            known_size,
            creation_time,
            last_write_time,
            max_write_pkt,
            max_inflight: max_inflight.clamp(1, 128),
            max_inflight_bytes: max_inflight_bytes.max(max_write_pkt),
            last_used: Instant::now(),
            sticky_error: None,
        }
    }

    #[inline]
    fn has_unacked_data(&self) -> bool {
        !self.buf.is_empty() || !self.pending_acks.is_empty()
    }

    #[inline]
    fn synthesized_metadata(&self) -> RemoteMetadata {
        RemoteMetadata {
            kind: EntryKind::File,
            size: self.known_size,
            read_only: false,
            creation_time: self.creation_time,
            last_access_time: self.last_write_time,
            last_write_time: self.last_write_time,
            etag: None,
        }
    }

    async fn await_oldest_ack(
        &mut self,
        stall_timeout: Duration,
        transport: &DualPlaneTransport,
    ) -> BackendResult<()> {
        let Some((_off, len, pending)) = self.pending_acks.pop_front() else {
            return Ok(());
        };
        self.inflight_bytes = self.inflight_bytes.saturating_sub(len);
        match tokio::time::timeout(stall_timeout, pending).await {
            Ok(Ok(_status)) => Ok(()),
            Ok(Err(sftp_err)) => {
                if !is_reusable_error(&sftp_err) {
                    transport.discard_data_lane(&self.session).await;
                    self.pending_acks.clear();
                    self.inflight_bytes = 0;
                }
                let mapped = map_sftp_err(sftp_err);
                self.sticky_error = Some(mapped.clone());
                Err(mapped)
            }
            Err(_) => {
                transport.discard_data_lane(&self.session).await;
                self.pending_acks.clear();
                self.inflight_bytes = 0;
                self.sticky_error = Some(BackendError::Timeout);
                Err(BackendError::Timeout)
            }
        }
    }

    async fn drain_all_acks(
        &mut self,
        stall_timeout: Duration,
        transport: &DualPlaneTransport,
    ) -> BackendResult<()> {
        while !self.pending_acks.is_empty() {
            self.await_oldest_ack(stall_timeout, transport).await?;
        }
        Ok(())
    }

    async fn enqueue_wire_packet(
        &mut self,
        offset: u64,
        slice: &[u8],
        stall_timeout: Duration,
        transport: &DualPlaneTransport,
    ) -> BackendResult<()> {
        if slice.is_empty() {
            return Ok(());
        }
        while !self.pending_acks.is_empty()
            && (self.pending_acks.len() >= self.max_inflight
                || self.inflight_bytes.saturating_add(slice.len()) > self.max_inflight_bytes)
        {
            self.await_oldest_ack(stall_timeout, transport).await?;
        }
        match self.session.raw.write_nowait(&self.handle, offset, slice) {
            Ok(pending) => {
                self.inflight_bytes = self.inflight_bytes.saturating_add(slice.len());
                self.pending_acks.push_back((offset, slice.len(), pending));
                Ok(())
            }
            Err(sftp_err) => {
                if !is_reusable_error(&sftp_err) {
                    transport.discard_data_lane(&self.session).await;
                    self.pending_acks.clear();
                    self.inflight_bytes = 0;
                }
                let mapped = map_sftp_err(sftp_err);
                self.sticky_error = Some(mapped.clone());
                Err(mapped)
            }
        }
    }

    async fn flush_coalesced_buf(
        &mut self,
        stall_timeout: Duration,
        transport: &DualPlaneTransport,
    ) -> BackendResult<()> {
        if self.buf.is_empty() {
            return Ok(());
        }
        let mut raw_buf = std::mem::take(&mut self.buf);
        let mut cur_off = self.buf_offset;
        let mut res = Ok(());
        for chunk in raw_buf.chunks(self.max_write_pkt) {
            if let Err(e) = self
                .enqueue_wire_packet(cur_off, chunk, stall_timeout, transport)
                .await
            {
                res = Err(e);
                break;
            }
            cur_off = cur_off.saturating_add(chunk.len() as u64);
        }
        self.buf_offset = cur_off;
        raw_buf.clear();
        self.buf = raw_buf; // Retain allocated buffer capacity across packets (0 reallocs)
        res
    }

    async fn flush_and_ack(
        &mut self,
        stall_timeout: Duration,
        transport: &DualPlaneTransport,
    ) -> BackendResult<RemoteMetadata> {
        if let Some(ref err) = self.sticky_error {
            return Err(err.clone());
        }
        self.flush_coalesced_buf(stall_timeout, transport).await?;
        self.drain_all_acks(stall_timeout, transport).await?;
        self.last_used = Instant::now();
        Ok(self.synthesized_metadata())
    }

    async fn write_bytes(
        &mut self,
        offset: u64,
        data: &[u8],
        stall_timeout: Duration,
        transport: &DualPlaneTransport,
    ) -> BackendResult<RemoteMetadata> {
        if let Some(ref err) = self.sticky_error {
            return Err(err.clone());
        }
        if data.is_empty() {
            self.last_used = Instant::now();
            return Ok(self.synthesized_metadata());
        }

        let data_end = offset
            .checked_add(data.len() as u64)
            .ok_or(BackendError::DiskFull)?;

        // Enforce strict POSIX write ordering when seeking non-contiguously or overwriting
        // an offset range that still has an unacknowledged in-flight packet.
        let is_contiguous = self.buf.is_empty()
            || offset == self.buf_offset.saturating_add(self.buf.len() as u64);
        let overlaps_inflight = self.pending_acks.iter().any(|&(p_off, p_len, _)| {
            offset < p_off.saturating_add(p_len as u64) && data_end > p_off
        });

        if !is_contiguous || overlaps_inflight {
            self.flush_coalesced_buf(stall_timeout, transport).await?;
            self.drain_all_acks(stall_timeout, transport).await?;
        }

        // Fast zero-copy path when coalescing buffer is empty and caller gave >= 1 full packet.
        if self.buf.is_empty() && data.len() >= self.max_write_pkt {
            let mut cur_off = offset;
            let mut rem = data;
            while rem.len() >= self.max_write_pkt {
                let (head, tail) = rem.split_at(self.max_write_pkt);
                self.enqueue_wire_packet(cur_off, head, stall_timeout, transport)
                    .await?;
                cur_off = cur_off.saturating_add(head.len() as u64);
                rem = tail;
            }
            if !rem.is_empty() {
                self.buf_offset = cur_off;
                self.buf.extend_from_slice(rem);
            }
        } else {
            if self.buf.is_empty() {
                self.buf_offset = offset;
            }
            let mut rem = data;
            while !rem.is_empty() {
                let space = self.max_write_pkt.saturating_sub(self.buf.len());
                if space == 0 {
                    let mut pkt = std::mem::take(&mut self.buf);
                    let pkt_off = self.buf_offset;
                    self.buf_offset = self.buf_offset.saturating_add(pkt.len() as u64);
                    let send_res = self
                        .enqueue_wire_packet(pkt_off, &pkt, stall_timeout, transport)
                        .await;
                    pkt.clear();
                    self.buf = pkt;
                    send_res?;
                    continue;
                }
                let take = rem.len().min(space);
                self.buf.extend_from_slice(&rem[..take]);
                rem = &rem[take..];

                if self.buf.len() >= self.max_write_pkt {
                    let mut pkt = std::mem::take(&mut self.buf);
                    let pkt_off = self.buf_offset;
                    self.buf_offset = self.buf_offset.saturating_add(pkt.len() as u64);
                    let send_res = self
                        .enqueue_wire_packet(pkt_off, &pkt, stall_timeout, transport)
                        .await;
                    pkt.clear();
                    self.buf = pkt;
                    send_res?;
                }
            }
        }

        self.known_size = self.known_size.max(data_end);
        self.last_write_time = now_filetime();
        self.last_used = Instant::now();
        Ok(self.synthesized_metadata())
    }

    async fn close_clean(
        mut self,
        stall_timeout: Duration,
        transport: &DualPlaneTransport,
    ) -> BackendResult<()> {
        let flush_res = self.flush_and_ack(stall_timeout, transport).await;
        if self.session.is_healthy() {
            let close_timeout = stall_timeout.min(Duration::from_secs(5));
            let close_res = tokio::time::timeout(
                close_timeout,
                self.session.raw.close(self.handle.clone()),
            )
            .await;
            match close_res {
                Ok(Ok(_)) => {}
                Ok(Err(e)) if !is_reusable_error(&e) => {
                    transport.discard_data_lane(&self.session).await;
                }
                Err(_) => {
                    transport.discard_data_lane(&self.session).await;
                }
                Ok(Err(_)) => {}
            }
        }
        flush_res.map(|_| ())
    }
}

/// Dual-plane SSH/SFTP connection coordinator separating Metadata and Data TCP transports.
struct DualPlaneTransport {
    config: SftpConfig,
    /// Pre-parsed private key (decoded once on `connect()`), avoiding slow disk reads & KDF on
    /// every Data TCP session or reconnect. `ssh_key::PrivateKey` zeroizes on drop.
    cached_key: Option<Arc<ssh_key::PrivateKey>>,
    /// Exact SHA-256 server fingerprint verified during initial `connect()`, pinned across all
    /// Data TCP connections and reconnects to block split-session MITM attacks.
    pinned_server_fp: std::sync::Mutex<Option<String>>,
    /// Symmetric AEAD/CTR cipher negotiated on the most recent SSH handshake.
    negotiated_cipher: std::sync::Mutex<Option<String>>,

    next_gen: AtomicU64,
    reconnects: AtomicUsize,
    tcp_connects: AtomicUsize,

    /// Plane 1: Dedicated Metadata/Control TCP+SSH session (`lane_id = 0`).
    meta_slot: AsyncMutex<Option<Arc<SftpLaneSession>>>,
    /// Plane 2: Pool of independent Data Transfer TCP+SSH sessions (`lane_id = 1..=N`).
    data_slots: Vec<AsyncMutex<Option<Arc<SftpLaneSession>>>>,
    data_rr: AtomicUsize,
    data_semaphore: AsyncSemaphore,
    /// `true` while background pre-warm is dialing `data_slots[0]` and no foreground I/O caller
    /// has claimed that in-flight handshake yet.
    prewarm_unclaimed: AtomicBool,

    /// Persistent open write handles keyed by jailed remote path.
    write_handles: AsyncMutex<HashMap<String, Arc<AsyncMutex<Option<ActiveWriteHandle>>>>>,
    /// Fast-path atomic count of entries in `write_handles` so reads/stats skip map locking when 0.
    write_handle_count: AtomicUsize,

    /// Cached `statvfs@openssh.com` multi-volume discovery & per-directory space state.
    space_state: std::sync::Mutex<SpaceState>,
}

impl DualPlaneTransport {
    fn predecode_key(auth: &SftpAuth) -> BackendResult<Option<Arc<ssh_key::PrivateKey>>> {
        let key = match auth {
            SftpAuth::Password(_) => return Ok(None),
            SftpAuth::PrivateKeyFile {
                key_path,
                passphrase,
            } => load_secret_key(key_path, passphrase.as_ref().map(SecretString::expose))
                .map_err(|e| BackendError::Io(format!("failed loading SSH key: {e}")))?,
            SftpAuth::PrivateKeyPem { pem, passphrase } => {
                decode_secret_key(pem.expose(), passphrase.as_ref().map(SecretString::expose))
                    .map_err(|e| BackendError::Io(format!("failed decoding SSH key PEM: {e}")))?
            }
        };
        if key.algorithm().is_dsa() {
            return Err(BackendError::PermissionDenied);
        }
        Ok(Some(Arc::new(key)))
    }

    async fn dial_lane_session(&self, lane_id: usize) -> BackendResult<Arc<SftpLaneSession>> {
        let is_meta = lane_id == 0;
        let low_spec = self.config.low_spec_server;
        let mut ssh_cfg = client::Config::default();
        ssh_cfg.preferred = Preferred {
            cipher: Cow::Borrowed(if low_spec {
                LOW_SPEC_CIPHER_ORDER
            } else {
                STANDARD_CIPHER_ORDER
            }),
            ..Preferred::DEFAULT
        };
        ssh_cfg.inactivity_timeout = Some(Duration::from_secs(120));
        ssh_cfg.keepalive_interval = self.config.keepalive_interval;
        ssh_cfg.keepalive_max = 2;
        ssh_cfg.window_size = if is_meta {
            SSH_META_WINDOW_SIZE
        } else if low_spec {
            SSH_LOW_SPEC_DATA_WINDOW_SIZE
        } else {
            SSH_DATA_WINDOW_SIZE
        };
        ssh_cfg.maximum_packet_size = 64 * 1024;
        ssh_cfg.channel_buffer_size = if low_spec { 128 } else { SSH_CHANNEL_BUFFER_SIZE };
        ssh_cfg.nodelay = true;
        ssh_cfg.anonymous = false;
        let ssh_cfg = Arc::new(ssh_cfg);

        let pinned_session_fp = self
            .pinned_server_fp
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let verified_fp_out = Arc::new(std::sync::Mutex::new(None));
        let negotiated_cipher_out = Arc::new(std::sync::Mutex::new(None));
        let rejection_reason = Arc::new(std::sync::Mutex::new(None));
        let handler = HardenedClientHandler {
            host: self.config.host.clone(),
            port: self.config.port,
            policy: self.config.host_key_policy.clone(),
            pinned_session_fp,
            verified_fp_out: verified_fp_out.clone(),
            negotiated_cipher_out: negotiated_cipher_out.clone(),
            rejection_reason: rejection_reason.clone(),
        };

        let addr = (self.config.host.as_str(), self.config.port);
        let tcp = tokio::time::timeout(self.config.connect_timeout, TcpStream::connect(addr))
            .await
            .map_err(|_| BackendError::Timeout)?
            .map_err(|e| BackendError::Io(format!("TCP connect failed: {e}")))?;
        let _ = tcp.set_nodelay(true);
        self.tcp_connects.fetch_add(1, Ordering::Relaxed);

        let mut session = tokio::time::timeout(
            self.config.connect_timeout,
            client::connect_stream(ssh_cfg, tcp, handler),
        )
        .await
        .map_err(|_| BackendError::Timeout)?
        .map_err(|e| {
            if let Some(reason) = rejection_reason
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .take()
            {
                eprintln!("[velomount-sftp] SSH host key rejected: {reason}");
                return BackendError::PermissionDenied;
            }
            BackendError::Io(format!("SSH handshake failed: {e}"))
        })?;

        // Record the initial verified host key fingerprint so all subsequent Data TCP sessions
        // and reconnects pin this exact server key (defending against split-session MITM).
        if let Some(fp) = verified_fp_out
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take()
        {
            let mut pin_guard = self
                .pinned_server_fp
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            if pin_guard.is_none() {
                *pin_guard = Some(fp);
            }
        }
        if let Some(ciph) = negotiated_cipher_out
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take()
        {
            *self
                .negotiated_cipher
                .lock()
                .unwrap_or_else(|p| p.into_inner()) = Some(ciph);
        }

        let auth_res = tokio::time::timeout(self.config.connect_timeout, async {
            match (&self.config.auth, &self.cached_key) {
                (SftpAuth::Password(pw), _) => session
                    .authenticate_password(&self.config.username, pw.expose())
                    .await
                    .map_err(|e| BackendError::Io(format!("SSH password auth error: {e}"))),
                (_, Some(key_arc)) => {
                    Self::auth_with_private_key(&mut session, &self.config.username, key_arc.clone())
                        .await
                }
                _ => Err(BackendError::PermissionDenied),
            }
        })
        .await
        .map_err(|_| BackendError::Timeout)??;

        if !auth_res.success() {
            return Err(BackendError::PermissionDenied);
        }

        let ssh_handle = Arc::new(session);

        // Open SFTP subsystem channel directly on `RawSftpSession`
        let channel = tokio::time::timeout(
            self.config.connect_timeout,
            ssh_handle.channel_open_session(),
        )
        .await
        .map_err(|_| BackendError::Timeout)?
        .map_err(|e| BackendError::Io(format!("failed opening SSH session channel: {e}")))?;

        tokio::time::timeout(
            self.config.connect_timeout,
            channel.request_subsystem(true, "sftp"),
        )
        .await
        .map_err(|_| BackendError::Timeout)?
        .map_err(|e| BackendError::Io(format!("failed starting sftp subsystem: {e}")))?;

        let req_timeout = if is_meta {
            self.config.effective_meta_timeout()
        } else {
            self.config.effective_stall_timeout()
        };
        let sftp_cfg = SftpClientConfig {
            max_packet_len: CLIENT_MAX_SFTP_PACKET,
            max_concurrent_reads: self.config.effective_read_pipeline(),
            max_concurrent_writes: self.config.effective_write_pipeline(),
            max_write_packet_len: DEFAULT_DATA_PKT_LEN,
            request_timeout_secs: req_timeout.as_secs().max(2),
        };

        let mut raw = RawSftpSession::new_with_config(channel.into_stream(), sftp_cfg);
        let version = tokio::time::timeout(self.config.connect_timeout, raw.init())
            .await
            .map_err(|_| BackendError::Timeout)?
            .map_err(map_sftp_err)?;

        let has_ext = |name: &str, ver: &str| {
            version
                .extensions
                .get(name)
                .is_some_and(|v| v == ver)
        };

        let mut caps = SessionCaps {
            max_packet_len: CLIENT_MAX_SFTP_PACKET,
            max_read_len: DEFAULT_DATA_PKT_LEN,
            max_write_len: DEFAULT_DATA_PKT_LEN,
            max_open_handles: 64,
            posix_rename: has_ext(extensions::POSIX_RENAME, "1"),
            statvfs: has_ext(extensions::STATVFS, "2"),
        };

        if has_ext(extensions::LIMITS, "1") {
            if let Ok(Ok(lim_ext)) =
                tokio::time::timeout(self.config.connect_timeout, raw.limits()).await
            {
                let limits = Limits::from(lim_ext);
                raw.set_limits(limits);
                if let Some(plen) = limits.packet_len {
                    caps.max_packet_len =
                        (plen.min(u64::from(CLIENT_MAX_SFTP_PACKET)) as u32).max(4096);
                }
                let max_read_bound = caps.max_packet_len.saturating_sub(READ_OVERHEAD_BYTES);
                if let Some(rlen) = limits.read_len {
                    caps.max_read_len = (rlen.min(u64::from(max_read_bound)) as u32).max(4096);
                } else {
                    caps.max_read_len = max_read_bound.min(DEFAULT_DATA_PKT_LEN);
                }
                let max_write_bound = caps.max_packet_len.saturating_sub(WRITE_OVERHEAD_BYTES + 64);
                if let Some(wlen) = limits.write_len {
                    caps.max_write_len = (wlen.min(u64::from(max_write_bound)) as u32).max(4096);
                } else {
                    caps.max_write_len = max_write_bound.min(DEFAULT_DATA_PKT_LEN);
                }
                if let Some(oh) = limits.open_handles {
                    caps.max_open_handles = (oh as usize).clamp(4, 512);
                }
            }
        }

        let max_read_handles = if is_meta {
            0
        } else {
            self.config
                .effective_max_read_handles()
                .min((caps.max_open_handles / 4).max(2))
        };

        let gen_id = self.next_gen.fetch_add(1, Ordering::AcqRel) + 1;
        Ok(Arc::new(SftpLaneSession {
            lane_id,
            generation: gen_id,
            ssh_handle,
            raw: Arc::new(raw),
            caps,
            learned_read_len: AtomicU32::new(0),
            active_ops: AtomicUsize::new(0),
            dead: AtomicBool::new(false),
            read_handles: AsyncMutex::new(HashMap::new()),
            max_read_handles,
        }))
    }

    async fn auth_with_private_key(
        session: &mut Handle<HardenedClientHandler>,
        username: &str,
        key: Arc<ssh_key::PrivateKey>,
    ) -> BackendResult<client::AuthResult> {
        if key.algorithm().is_dsa() {
            return Err(BackendError::PermissionDenied);
        }
        let rsa_hash = if key.algorithm().is_rsa() {
            let negotiated = session
                .best_supported_rsa_hash()
                .await
                .map_err(|e| BackendError::Io(format!("RSA hash negotiation failed: {e}")))?
                .flatten();
            // Refuse downgrade to SHA-1 (`None` when server only offers legacy ssh-rsa SHA-1!)
            Some(negotiated.unwrap_or(HashAlg::Sha512))
        } else {
            None
        };

        session
            .authenticate_publickey(username, PrivateKeyWithHashAlg::new(key, rsa_hash))
            .await
            .map_err(|e| BackendError::Io(format!("SSH public-key auth error: {e}")))
    }

    /// Acquires the dedicated Metadata TCP+SSH session (`lane_id = 0`), transparently connecting
    /// or reconnecting if none is active or the previous session died.
    async fn acquire_meta_lane(&self) -> BackendResult<Arc<SftpLaneSession>> {
        let mut guard = self.meta_slot.lock().await;
        if let Some(ref lane) = *guard {
            if lane.is_healthy() {
                return Ok(lane.clone());
            }
            lane.terminate();
            *guard = None;
            self.reconnects.fetch_add(1, Ordering::Relaxed);
        }

        let fresh = self.dial_lane_session(0).await?;
        *guard = Some(fresh.clone());
        Ok(fresh)
    }

    /// Immediately discards the Metadata TCP+SSH session if it matches `failed_lane`'s generation.
    async fn discard_meta_lane(&self, failed_lane: &Arc<SftpLaneSession>) {
        failed_lane.terminate();
        let mut guard = self.meta_slot.lock().await;
        let matches = guard
            .as_ref()
            .is_some_and(|cur| cur.generation == failed_lane.generation);
        if matches {
            *guard = None;
            self.reconnects.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Selects or lazily opens a healthy independent Data Transfer TCP+SSH session (`lane_id = 1..=N`).
    ///
    /// Load-balancing policy:
    /// 1. Prefer an idle healthy Data lane (`active_ops == 0`) with zero dial overhead.
    /// 2. If all existing Data lanes are busy and an empty slot exists, lazily open a new
    ///    independent Data TCP connection (falling back to the least-loaded healthy Data lane
    ///    if the server rejects extra connections due to `MaxStartups`/`MaxSessions`).
    /// 3. If all slots are populated, pick the healthy lane with the fewest `active_ops`.
    async fn acquire_data_lane(&self) -> BackendResult<Arc<SftpLaneSession>> {
        let n = self.data_slots.len();
        let start = self.data_rr.fetch_add(1, Ordering::Relaxed) % n;

        let mut best_healthy: Option<(usize, Arc<SftpLaneSession>)> = None;
        let mut first_empty_idx: Option<usize> = None;

        for offset in 0..n {
            let idx = (start + offset) % n;
            if let Ok(mut guard) = self.data_slots[idx].try_lock() {
                match guard.as_ref() {
                    Some(lane) if lane.is_healthy() => {
                        let load = lane.active_ops.load(Ordering::Relaxed);
                        if load == 0 {
                            return Ok(lane.clone());
                        }
                        if best_healthy
                            .as_ref()
                            .is_none_or(|(best_load, _)| load < *best_load)
                        {
                            best_healthy = Some((load, lane.clone()));
                        }
                    }
                    Some(dead_lane) => {
                        dead_lane.terminate();
                        *guard = None;
                        self.reconnects.fetch_add(1, Ordering::Relaxed);
                        if first_empty_idx.is_none() {
                            first_empty_idx = Some(idx);
                        }
                    }
                    None => {
                        if first_empty_idx.is_none() {
                            first_empty_idx = Some(idx);
                        }
                    }
                }
            }
        }

        // If background pre-warm is currently mid-handshake on `data_slots[0]` and hasn't been
        // claimed by any foreground caller yet, let the first foreground caller join `data_slots[0]`
        // instead of dialing a duplicate connection, while subsequent concurrent callers still
        // scale out across `data_slots[1..]` in parallel.
        if best_healthy.is_none() && self.prewarm_unclaimed.swap(false, Ordering::AcqRel) {
            let guard = self.data_slots[0].lock().await;
            if let Some(ref lane) = *guard {
                if lane.is_healthy() {
                    return Ok(lane.clone());
                }
            }
        }

        // If all active lanes are busy (or none exist yet) and we have an empty slot, dial lazily.
        if let Some(slot_idx) = first_empty_idx {
            let mut guard = self.data_slots[slot_idx].lock().await;
            if let Some(ref lane) = *guard {
                if lane.is_healthy() {
                    return Ok(lane.clone());
                }
                lane.terminate();
                *guard = None;
                self.reconnects.fetch_add(1, Ordering::Relaxed);
            }
            match self.dial_lane_session(slot_idx + 1).await {
                Ok(fresh) => {
                    *guard = Some(fresh.clone());
                    return Ok(fresh);
                }
                Err(dial_err) => {
                    // Graceful `MaxStartups` fallback: if another healthy Data lane exists, share it!
                    if let Some((_, fallback)) = best_healthy {
                        return Ok(fallback);
                    }
                    return Err(dial_err);
                }
            }
        }

        if let Some((_, best)) = best_healthy {
            return Ok(best);
        }

        // All slots were concurrently locked during dialing: await slot `start`.
        let mut guard = self.data_slots[start].lock().await;
        if let Some(ref lane) = *guard {
            if lane.is_healthy() {
                return Ok(lane.clone());
            }
            lane.terminate();
            *guard = None;
            self.reconnects.fetch_add(1, Ordering::Relaxed);
        }
        let fresh = self.dial_lane_session(start + 1).await?;
        *guard = Some(fresh.clone());
        Ok(fresh)
    }

    /// Immediately evicts and terminates ONLY `failed_lane` without touching the Metadata lane
    /// or other healthy Data TCP sessions.
    async fn discard_data_lane(&self, failed_lane: &Arc<SftpLaneSession>) {
        failed_lane.terminate();
        if failed_lane.lane_id == 0 {
            self.discard_meta_lane(failed_lane).await;
            return;
        }
        let idx = failed_lane.lane_id - 1;
        if idx < self.data_slots.len() {
            let mut guard = self.data_slots[idx].lock().await;
            let matches = guard
                .as_ref()
                .is_some_and(|cur| cur.generation == failed_lane.generation);
            if matches {
                *guard = None;
                self.reconnects.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Evicts cached open read handles across all live Data lanes for `remote_path` (or subtree).
    async fn evict_all_read_handles(&self, remote_path: &str, include_prefix: bool) {
        let mut lanes = Vec::with_capacity(self.data_slots.len());
        for slot in &self.data_slots {
            if let Ok(guard) = slot.try_lock() {
                if let Some(ref lane) = *guard {
                    if lane.is_healthy() {
                        lanes.push(lane.clone());
                    }
                }
            } else {
                let guard = slot.lock().await;
                if let Some(ref lane) = *guard {
                    if lane.is_healthy() {
                        lanes.push(lane.clone());
                    }
                }
            }
        }
        for lane in lanes {
            lane.evict_read_handles(remote_path, include_prefix).await;
        }
    }

    async fn get_write_entry_lock(
        &self,
        remote_path: &str,
        create_if_missing: bool,
    ) -> Option<Arc<AsyncMutex<Option<ActiveWriteHandle>>>> {
        if !create_if_missing && self.write_handle_count.load(Ordering::Acquire) == 0 {
            return None;
        }
        let mut map = self.write_handles.lock().await;
        if let Some(existing) = map.get(remote_path) {
            return Some(existing.clone());
        }
        if !create_if_missing {
            return None;
        }

        // Enforce strict upper bound on concurrent open write handles by evicting an LRU entry.
        let max_wh = self.config.effective_max_write_handles();
        if map.len() >= max_wh {
            #[allow(clippy::type_complexity)]
            let mut oldest: Option<(String, Instant, Arc<AsyncMutex<Option<ActiveWriteHandle>>>)> =
                None;
            for (k, lock) in map.iter() {
                if let Ok(guard) = lock.try_lock() {
                    let ts = guard.as_ref().map_or_else(Instant::now, |h| h.last_used);
                    if oldest.as_ref().is_none_or(|(_, old_ts, _)| ts < *old_ts) {
                        oldest = Some((k.clone(), ts, lock.clone()));
                    }
                }
            }
            if let Some((evict_key, _, evict_lock)) = oldest {
                // Keep `evict_lock` registered in `write_handles` until `close_clean` commits
                // all buffered/in-flight writes to the server so concurrent readers serialize
                // on `evict_lock` instead of reading uncommitted remote bytes!
                drop(map);
                let mut h_guard = evict_lock.lock().await;
                if let Some(active) = h_guard.take() {
                    let _ = active
                        .close_clean(self.config.effective_stall_timeout(), self)
                        .await;
                }
                drop(h_guard);
                map = self.write_handles.lock().await;
                let still_empty = map.get(&evict_key).is_some_and(|cur| {
                    Arc::ptr_eq(cur, &evict_lock)
                        && cur.try_lock().is_ok_and(|g| g.is_none())
                });
                if still_empty {
                    map.remove(&evict_key);
                    self.write_handle_count.store(map.len(), Ordering::Release);
                }
                if let Some(existing) = map.get(remote_path) {
                    return Some(existing.clone());
                }
            }
        }

        let entry = Arc::new(AsyncMutex::new(None));
        map.insert(remote_path.to_string(), entry.clone());
        self.write_handle_count.store(map.len(), Ordering::Release);
        Some(entry)
    }

    /// Flushes buffered & in-flight pipelined writes for `remote_path` (keeping the handle open).
    async fn flush_write_handle(&self, remote_path: &str) -> BackendResult<Option<RemoteMetadata>> {
        let Some(entry_lock) = self.get_write_entry_lock(remote_path, false).await else {
            return Ok(None);
        };
        let mut guard = entry_lock.lock().await;
        let Some(active) = guard.as_mut() else {
            return Ok(None);
        };
        let stall = self.config.effective_stall_timeout();
        match active.flush_and_ack(stall, self).await {
            Ok(md) => Ok(Some(md)),
            Err(e) => {
                // Drop broken handle so a future open/write starts clean.
                if let Some(broken) = guard.take() {
                    if !broken.session.is_healthy() {
                        self.discard_data_lane(&broken.session).await;
                    }
                }
                Err(e)
            }
        }
    }

    /// Flushes, awaits ACKs, and closes any retained open write handle(s) for `remote_path`
    /// (and optionally all descendants when `include_prefix` is true).
    async fn close_write_handles(
        &self,
        remote_path: &str,
        include_prefix: bool,
    ) -> BackendResult<()> {
        let prefix = if remote_path == "/" {
            String::from("/")
        } else {
            format!("{remote_path}/")
        };
        // Keep matching entry locks registered in `write_handles` while `close_clean` flushes
        // buffered & pipelined bytes so concurrent `read_at` / `stat` / `write_at` callers
        // serialize on the per-path mutex instead of observing uncommitted remote bytes!
        let targets: Vec<(String, Arc<AsyncMutex<Option<ActiveWriteHandle>>>)> = {
            if self.write_handle_count.load(Ordering::Acquire) == 0 {
                return Ok(());
            }
            let map = self.write_handles.lock().await;
            map.iter()
                .filter(|(k, _)| {
                    k.as_str() == remote_path
                        || (include_prefix && (remote_path == "/" || k.starts_with(&prefix)))
                })
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect()
        };

        let mut first_err: Option<BackendError> = None;
        let stall = self.config.effective_stall_timeout();
        for (_, lock) in &targets {
            let mut guard = lock.lock().await;
            if let Some(active) = guard.take() {
                if let Err(e) = active.close_clean(stall, self).await {
                    if first_err.is_none() {
                        first_err = Some(e);
                    }
                }
            }
        }

        if !targets.is_empty() {
            let mut map = self.write_handles.lock().await;
            for (k, lock) in targets {
                let still_empty = map.get(&k).is_some_and(|cur| {
                    Arc::ptr_eq(cur, &lock) && cur.try_lock().is_ok_and(|g| g.is_none())
                });
                if still_empty {
                    map.remove(&k);
                }
            }
            self.write_handle_count.store(map.len(), Ordering::Release);
        }
        match first_err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    /// Periodic maintenance: flushes idle dirty write handles and reaps long-idle handles.
    async fn reap_idle_handles(&self) {
        // 1. Reap idle cached read handles on every live Data lane.
        let mut lanes = Vec::new();
        for slot in &self.data_slots {
            if let Ok(guard) = slot.try_lock() {
                if let Some(ref lane) = *guard {
                    if lane.is_healthy() {
                        lanes.push(lane.clone());
                    }
                }
            }
        }
        for lane in lanes {
            lane.reap_idle_read_handles(READ_IDLE_CLOSE_AGE).await;
        }

        // 2. Flush or close idle write handles.
        let snapshot: Vec<(String, Arc<AsyncMutex<Option<ActiveWriteHandle>>>)> = {
            let map = self.write_handles.lock().await;
            map.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
        };
        let now = Instant::now();
        let stall = self.config.effective_stall_timeout();
        let mut to_prune = Vec::new();

        for (path, lock) in snapshot {
            let Ok(mut guard) = lock.try_lock() else {
                continue;
            };
            let Some(active) = guard.as_mut() else {
                to_prune.push(path);
                continue;
            };
            let idle = now.duration_since(active.last_used);
            if !active.session.is_healthy() && !active.has_unacked_data() {
                guard.take();
                to_prune.push(path);
            } else if idle >= WRITE_IDLE_CLOSE_AGE {
                if let Some(old) = guard.take() {
                    let _ = old.close_clean(stall, self).await;
                }
                to_prune.push(path);
            } else if idle >= WRITE_IDLE_FLUSH_AGE && active.has_unacked_data() {
                let _ = active.flush_and_ack(stall, self).await;
            }
        }

        if !to_prune.is_empty() {
            let mut map = self.write_handles.lock().await;
            for k in to_prune {
                let is_empty = map
                    .get(&k)
                    .is_some_and(|l| l.try_lock().is_ok_and(|g| g.is_none()));
                if is_empty {
                    map.remove(&k);
                }
            }
            self.write_handle_count.store(map.len(), Ordering::Release);
        }
    }

    async fn shutdown_all(&self) {
        let _ = self.close_write_handles("/", true).await;

        for slot in &self.data_slots {
            let lane = slot.lock().await.take();
            if let Some(l) = lane {
                l.close_all_read_handles().await;
                l.terminate();
            }
        }
        if let Some(meta) = self.meta_slot.lock().await.take() {
            meta.terminate();
        }
    }
}

/// High-performance dual-plane SFTP `StorageBackend` powered by `russh 0.67+` + `russh-sftp 4.0`.
pub struct SftpBackend {
    base_root: String,
    rt: Runtime,
    transport: Arc<DualPlaneTransport>,
    reaper_stop: Arc<AtomicBool>,
    reaper_notify: Arc<Notify>,
}

impl SftpBackend {
    /// Connects to the SFTP server on the dedicated Metadata TCP lane, verifies the server's
    /// host key against `config.host_key_policy` (pinning it against split-session MITM),
    /// authenticates, and validates that `config.remote_root` exists as a directory.
    pub fn connect(config: SftpConfig) -> BackendResult<Self> {
        let base_root = normalize_base_root(&config.remote_root)?;
        let cached_key = DualPlaneTransport::predecode_key(&config.auth)?;
        let data_slots_cnt = config.effective_data_connections();
        let data_permits = if config.low_spec_server {
            2
        } else {
            config.pool_size.max(data_slots_cnt)
        };

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(if config.low_spec_server { 2 } else { 4 })
            .thread_name("velomount-sftp-io")
            .enable_all()
            .build()
            .map_err(|e| BackendError::Io(format!("failed creating Tokio runtime: {e}")))?;

        let mut data_slots = Vec::with_capacity(data_slots_cnt);
        for _ in 0..data_slots_cnt {
            data_slots.push(AsyncMutex::new(None));
        }

        let transport = Arc::new(DualPlaneTransport {
            config,
            cached_key,
            pinned_server_fp: std::sync::Mutex::new(None),
            negotiated_cipher: std::sync::Mutex::new(None),
            next_gen: AtomicU64::new(0),
            reconnects: AtomicUsize::new(0),
            tcp_connects: AtomicUsize::new(0),
            meta_slot: AsyncMutex::new(None),
            data_slots,
            data_rr: AtomicUsize::new(0),
            data_semaphore: AsyncSemaphore::new(data_permits),
            prewarm_unclaimed: AtomicBool::new(false),
            write_handles: AsyncMutex::new(HashMap::new()),
            write_handle_count: AtomicUsize::new(0),
            space_state: std::sync::Mutex::new(SpaceState::default()),
        });

        let reaper_stop = Arc::new(AtomicBool::new(false));
        let reaper_notify = Arc::new(Notify::new());

        // Spawn lightweight background idle handle flusher/reaper.
        {
            let t = transport.clone();
            let stop = reaper_stop.clone();
            let notify = reaper_notify.clone();
            rt.spawn(async move {
                loop {
                    tokio::select! {
                        _ = tokio::time::sleep(Duration::from_secs(3)) => {}
                        _ = notify.notified() => {}
                    }
                    if stop.load(Ordering::Acquire) {
                        break;
                    }
                    t.reap_idle_handles().await;
                }
            });
        }

        let backend = Self {
            base_root,
            rt,
            transport,
            reaper_stop,
            reaper_notify,
        };

        // Eagerly perform initial SSH handshake on the Metadata TCP lane, verify/pin host key,
        // authenticate, and confirm `base_root` exists as a directory.
        let root_md = backend.stat("/")?;
        if !root_md.is_dir() {
            return Err(BackendError::NotADirectory);
        }

        // Pre-warm Data TCP slot #1 asynchronously in the background so the very first file
        // read/write starts with 0ms SSH/PQ-KEX handshake latency without slowing mount time.
        if backend.transport.config.effective_prewarm() {
            backend
                .transport
                .prewarm_unclaimed
                .store(true, Ordering::Release);
            let t = backend.transport.clone();
            let stop = backend.reaper_stop.clone();
            backend.rt.spawn(async move {
                if !stop.load(Ordering::Acquire) {
                    let mut guard = t.data_slots[0].lock().await;
                    if guard.is_none() {
                        if let Ok(fresh) = t.dial_lane_session(1).await {
                            *guard = Some(fresh);
                        }
                    }
                }
                t.prewarm_unclaimed.store(false, Ordering::Release);
            });
        }

        Ok(backend)
    }

    pub fn base_root(&self) -> &str {
        &self.base_root
    }

    /// Returns how many times this SFTP backend discarded & recycled a failed/timed-out session.
    pub fn reconnect_count(&self) -> usize {
        self.transport.reconnects.load(Ordering::Relaxed)
    }

    /// Returns total TCP connections established (Metadata lane + lazy Data lanes + reconnects).
    pub fn tcp_connect_count(&self) -> usize {
        self.transport.tcp_connects.load(Ordering::Relaxed)
    }

    /// Returns the symmetric SSH cipher negotiated on the most recent handshake
    /// (e.g. `"aes256-gcm@openssh.com"` or `"chacha20-poly1305@openssh.com"`).
    pub fn negotiated_cipher(&self) -> Option<String> {
        self.transport
            .negotiated_cipher
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Runs a Metadata/Control operation strictly on the dedicated Metadata TCP+SSH lane.
    /// On timeout or transport error, immediately discards & disconnects the dead Metadata
    /// session and transparently reconnects once (when `retryable` is true).
    fn run_meta<T, F, Fut>(&self, retryable: bool, op: F) -> BackendResult<T>
    where
        F: Fn(Arc<SftpLaneSession>, Duration) -> Fut,
        Fut: std::future::Future<Output = Result<T, MetaOpError>>,
    {
        let meta_timeout = self.transport.config.effective_meta_timeout();
        let max_attempts = if retryable { 2 } else { 1 };

        self.rt.block_on(async {
            for attempt in 0..max_attempts {
                let lane = self.transport.acquire_meta_lane().await?;
                match op(lane.clone(), meta_timeout).await {
                    Ok(val) => return Ok(val),
                    Err(MetaOpError::Reusable(err)) => return Err(err),
                    Err(MetaOpError::Transport(err)) => {
                        self.transport.discard_meta_lane(&lane).await;
                        if attempt + 1 >= max_attempts {
                            return Err(err);
                        }
                    }
                }
            }
            Err(BackendError::Io("SFTP metadata retry exhausted".into()))
        })
    }
}

impl Drop for SftpBackend {
    fn drop(&mut self) {
        self.reaper_stop.store(true, Ordering::Release);
        self.reaper_notify.notify_waiters();
        let t = self.transport.clone();
        self.rt.block_on(async {
            let _ = tokio::time::timeout(Duration::from_secs(3), t.shutdown_all()).await;
        });
    }
}

enum MetaOpError {
    Reusable(BackendError),
    Transport(BackendError),
}

fn classify_sftp_err(err: russh_sftp::client::error::Error) -> MetaOpError {
    if is_reusable_error(&err) {
        MetaOpError::Reusable(map_sftp_err(err))
    } else {
        MetaOpError::Transport(map_sftp_err(err))
    }
}

pub(crate) fn is_reusable_error(err: &russh_sftp::client::error::Error) -> bool {
    matches!(err, russh_sftp::client::error::Error::Status(_))
}

pub(crate) fn map_sftp_err(err: russh_sftp::client::error::Error) -> BackendError {
    use russh_sftp::client::error::Error as SftpErr;
    match err {
        SftpErr::Status(Status {
            status_code,
            error_message,
            ..
        }) => match status_code {
            StatusCode::NoSuchFile => BackendError::NotFound,
            StatusCode::PermissionDenied => BackendError::PermissionDenied,
            StatusCode::OpUnsupported => BackendError::Unsupported,
            StatusCode::BadMessage => BackendError::InvalidPath,
            StatusCode::Eof => BackendError::Io("unexpected SFTP EOF".into()),
            StatusCode::Failure => {
                let lower = error_message.to_ascii_lowercase();
                if lower.contains("no space")
                    || lower.contains("disk full")
                    || lower.contains("not enough space")
                    || lower.contains("quota")
                {
                    BackendError::DiskFull
                } else if lower.contains("exist") {
                    BackendError::AlreadyExists
                } else if lower.contains("not empty") {
                    BackendError::DirectoryNotEmpty
                } else if lower.contains("not a directory") {
                    BackendError::NotADirectory
                } else if lower.contains("is a directory") {
                    BackendError::IsADirectory
                } else {
                    BackendError::Io(format!("SFTP failure: {error_message}"))
                }
            }
            other => BackendError::Io(format!("SFTP status {other:?}: {error_message}")),
        },
        SftpErr::Timeout => BackendError::Timeout,
        other => BackendError::Io(format!("SFTP transport error: {other}")),
    }
}

fn attrs_to_metadata(attrs: &FileAttributes) -> RemoteMetadata {
    let kind = if attrs.is_dir() {
        EntryKind::Directory
    } else {
        EntryKind::File
    };
    let now_ft = now_filetime();
    let mtime_ft = attrs
        .mtime
        .map(|secs| system_time_to_filetime(UNIX_EPOCH + Duration::from_secs(u64::from(secs))))
        .unwrap_or(now_ft);
    let atime_ft = attrs
        .atime
        .map(|secs| system_time_to_filetime(UNIX_EPOCH + Duration::from_secs(u64::from(secs))))
        .unwrap_or(mtime_ft);

    // POSIX owner/group/other write bits (`0o222`); if permissions are reported and zero write bits are set, mark read-only
    let read_only = attrs
        .permissions
        .is_some_and(|perm| (perm & 0o222) == 0 && !attrs.is_dir());

    RemoteMetadata {
        kind,
        size: if attrs.is_dir() {
            0
        } else {
            attrs.size.unwrap_or(0)
        },
        read_only,
        creation_time: mtime_ft,
        last_access_time: atime_ft,
        last_write_time: mtime_ft,
        etag: None,
    }
}

fn statvfs_to_sample(
    vfs_path: String,
    remote_path: String,
    vfs: russh_sftp::extensions::Statvfs,
) -> Option<StatvfsSample> {
    StatvfsSample::from_statvfs(vfs_path, remote_path, &vfs)
}

async fn probe_statvfs_single(
    lane: &Arc<SftpLaneSession>,
    vfs_path: String,
    remote_path: String,
    timeout: Duration,
) -> Result<Option<StatvfsSample>, MetaOpError> {
    match tokio::time::timeout(timeout, lane.raw.statvfs(remote_path.clone())).await {
        Ok(Ok(vfs)) => Ok(statvfs_to_sample(vfs_path, remote_path, vfs)),
        Ok(Err(e)) if is_reusable_error(&e) => Ok(None),
        Ok(Err(e)) => Err(MetaOpError::Transport(map_sftp_err(e))),
        Err(_) => Err(MetaOpError::Transport(BackendError::Timeout)),
    }
}

/// Issues concurrent pipelined `statvfs@openssh.com` probes over `lane` (completing in ~1 RTT).
async fn probe_statvfs_batch(
    lane: &Arc<SftpLaneSession>,
    targets: Vec<(String, String)>,
    timeout: Duration,
) -> Result<Vec<StatvfsSample>, MetaOpError> {
    if targets.is_empty() {
        return Ok(Vec::new());
    }
    let mut set = tokio::task::JoinSet::new();
    for (vfs_path, remote_path) in targets {
        let raw = lane.raw.clone();
        set.spawn(async move {
            match tokio::time::timeout(timeout, raw.statvfs(remote_path.clone())).await {
                Ok(Ok(vfs)) => Ok(statvfs_to_sample(vfs_path, remote_path, vfs)),
                Ok(Err(e)) if is_reusable_error(&e) => Ok(None),
                Ok(Err(e)) => Err(MetaOpError::Transport(map_sftp_err(e))),
                Err(_) => Err(MetaOpError::Transport(BackendError::Timeout)),
            }
        });
    }

    let mut samples = Vec::new();
    let mut transport_err: Option<MetaOpError> = None;
    while let Some(joined) = set.join_next().await {
        match joined {
            Ok(Ok(Some(sample))) => samples.push(sample),
            Ok(Ok(None)) => {}
            Ok(Err(err)) => {
                if transport_err.is_none() {
                    transport_err = Some(err);
                }
            }
            Err(_) => {}
        }
    }
    if samples.is_empty() {
        if let Some(err) = transport_err {
            return Err(err);
        }
    }
    Ok(samples)
}

/// Lists immediate directory/symlink names under `remote_dir` for one-time volume mount discovery,
/// skipping hidden/Synology-internal (`@*`, `#*`, `.*`) and OS system directories.
async fn list_discovery_dir_names(
    lane: &Arc<SftpLaneSession>,
    remote_dir: &str,
    base_root_is_slash: bool,
    max_entries: usize,
    timeout: Duration,
) -> Vec<String> {
    let dir_handle = match tokio::time::timeout(timeout, lane.raw.opendir(remote_dir.to_string()))
        .await
    {
        Ok(Ok(h)) => h.handle,
        _ => return Vec::new(),
    };

    let mut names = Vec::new();
    loop {
        match tokio::time::timeout(timeout, lane.raw.readdir(dir_handle.clone())).await {
            Ok(Ok(name_pkt)) => {
                for entry in name_pkt.files {
                    let is_dir_or_link = entry.attrs.is_dir()
                        || entry
                            .attrs
                            .permissions
                            .is_some_and(|p| (p & 0o170_000) == 0o120_000);
                    if !is_dir_or_link {
                        continue;
                    }
                    let name = entry.filename;
                    if check_remote_entry_name(&name) != EntryNameCheck::Valid {
                        continue;
                    }
                    if is_skippable_discovery_dir(&name, base_root_is_slash) {
                        continue;
                    }
                    names.push(name);
                }
            }
            Ok(Err(russh_sftp::client::error::Error::Status(ref st)))
                if st.status_code == StatusCode::Eof =>
            {
                break;
            }
            _ => break,
        }
    }

    let _ = tokio::time::timeout(Duration::from_secs(2), lane.raw.close(dir_handle)).await;
    names.sort();
    names.dedup();
    names.truncate(max_entries);
    names
}

impl SftpBackend {
    /// Performs initial sub-mount volume discovery (1-time per mount) or fast representative-path
    /// refresh (1 probe per unique physical volume) and returns the deduplicated `VolumeSpaceReport`.
    fn query_volume_space_report(&self) -> BackendResult<VolumeSpaceReport> {
        let now = Instant::now();
        let (is_discovered, fast_targets, observed_deep) = {
            let guard = self
                .transport
                .space_state
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some((cached_at, ref report)) = guard.cached_report {
                if now.duration_since(cached_at) < SPACE_CACHE_TTL {
                    return Ok(report.clone());
                }
            }
            let targets = if guard.discovered && !guard.volumes.is_empty() {
                guard.fast_refresh_targets()
            } else {
                Vec::new()
            };
            let deep: Vec<String> = guard.observed_deep_dirs.iter().cloned().collect();
            (guard.discovered, targets, deep)
        };

        let base_root = self.base_root.clone();
        let base_root_is_slash = base_root == "/";

        // Fast steady-state refresh path: probe ONLY the cached unique volume representative paths
        // (+ any newly observed deep directories) in 1 single pipelined RTT (0 `readdir` calls!).
        if is_discovered && !fast_targets.is_empty() {
            let mut probe_list = fast_targets.clone();
            let expected_count = probe_list.len();
            if !probe_list.iter().any(|(vp, _)| vp == "/") {
                probe_list.push((String::from("/"), base_root.clone()));
            }
            let mut extra_deep_targets = Vec::new();
            for vfs_dir in &observed_deep {
                if let Ok(remote_dir) = resolve_jailed_sftp_path(&base_root, vfs_dir) {
                    if !probe_list.iter().any(|(_, r)| r == &remote_dir) {
                        extra_deep_targets.push((vfs_dir.clone(), remote_dir.clone()));
                        probe_list.push((vfs_dir.clone(), remote_dir));
                    }
                }
            }

            let fast_res = self.run_meta(true, move |lane, timeout| {
                let targets = probe_list.clone();
                async move {
                    if !lane.caps.statvfs {
                        return Ok(None);
                    }
                    let samples = probe_statvfs_batch(&lane, targets, timeout).await?;
                    Ok(Some(samples))
                }
            });

            if let Ok(Some(samples)) = fast_res {
                let by_remote: HashMap<String, StatvfsSample> = samples
                    .into_iter()
                    .map(|s| (s.remote_path.clone(), s))
                    .collect();

                let all_known_alive = fast_targets
                    .iter()
                    .all(|(_, rp)| by_remote.contains_key(rp));

                // Check if any newly browsed deep directory sits on a brand-new filesystem;
                // if so, fall through to full re-discovery so it merges cleanly.
                let new_deep_fs_found = extra_deep_targets.iter().any(|(_, rp)| {
                    by_remote.get(rp).is_some_and(|sample| {
                        let guard = self
                            .transport
                            .space_state
                            .lock()
                            .unwrap_or_else(|e| e.into_inner());
                        let known_vol = guard.volumes.iter().any(|slot| {
                            by_remote
                                .get(&slot.probe_remote_path)
                                .map_or_else(
                                    || slot.matches_sample_fs(sample),
                                    |live_slot| same_filesystem(sample, live_slot),
                                )
                        });
                        let same_as_root = by_remote
                            .get(&base_root)
                            .is_some_and(|r| same_filesystem(sample, r));
                        !known_vol && !same_as_root
                    })
                });

                if all_known_alive && !new_deep_fs_found {
                    let refresh_ts = Instant::now();
                    let mut guard = self
                        .transport
                        .space_state
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    // Already confirmed these browsed deep dirs do not introduce a new filesystem.
                    for (checked_vfs, _) in &extra_deep_targets {
                        guard.observed_deep_dirs.retain(|d| d != checked_vfs);
                    }
                    if let Some(root_s) = by_remote.get(&base_root) {
                        guard.root_space = Some((refresh_ts, root_s.space()));
                    }
                    let mut total_sum = 0u64;
                    let mut free_sum = 0u64;
                    let mut report_entries = Vec::with_capacity(guard.volumes.len());
                    for slot in &mut guard.volumes {
                        if !slot.zfs_member_paths.is_empty() {
                            let mut used_sum = 0u64;
                            let mut min_free = u64::MAX;
                            for (_, rp) in &slot.zfs_member_paths {
                                if let Some(s) = by_remote.get(rp) {
                                    used_sum = used_sum
                                        .saturating_add(s.total_bytes.saturating_sub(s.free_bytes));
                                    min_free = min_free.min(s.free_bytes);
                                }
                            }
                            if min_free != u64::MAX {
                                slot.total_bytes = used_sum.saturating_add(min_free);
                                slot.free_bytes = min_free;
                                slot.updated_at = refresh_ts;
                            }
                        } else if let Some(s) = by_remote.get(&slot.probe_remote_path) {
                            slot.update_from_sample(s, refresh_ts);
                        }
                        total_sum = total_sum.saturating_add(slot.total_bytes);
                        free_sum = free_sum.saturating_add(slot.free_bytes);
                        report_entries.push(VolumeSpaceEntry {
                            paths: slot.vfs_paths.clone(),
                            total_bytes: slot.total_bytes,
                            free_bytes: slot.free_bytes.min(slot.total_bytes),
                        });
                    }
                    let report = VolumeSpaceReport {
                        summary: BackendSpace {
                            total_bytes: total_sum,
                            free_bytes: free_sum.min(total_sum),
                        },
                        volumes: report_entries,
                    };
                    guard.cached_report = Some((refresh_ts, report.clone()));
                    return Ok(report);
                }
                let _ = expected_count;
            }
        }

        // Full one-time mount-point discovery pass:
        // 1) `statvfs(base_root)`
        // 2) Depth-1 immediate child directories/symlinks of `base_root` (pipelined 1 RTT)
        // 3) Depth-2 children ONLY inside OS-hosted mount containers (`/mnt`, `/share`, `/srv`, ...)
        //    when `base_root == "/"` (never `readdir` inside mounted HDD data volumes!)
        // 4) Any user-browsed deep directories (`observed_deep_dirs`).
        let discovery_res = self.run_meta(true, move |lane, timeout| {
            let base = base_root.clone();
            let deep_dirs = observed_deep.clone();
            async move {
                if !lane.caps.statvfs {
                    return Ok(None);
                }
                let Some(root_sample) =
                    probe_statvfs_single(&lane, String::from("/"), base.clone(), timeout).await?
                else {
                    return Ok(None);
                };

                let d1_names = list_discovery_dir_names(
                    &lane,
                    &base,
                    base_root_is_slash,
                    MAX_DEPTH1_DIRS,
                    timeout,
                )
                .await;

                let mut d1_targets = Vec::with_capacity(d1_names.len());
                for name in d1_names {
                    let vfs_p = format!("/{name}");
                    let remote_p = if base == "/" {
                        format!("/{name}")
                    } else {
                        format!("{base}/{name}")
                    };
                    d1_targets.push((vfs_p, remote_p));
                }

                let mut used_probes = 1 + d1_targets.len();
                let mut child_samples = probe_statvfs_batch(&lane, d1_targets, timeout).await?;

                // Depth-2 discovery ONLY for well-known mount containers sitting on the OS root FS
                if base_root_is_slash && used_probes < MAX_DISCOVERY_PROBES {
                    let containers: Vec<(String, String)> = child_samples
                        .iter()
                        .filter(|s| {
                            let leaf = s.vfs_path.trim_start_matches('/');
                            is_mount_container_name(leaf) && same_filesystem(s, &root_sample)
                        })
                        .map(|s| (s.vfs_path.clone(), s.remote_path.clone()))
                        .collect();

                    let mut d2_targets = Vec::new();
                    for (c_vfs, c_remote) in containers {
                        let budget = MAX_DISCOVERY_PROBES.saturating_sub(used_probes);
                        if budget == 0 {
                            break;
                        }
                        let sub_names = list_discovery_dir_names(
                            &lane,
                            &c_remote,
                            false,
                            budget.min(MAX_DEPTH2_PER_CONTAINER),
                            timeout,
                        )
                        .await;
                        for sub in sub_names {
                            let sub_vfs = format!("{c_vfs}/{sub}");
                            let sub_remote = format!("{c_remote}/{sub}");
                            d2_targets.push((sub_vfs, sub_remote));
                            used_probes += 1;
                            if used_probes >= MAX_DISCOVERY_PROBES {
                                break;
                            }
                        }
                    }

                    if !d2_targets.is_empty() {
                        if let Ok(d2_samples) =
                            probe_statvfs_batch(&lane, d2_targets, timeout).await
                        {
                            child_samples.extend(d2_samples);
                        }
                    }
                }

                // Probe any deeper user-visited directories (Depth 3+)
                if !deep_dirs.is_empty() {
                    let mut deep_targets = Vec::new();
                    for vfs_dir in &deep_dirs {
                        if let Ok(remote_dir) = resolve_jailed_sftp_path(&base, vfs_dir) {
                            if !child_samples.iter().any(|s| s.remote_path == remote_dir) {
                                deep_targets.push((vfs_dir.clone(), remote_dir));
                            }
                        }
                    }
                    if !deep_targets.is_empty() {
                        if let Ok(deep_samples) =
                            probe_statvfs_batch(&lane, deep_targets, timeout).await
                        {
                            child_samples.extend(deep_samples);
                        }
                    }
                }

                Ok(Some((root_sample, child_samples)))
            }
        });

        let ts = Instant::now();
        match discovery_res {
            Ok(Some((root_sample, child_samples))) => {
                let root_sp = root_sample.space();
                let (report, slots) =
                    aggregate_statvfs_samples(base_root_is_slash, root_sample, child_samples, ts);
                let mut guard = self
                    .transport
                    .space_state
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                guard.discovered = true;
                guard.root_space = Some((ts, root_sp));
                guard.volumes = slots;
                guard.cached_report = Some((ts, report.clone()));
                Ok(report)
            }
            _ => {
                let fallback = VolumeSpaceReport {
                    summary: BackendSpace::default(),
                    volumes: Vec::new(),
                };
                let mut guard = self
                    .transport
                    .space_state
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                guard.discovered = true;
                guard.cached_report = Some((ts, fallback.clone()));
                Ok(fallback)
            }
        }
    }
}

impl StorageBackend for SftpBackend {
    fn write_strategy(&self) -> WriteStrategy {
        WriteStrategy::DirectRandomWrite
    }

    fn space_info(&self) -> BackendResult<BackendSpace> {
        Ok(self.query_volume_space_report()?.summary)
    }

    fn volume_space_report(&self) -> BackendResult<VolumeSpaceReport> {
        self.query_volume_space_report()
    }

    fn invalidate_space_cache(&self) {
        self.transport
            .space_state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .invalidate_all();
    }

    fn check_write_space_for_path(
        &self,
        rel_path: &str,
        additional_bytes: u64,
    ) -> BackendResult<()> {
        if additional_bytes == 0 {
            return Ok(());
        }
        let parent_vfs = vfs_parent_dir(rel_path);
        let now = Instant::now();

        // Fast O(1) RAM check against cached volume / directory space (0 RPCs on normal writes).
        let need_live_probe = {
            let guard = self
                .transport
                .space_state
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(cached) = guard.lookup_cached_space_for_dir(parent_vfs, now) {
                !(additional_bytes <= cached.free_bytes
                    && (cached.free_bytes - additional_bytes >= PRECHECK_HEADROOM_BYTES
                        || additional_bytes < PRECHECK_UNMATCHED_MIN_BYTES))
            } else {
                additional_bytes >= PRECHECK_UNMATCHED_MIN_BYTES
            }
        };

        if !need_live_probe {
            return Ok(());
        }

        let parent_remote = resolve_jailed_sftp_path(&self.base_root, parent_vfs)?;
        let vfs_owned = parent_vfs.to_string();
        let live = self.run_meta(true, move |lane, timeout| {
            let vp = vfs_owned.clone();
            let rp = parent_remote.clone();
            async move {
                if !lane.caps.statvfs {
                    return Ok(None);
                }
                probe_statvfs_single(&lane, vp, rp, timeout).await
            }
        });

        // Never fail a legitimate write on transient `statvfs` errors; only reject when the
        // server explicitly reports valid volume geometry with insufficient free space.
        if let Ok(Some(sample)) = live {
            let ts = Instant::now();
            {
                let mut guard = self
                    .transport
                    .space_state
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                guard
                    .dir_space_cache
                    .insert(parent_vfs.to_string(), (ts, sample.space()));
                if parent_vfs == "/" {
                    guard.root_space = Some((ts, sample.space()));
                }
            }
            if sample.total_bytes > 0 && additional_bytes > sample.free_bytes {
                return Err(BackendError::DiskFull);
            }
        }
        Ok(())
    }

    fn stat(&self, rel_path: &str) -> BackendResult<RemoteMetadata> {
        let remote = resolve_jailed_sftp_path(&self.base_root, rel_path)?;
        // Ensure any locally buffered/pipelined writes to `remote` are flushed so `stat`
        // reflects exact linearizable size & timestamps.
        let flushed_md = self
            .rt
            .block_on(self.transport.flush_write_handle(&remote))?;
        if let Some(md) = flushed_md {
            return Ok(md);
        }

        self.run_meta(true, move |lane, timeout| {
            let p = remote.clone();
            async move {
                match tokio::time::timeout(timeout, lane.raw.stat(p)).await {
                    Ok(Ok(attrs)) => Ok(attrs_to_metadata(&attrs.attrs)),
                    Ok(Err(e)) => Err(classify_sftp_err(e)),
                    Err(_) => Err(MetaOpError::Transport(BackendError::Timeout)),
                }
            }
        })
    }

    fn list_dir(&self, rel_path: &str) -> BackendResult<Vec<RemoteEntry>> {
        let remote = resolve_jailed_sftp_path(&self.base_root, rel_path)?;
        self.transport
            .space_state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .observe_browsed_dir(rel_path);
        let mut entries = self.run_meta(true, move |lane, timeout| {
            let p = remote.clone();
            async move {
                let dir_handle = match tokio::time::timeout(timeout, lane.raw.opendir(p)).await {
                    Ok(Ok(h)) => h.handle,
                    Ok(Err(e)) => return Err(classify_sftp_err(e)),
                    Err(_) => return Err(MetaOpError::Transport(BackendError::Timeout)),
                };

                let mut out = Vec::new();
                loop {
                    match tokio::time::timeout(timeout, lane.raw.readdir(dir_handle.clone())).await
                    {
                        Ok(Ok(name_pkt)) => {
                            for entry in name_pkt.files {
                                let name: String = entry.filename;
                                match check_remote_entry_name(&name) {
                                    EntryNameCheck::DotOrDotDot => continue,
                                    EntryNameCheck::Unsafe => {
                                        eprintln!(
                                            "[velomount-sftp] dropped unsafe filename from remote server: {name:?}"
                                        );
                                        continue;
                                    }
                                    EntryNameCheck::Valid => {
                                        let md = attrs_to_metadata(&entry.attrs);
                                        out.push(RemoteEntry { name, metadata: md });
                                    }
                                }
                            }
                        }
                        Ok(Err(russh_sftp::client::error::Error::Status(ref st)))
                            if st.status_code == StatusCode::Eof =>
                        {
                            break;
                        }
                        Ok(Err(e)) => {
                            let _ = tokio::time::timeout(
                                Duration::from_secs(2),
                                lane.raw.close(dir_handle),
                            )
                            .await;
                            return Err(classify_sftp_err(e));
                        }
                        Err(_) => {
                            return Err(MetaOpError::Transport(BackendError::Timeout));
                        }
                    }
                }

                let _ = tokio::time::timeout(timeout, lane.raw.close(dir_handle)).await;
                Ok(out)
            }
        })?;

        // Overlay live sizes from any currently open write handles inside this directory so
        // Explorer displays growing file sizes without stalling active uploads.
        if self.transport.write_handle_count.load(Ordering::Acquire) > 0 {
            let remote_dir = resolve_jailed_sftp_path(&self.base_root, rel_path)?;
            self.rt.block_on(async {
                let map = self.transport.write_handles.lock().await;
                if map.is_empty() {
                    return;
                }
                for entry in &mut entries {
                    let child_remote = if remote_dir == "/" {
                        format!("/{}", entry.name)
                    } else {
                        format!("{remote_dir}/{}", entry.name)
                    };
                    if let Some(lock) = map.get(&child_remote) {
                        if let Ok(guard) = lock.try_lock() {
                            if let Some(active) = guard.as_ref() {
                                entry.metadata.size = entry.metadata.size.max(active.known_size);
                                entry.metadata.last_write_time =
                                    entry.metadata.last_write_time.max(active.last_write_time);
                            }
                        }
                    }
                }
            });
        }

        Ok(entries)
    }

    fn read_at(&self, rel_path: &str, offset: u64, buf: &mut [u8]) -> BackendResult<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let remote = resolve_jailed_sftp_path(&self.base_root, rel_path)?;
        let stall_timeout = self.transport.config.effective_stall_timeout();
        let pipeline_depth = self.transport.config.effective_read_pipeline();

        self.rt.block_on(async {
            // Guarantee linearizable Read-After-Write consistency if this file has buffered writes.
            let _ = self.transport.flush_write_handle(&remote).await?;

            let _permit = tokio::time::timeout(
                self.transport.config.operation_timeout,
                self.transport.data_semaphore.acquire(),
            )
            .await
            .map_err(|_| BackendError::Timeout)?
            .map_err(|_| BackendError::Io("SFTP data pool closed".into()))?;

            // Up to 2 attempts across Data TCP sessions (transparent fast reconnect on timeout/drop).
            // Writes received SFTP packets directly into `buf` in-place (zero intermediate 4 MiB copy).
            for attempt in 0..2 {
                let lane = self.transport.acquire_data_lane().await?;
                let _activity = LaneActivityGuard::new(lane.clone());

                let (handle, proven_large, from_cache) =
                    match lane.acquire_read_handle(&remote, stall_timeout).await {
                        Ok(tuple) => tuple,
                        Err(PipelineReadError::Reusable(err)) => return Err(err),
                        Err(PipelineReadError::Transport(err)) => {
                            self.transport.discard_data_lane(&lane).await;
                            if attempt == 1 {
                                return Err(err);
                            }
                            continue;
                        }
                    };

                let read_res = pipelined_read_range(
                    &lane.raw,
                    &handle,
                    offset,
                    buf,
                    lane.caps.max_read_len,
                    &lane.learned_read_len,
                    pipeline_depth,
                    stall_timeout,
                    proven_large,
                )
                .await;

                match read_res {
                    Ok(n) => {
                        if !proven_large && n >= lane.caps.max_read_len as usize {
                            lane.mark_read_handle_large(&remote).await;
                        }
                        return Ok(n);
                    }
                    Err(PipelineReadError::Reusable(err)) => {
                        if from_cache {
                            // Cached server handle may have been externally rotated/invalidated:
                            // evict and retry once with a freshly opened handle on this lane!
                            lane.evict_read_handles(&remote, false).await;
                            if let Ok((fresh_h, _, _)) =
                                lane.acquire_read_handle(&remote, stall_timeout).await
                            {
                                match pipelined_read_range(
                                    &lane.raw,
                                    &fresh_h,
                                    offset,
                                    buf,
                                    lane.caps.max_read_len,
                                    &lane.learned_read_len,
                                    pipeline_depth,
                                    stall_timeout,
                                    false,
                                )
                                .await
                                {
                                    Ok(n) => return Ok(n),
                                    Err(PipelineReadError::Reusable(e2)) => return Err(e2),
                                    Err(PipelineReadError::Transport(e2)) => {
                                        self.transport.discard_data_lane(&lane).await;
                                        if attempt == 1 {
                                            return Err(e2);
                                        }
                                        continue;
                                    }
                                }
                            }
                        }
                        return Err(err);
                    }
                    Err(PipelineReadError::Transport(err)) => {
                        self.transport.discard_data_lane(&lane).await;
                        if attempt == 1 {
                            return Err(err);
                        }
                    }
                }
            }
            Err(BackendError::Io("SFTP read retry exhausted".into()))
        })
    }

    fn create_dir(&self, rel_path: &str) -> BackendResult<RemoteMetadata> {
        let remote = resolve_jailed_sftp_path(&self.base_root, rel_path)?;
        self.run_meta(true, move |lane, timeout| {
            let p = remote.clone();
            async move {
                match tokio::time::timeout(timeout, lane.raw.mkdir(p.clone(), FileAttributes::empty()))
                    .await
                {
                    Ok(Ok(_)) => {}
                    Ok(Err(e)) => return Err(classify_sftp_err(e)),
                    Err(_) => return Err(MetaOpError::Transport(BackendError::Timeout)),
                }
                match tokio::time::timeout(timeout, lane.raw.stat(p)).await {
                    Ok(Ok(attrs)) => Ok(attrs_to_metadata(&attrs.attrs)),
                    Ok(Err(e)) => Err(classify_sftp_err(e)),
                    Err(_) => Err(MetaOpError::Transport(BackendError::Timeout)),
                }
            }
        })
    }

    fn remove_file(&self, rel_path: &str) -> BackendResult<()> {
        let remote = resolve_jailed_sftp_path(&self.base_root, rel_path)?;
        self.rt.block_on(async {
            let _ = self.transport.close_write_handles(&remote, false).await;
            self.transport.evict_all_read_handles(&remote, false).await;
        });
        self.run_meta(true, move |lane, timeout| {
            let p = remote.clone();
            async move {
                match tokio::time::timeout(timeout, lane.raw.remove(p)).await {
                    Ok(Ok(_)) => Ok(()),
                    Ok(Err(e)) => Err(classify_sftp_err(e)),
                    Err(_) => Err(MetaOpError::Transport(BackendError::Timeout)),
                }
            }
        })
    }

    fn remove_dir(&self, rel_path: &str) -> BackendResult<()> {
        let remote = resolve_jailed_sftp_path(&self.base_root, rel_path)?;
        self.rt.block_on(async {
            let _ = self.transport.close_write_handles(&remote, true).await;
            self.transport.evict_all_read_handles(&remote, true).await;
        });
        self.run_meta(true, move |lane, timeout| {
            let p = remote.clone();
            async move {
                match tokio::time::timeout(timeout, lane.raw.rmdir(p)).await {
                    Ok(Ok(_)) => Ok(()),
                    Ok(Err(e)) => Err(classify_sftp_err(e)),
                    Err(_) => Err(MetaOpError::Transport(BackendError::Timeout)),
                }
            }
        })
    }

    fn is_dir_empty_for_delete(&self, rel_path: &str) -> BackendResult<bool> {
        // SFTP `rmdir` is server-side atomic and rejects non-empty directories even if hidden
        // non-Windows-safe entries exist; checking `list_dir` gives fast `CanDelete` feedback.
        Ok(self.list_dir(rel_path)?.is_empty())
    }

    fn rename(&self, src_path: &str, dst_path: &str, overwrite: bool) -> BackendResult<()> {
        let src_remote = resolve_jailed_sftp_path(&self.base_root, src_path)?;
        let dst_remote = resolve_jailed_sftp_path(&self.base_root, dst_path)?;

        // Flush & close any retained handles touching either source or destination (or subtrees).
        self.rt.block_on(async {
            self.transport.close_write_handles(&src_remote, true).await?;
            let _ = self.transport.close_write_handles(&dst_remote, true).await;
            self.transport
                .evict_all_read_handles(&src_remote, true)
                .await;
            self.transport
                .evict_all_read_handles(&dst_remote, true)
                .await;
            Ok::<(), BackendError>(())
        })?;

        self.run_meta(true, move |lane, timeout| {
            let src = src_remote.clone();
            let dst = dst_remote.clone();
            async move {
                if overwrite && src != dst {
                    if lane.caps.posix_rename {
                        // Guard: do not allow replacing a directory via file overwrite.
                        if let Ok(Ok(dst_attrs)) =
                            tokio::time::timeout(timeout, lane.raw.stat(dst.clone())).await
                        {
                            if dst_attrs.attrs.is_dir() {
                                return Err(MetaOpError::Reusable(BackendError::PermissionDenied));
                            }
                        }
                        match tokio::time::timeout(timeout, lane.raw.posix_rename(src, dst)).await {
                            Ok(Ok(_)) => return Ok(()),
                            Ok(Err(e)) => return Err(classify_sftp_err(e)),
                            Err(_) => return Err(MetaOpError::Transport(BackendError::Timeout)),
                        }
                    }

                    if let Ok(Ok(dst_attrs)) =
                        tokio::time::timeout(timeout, lane.raw.stat(dst.clone())).await
                    {
                        if dst_attrs.attrs.is_dir() {
                            return Err(MetaOpError::Reusable(BackendError::PermissionDenied));
                        }
                        match tokio::time::timeout(timeout, lane.raw.remove(dst.clone())).await {
                            Ok(Ok(_)) => {}
                            Ok(Err(e)) => return Err(classify_sftp_err(e)),
                            Err(_) => return Err(MetaOpError::Transport(BackendError::Timeout)),
                        }
                    }
                }

                match tokio::time::timeout(timeout, lane.raw.rename(src, dst)).await {
                    Ok(Ok(_)) => Ok(()),
                    Ok(Err(e)) => Err(classify_sftp_err(e)),
                    Err(_) => Err(MetaOpError::Transport(BackendError::Timeout)),
                }
            }
        })
    }

    fn create_file(&self, rel_path: &str) -> BackendResult<RemoteMetadata> {
        let remote = resolve_jailed_sftp_path(&self.base_root, rel_path)?;
        let stall = self.transport.config.effective_stall_timeout();
        let write_depth = self.transport.config.effective_write_pipeline();
        let write_byte_cap = self.transport.config.effective_inflight_write_cap();

        self.rt.block_on(async {
            let entry_lock = self
                .transport
                .get_write_entry_lock(&remote, true)
                .await
                .ok_or_else(|| BackendError::Io("failed allocating write handle slot".into()))?;
            let mut guard = entry_lock.lock().await;

            // Open with CREATE | EXCLUDE | WRITE on a Data lane and KEEP the handle open for
            // immediate subsequent pipelined writes (1 RTT total instead of OPEN+CLOSE+STAT!).
            for attempt in 0..2 {
                let lane = self.transport.acquire_data_lane().await?;
                let _activity = LaneActivityGuard::new(lane.clone());
                let flags = OpenFlags::CREATE | OpenFlags::EXCLUDE | OpenFlags::WRITE;
                match tokio::time::timeout(
                    stall,
                    lane.raw
                        .open(remote.clone(), flags, FileAttributes::empty()),
                )
                .await
                {
                    Ok(Ok(pkt)) => {
                        let now = now_filetime();
                        let active = ActiveWriteHandle::new(
                            lane.clone(),
                            pkt.handle,
                            0,
                            now,
                            now,
                            write_depth,
                            write_byte_cap,
                        );
                        let md = active.synthesized_metadata();
                        *guard = Some(active);
                        return Ok(md);
                    }
                    Ok(Err(e)) if is_reusable_error(&e) => {
                        return Err(map_sftp_err(e));
                    }
                    Ok(Err(e)) => {
                        self.transport.discard_data_lane(&lane).await;
                        if attempt == 1 {
                            return Err(map_sftp_err(e));
                        }
                    }
                    Err(_) => {
                        self.transport.discard_data_lane(&lane).await;
                        if attempt == 1 {
                            return Err(BackendError::Timeout);
                        }
                    }
                }
            }
            Err(BackendError::Io("SFTP create_file retry exhausted".into()))
        })
    }

    fn write_at(
        &self,
        rel_path: &str,
        offset: u64,
        data: &[u8],
    ) -> BackendResult<RemoteMetadata> {
        let remote = resolve_jailed_sftp_path(&self.base_root, rel_path)?;
        let stall = self.transport.config.effective_stall_timeout();
        let write_depth = self.transport.config.effective_write_pipeline();
        let write_byte_cap = self.transport.config.effective_inflight_write_cap();

        self.rt.block_on(async {
            let entry_lock = self
                .transport
                .get_write_entry_lock(&remote, true)
                .await
                .ok_or_else(|| BackendError::Io("failed allocating write handle slot".into()))?;
            let mut guard = entry_lock.lock().await;

            // Fast path: reuse healthy retained open write handle with ZERO `OPEN`/`CLOSE`/`STAT`!
            if let Some(active) = guard.as_mut() {
                if active.session.is_healthy() {
                    let _activity = LaneActivityGuard::new(active.session.clone());
                    let had_prior = active.has_unacked_data();
                    match active.write_bytes(offset, data, stall, &self.transport).await {
                        Ok(md) => return Ok(md),
                        Err(e) => {
                            if had_prior || active.session.is_healthy() {
                                // Either an application status error or unacknowledged data was lost:
                                // surface immediately to prevent silent data corruption.
                                if !active.session.is_healthy() {
                                    guard.take();
                                }
                                return Err(e);
                            }
                            // Session dropped while handle was completely clean (no prior unacked data):
                            // drop dead handle and transparently reopen once below!
                            guard.take();
                        }
                    }
                } else if active.has_unacked_data() {
                    guard.take();
                    return Err(BackendError::Io(
                        "SFTP write session dropped with unacknowledged data".into(),
                    ));
                } else {
                    guard.take();
                }
            }

            // Open (or reopen) persistent write handle on a healthy Data TCP lane.
            for attempt in 0..2 {
                let lane = self.transport.acquire_data_lane().await?;
                let _activity = LaneActivityGuard::new(lane.clone());
                let open_res = tokio::time::timeout(
                    stall,
                    lane.raw.open(
                        remote.clone(),
                        OpenFlags::WRITE | OpenFlags::CREATE,
                        FileAttributes::empty(),
                    ),
                )
                .await;

                let handle = match open_res {
                    Ok(Ok(pkt)) => pkt.handle,
                    Ok(Err(e)) if is_reusable_error(&e) => return Err(map_sftp_err(e)),
                    Ok(Err(e)) => {
                        self.transport.discard_data_lane(&lane).await;
                        if attempt == 1 {
                            return Err(map_sftp_err(e));
                        }
                        continue;
                    }
                    Err(_) => {
                        self.transport.discard_data_lane(&lane).await;
                        if attempt == 1 {
                            return Err(BackendError::Timeout);
                        }
                        continue;
                    }
                };

                // Query current file size once on open so `known_size` is exact for random writes.
                let now = now_filetime();
                let (init_size, init_ctime, init_mtime) =
                    match tokio::time::timeout(stall, lane.raw.fstat(handle.clone())).await {
                        Ok(Ok(attrs)) => {
                            let md = attrs_to_metadata(&attrs.attrs);
                            (md.size, md.creation_time, md.last_write_time)
                        }
                        _ => (0, now, now),
                    };

                let mut active = ActiveWriteHandle::new(
                    lane.clone(),
                    handle,
                    init_size,
                    init_ctime,
                    init_mtime,
                    write_depth,
                    write_byte_cap,
                );

                match active.write_bytes(offset, data, stall, &self.transport).await {
                    Ok(md) => {
                        *guard = Some(active);
                        return Ok(md);
                    }
                    Err(e) => {
                        if active.session.is_healthy() || attempt == 1 {
                            return Err(e);
                        }
                        // Transport failed before any prior writes; loop once to reconnect cleanly.
                    }
                }
            }
            Err(BackendError::Io("SFTP write_at retry exhausted".into()))
        })
    }

    fn set_len(&self, rel_path: &str, new_size: u64) -> BackendResult<RemoteMetadata> {
        let remote = resolve_jailed_sftp_path(&self.base_root, rel_path)?;
        let stall = self.transport.config.effective_stall_timeout();

        // Fast path: if this file already has an open write handle, flush buffered writes and
        // execute `SSH_FXP_FSETSTAT` directly on the open handle (1 RTT, handle stays open!).
        let open_res = self.rt.block_on(async {
            let Some(entry_lock) = self.transport.get_write_entry_lock(&remote, false).await else {
                return Ok(None);
            };
            let mut guard = entry_lock.lock().await;
            let Some(active) = guard.as_mut() else {
                return Ok(None);
            };
            if !active.session.is_healthy() {
                if active.has_unacked_data() {
                    guard.take();
                    return Err(BackendError::Io(
                        "SFTP write session dropped before set_len".into(),
                    ));
                }
                guard.take();
                return Ok(None);
            }

            let _activity = LaneActivityGuard::new(active.session.clone());
            active.flush_and_ack(stall, &self.transport).await?;

            let mut attrs = FileAttributes::empty();
            attrs.size = Some(new_size);
            match tokio::time::timeout(stall, active.session.raw.fsetstat(active.handle.clone(), attrs))
                .await
            {
                Ok(Ok(_)) => {
                    active.known_size = new_size;
                    active.last_write_time = now_filetime();
                    active.last_used = Instant::now();
                    Ok(Some(active.synthesized_metadata()))
                }
                Ok(Err(e)) if is_reusable_error(&e) => {
                    let mapped = map_sftp_err(e);
                    if mapped == BackendError::Unsupported {
                        // Server does not implement `SSH_FXP_FSETSTAT`: fall back to `setstat`.
                        active.known_size = new_size;
                        Ok(None)
                    } else {
                        Err(mapped)
                    }
                }
                Ok(Err(e)) => {
                    let lane = active.session.clone();
                    guard.take();
                    self.transport.discard_data_lane(&lane).await;
                    Err(map_sftp_err(e))
                }
                Err(_) => {
                    let lane = active.session.clone();
                    guard.take();
                    self.transport.discard_data_lane(&lane).await;
                    Err(BackendError::Timeout)
                }
            }
        })?;

        if let Some(md) = open_res {
            return Ok(md);
        }

        // Fallback when no write handle is open: execute `setstat` on the Metadata lane.
        self.run_meta(true, move |lane, timeout| {
            let p = remote.clone();
            async move {
                let mut attrs = FileAttributes::empty();
                attrs.size = Some(new_size);
                match tokio::time::timeout(timeout, lane.raw.setstat(p.clone(), attrs)).await {
                    Ok(Ok(_)) => {}
                    Ok(Err(e)) => return Err(classify_sftp_err(e)),
                    Err(_) => return Err(MetaOpError::Transport(BackendError::Timeout)),
                }
                match tokio::time::timeout(timeout, lane.raw.stat(p)).await {
                    Ok(Ok(updated)) => Ok(attrs_to_metadata(&updated.attrs)),
                    Ok(Err(e)) => Err(classify_sftp_err(e)),
                    Err(_) => Err(MetaOpError::Transport(BackendError::Timeout)),
                }
            }
        })
    }

    fn flush_file(&self, rel_path: &str) -> BackendResult<Option<RemoteMetadata>> {
        let remote = resolve_jailed_sftp_path(&self.base_root, rel_path)?;
        self.rt
            .block_on(self.transport.flush_write_handle(&remote))
    }

    fn close_file(&self, rel_path: &str) -> BackendResult<()> {
        let remote = resolve_jailed_sftp_path(&self.base_root, rel_path)?;
        self.rt
            .block_on(self.transport.close_write_handles(&remote, false))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex as StdMutex;
    use tokio::net::TcpListener;
    use tokio::task::JoinHandle;

    use russh::keys::PrivateKey;
    use russh::server::{Auth, ChannelOpenHandle, Msg, Session};
    use russh::{Channel, ChannelId};
    use russh_sftp::protocol::{
        Attrs, Data, File as SftpFileEntry, FileAttributes, Handle as SftpHandlePkt, Name,
        SftpHandle, SftpString, Status, StatusCode, Version,
    };

    #[derive(Clone, Default)]
    struct ServerTelemetry {
        open_calls: Arc<AtomicUsize>,
        close_calls: Arc<AtomicUsize>,
        read_calls: Arc<AtomicUsize>,
        write_calls: Arc<AtomicUsize>,
        stat_calls: Arc<AtomicUsize>,
        fsync_calls: Arc<AtomicUsize>,
        statvfs_calls: Arc<AtomicUsize>,
        readdir_calls: Arc<AtomicUsize>,
        max_concurrent_reads: Arc<AtomicUsize>,
        active_reads: Arc<AtomicUsize>,
        blackhole_reads_remaining: Arc<AtomicUsize>,
        blackhole_stats_remaining: Arc<AtomicUsize>,
        read_delay_ms: Arc<AtomicU64>,
        write_delay_ms: Arc<AtomicU64>,
        read_cap_bytes: Arc<AtomicUsize>,
    }

    struct TestSftpState {
        files: StdMutex<HashMap<String, Vec<u8>>>,
        dirs: StdMutex<Vec<String>>,
        statvfs_map: StdMutex<HashMap<String, [u64; 11]>>,
        telemetry: ServerTelemetry,
    }

    struct AdvSftpHandler {
        state: Arc<TestSftpState>,
        next_id: u64,
        handles: HashMap<Vec<u8>, (String, bool)>, // (path, is_dir_sent)
    }

    impl AdvSftpHandler {
        fn ok_status(id: u32) -> Status {
            Status {
                id,
                status_code: StatusCode::Ok,
                error_message: String::from("Ok"),
                language_tag: String::from("en-US"),
            }
        }
    }

    impl russh_sftp::server::Handler for AdvSftpHandler {
        type Error = StatusCode;

        fn unimplemented(&self) -> Self::Error {
            StatusCode::OpUnsupported
        }

        async fn init(
            &mut self,
            _version: u32,
            _extensions: HashMap<String, String>,
        ) -> Result<Version, Self::Error> {
            let mut ver = Version::new();
            if !self.state.statvfs_map.lock().unwrap().is_empty() {
                ver.extensions
                    .insert(extensions::STATVFS.to_string(), String::from("2"));
            }
            Ok(ver)
        }

        async fn stat(&mut self, id: u32, path: SftpString) -> Result<Attrs, Self::Error> {
            self.state.telemetry.stat_calls.fetch_add(1, Ordering::SeqCst);
            let mut rem = self
                .state
                .telemetry
                .blackhole_stats_remaining
                .load(Ordering::SeqCst);
            while rem > 0 {
                match self
                    .state
                    .telemetry
                    .blackhole_stats_remaining
                    .compare_exchange_weak(rem, rem - 1, Ordering::SeqCst, Ordering::SeqCst)
                {
                    Ok(_) => {
                        tokio::time::sleep(Duration::from_secs(30)).await;
                        break;
                    }
                    Err(cur) => rem = cur,
                }
            }
            let p = path;
            let mut attrs = FileAttributes::empty();
            if p == "/" || p.is_empty() || self.state.dirs.lock().unwrap().iter().any(|d| d == &p) {
                attrs.permissions = Some(0o040_755);
                attrs.size = Some(0);
                return Ok(Attrs { id, attrs });
            }
            let files = self.state.files.lock().unwrap();
            if let Some(data) = files.get(&p) {
                attrs.permissions = Some(0o100_644);
                attrs.size = Some(data.len() as u64);
                Ok(Attrs { id, attrs })
            } else {
                Err(StatusCode::NoSuchFile)
            }
        }

        async fn lstat(&mut self, id: u32, path: SftpString) -> Result<Attrs, Self::Error> {
            self.stat(id, path).await
        }

        async fn fstat(&mut self, id: u32, handle: SftpHandle) -> Result<Attrs, Self::Error> {
            let Some((path, _)) = self.handles.get(handle.as_bytes()) else {
                return Err(StatusCode::Failure);
            };
            let files = self.state.files.lock().unwrap();
            let sz = files.get(path).map_or(0, Vec::len) as u64;
            let mut attrs = FileAttributes::empty();
            attrs.permissions = Some(0o100_644);
            attrs.size = Some(sz);
            Ok(Attrs { id, attrs })
        }

        async fn open(
            &mut self,
            id: u32,
            path: SftpString,
            pflags: OpenFlags,
            _attrs: FileAttributes,
        ) -> Result<SftpHandlePkt, Self::Error> {
            self.state.telemetry.open_calls.fetch_add(1, Ordering::SeqCst);
            let p = path;
            {
                let mut files = self.state.files.lock().unwrap();
                if pflags.contains(OpenFlags::CREATE)
                    && pflags.contains(OpenFlags::EXCLUDE)
                    && files.contains_key(&p)
                {
                    return Err(StatusCode::Failure);
                }
                if !files.contains_key(&p) {
                    if pflags.contains(OpenFlags::CREATE) {
                        files.insert(p.clone(), Vec::new());
                    } else {
                        return Err(StatusCode::NoSuchFile);
                    }
                } else if pflags.contains(OpenFlags::TRUNCATE) {
                    if let Some(v) = files.get_mut(&p) {
                        v.clear();
                    }
                }
            }
            self.next_id += 1;
            let h = format!("f{}", self.next_id).into_bytes();
            self.handles.insert(h.clone(), (p, false));
            Ok(SftpHandlePkt {
                id,
                handle: SftpHandle::from(h),
            })
        }

        async fn read(
            &mut self,
            id: u32,
            handle: SftpHandle,
            offset: u64,
            len: u32,
        ) -> Result<Data, Self::Error> {
            self.state.telemetry.read_calls.fetch_add(1, Ordering::SeqCst);
            let mut rem = self
                .state
                .telemetry
                .blackhole_reads_remaining
                .load(Ordering::SeqCst);
            while rem > 0 {
                match self
                    .state
                    .telemetry
                    .blackhole_reads_remaining
                    .compare_exchange_weak(rem, rem - 1, Ordering::SeqCst, Ordering::SeqCst)
                {
                    Ok(_) => {
                        tokio::time::sleep(Duration::from_secs(30)).await;
                        break;
                    }
                    Err(cur) => rem = cur,
                }
            }
            let cur = self.state.telemetry.active_reads.fetch_add(1, Ordering::SeqCst) + 1;
            self.state
                .telemetry
                .max_concurrent_reads
                .fetch_max(cur, Ordering::SeqCst);

            let delay_ms = self.state.telemetry.read_delay_ms.load(Ordering::Relaxed);
            if delay_ms > 0 {
                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
            }
            self.state.telemetry.active_reads.fetch_sub(1, Ordering::SeqCst);

            let Some((path, _)) = self.handles.get(handle.as_bytes()) else {
                return Err(StatusCode::Failure);
            };
            let files = self.state.files.lock().unwrap();
            let Some(payload) = files.get(path) else {
                return Err(StatusCode::NoSuchFile);
            };
            let off = offset as usize;
            if off >= payload.len() {
                return Err(StatusCode::Eof);
            }
            let cap = self.state.telemetry.read_cap_bytes.load(Ordering::Relaxed);
            let want = if cap > 0 {
                (len as usize).min(cap)
            } else {
                len as usize
            };
            let end = (off + want).min(payload.len());
            Ok(Data {
                id,
                data: payload[off..end].to_vec(),
            })
        }

        async fn write(
            &mut self,
            id: u32,
            handle: SftpHandle,
            offset: u64,
            data: Vec<u8>,
        ) -> Result<Status, Self::Error> {
            self.state.telemetry.write_calls.fetch_add(1, Ordering::SeqCst);
            let delay_ms = self.state.telemetry.write_delay_ms.load(Ordering::Relaxed);
            if delay_ms > 0 {
                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
            }
            let Some((path, _)) = self.handles.get(handle.as_bytes()) else {
                return Err(StatusCode::Failure);
            };
            let mut files = self.state.files.lock().unwrap();
            let entry = files.entry(path.clone()).or_default();
            let off = offset as usize;
            let end = off + data.len();
            if entry.len() < end {
                entry.resize(end, 0);
            }
            entry[off..end].copy_from_slice(&data);
            Ok(Self::ok_status(id))
        }

        async fn fsetstat(
            &mut self,
            id: u32,
            handle: SftpHandle,
            attrs: FileAttributes,
        ) -> Result<Status, Self::Error> {
            let Some((path, _)) = self.handles.get(handle.as_bytes()) else {
                return Err(StatusCode::Failure);
            };
            if let Some(sz) = attrs.size {
                let mut files = self.state.files.lock().unwrap();
                if let Some(v) = files.get_mut(path) {
                    v.resize(sz as usize, 0);
                }
            }
            Ok(Self::ok_status(id))
        }

        async fn setstat(
            &mut self,
            id: u32,
            path: SftpString,
            attrs: FileAttributes,
        ) -> Result<Status, Self::Error> {
            let p = path;
            if let Some(sz) = attrs.size {
                let mut files = self.state.files.lock().unwrap();
                let Some(v) = files.get_mut(&p) else {
                    return Err(StatusCode::NoSuchFile);
                };
                v.resize(sz as usize, 0);
            }
            Ok(Self::ok_status(id))
        }

        async fn close(&mut self, id: u32, handle: SftpHandle) -> Result<Status, Self::Error> {
            self.state.telemetry.close_calls.fetch_add(1, Ordering::SeqCst);
            self.handles.remove(handle.as_bytes());
            Ok(Self::ok_status(id))
        }

        async fn opendir(
            &mut self,
            id: u32,
            path: SftpString,
        ) -> Result<SftpHandlePkt, Self::Error> {
            let p = path;
            self.next_id += 1;
            let h = format!("d{}", self.next_id).into_bytes();
            self.handles.insert(h.clone(), (p, false));
            Ok(SftpHandlePkt {
                id,
                handle: SftpHandle::from(h),
            })
        }

        async fn readdir(&mut self, id: u32, handle: SftpHandle) -> Result<Name, Self::Error> {
            match self.handles.get_mut(handle.as_bytes()) {
                Some((dir_path, sent)) if !*sent => {
                    *sent = true;
                    self.state
                        .telemetry
                        .readdir_calls
                        .fetch_add(1, Ordering::SeqCst);
                    let dir_norm = if dir_path.is_empty() {
                        "/"
                    } else {
                        dir_path.as_str()
                    };
                    let prefix = if dir_norm == "/" {
                        String::from("/")
                    } else {
                        format!("{dir_norm}/")
                    };
                    let mut list = Vec::new();
                    let dirs = self.state.dirs.lock().unwrap();
                    for d in dirs.iter() {
                        if let Some(rest) = d.strip_prefix(&prefix) {
                            if !rest.is_empty() && !rest.contains('/') {
                                let mut attrs = FileAttributes::empty();
                                attrs.permissions = Some(0o040_755);
                                attrs.size = Some(0);
                                list.push(SftpFileEntry::new(rest.to_string(), attrs));
                            }
                        }
                    }
                    drop(dirs);
                    let files = self.state.files.lock().unwrap();
                    for (k, v) in files.iter() {
                        if let Some(rest) = k.strip_prefix(&prefix) {
                            if !rest.is_empty() && !rest.contains('/') {
                                let mut attrs = FileAttributes::empty();
                                attrs.permissions = Some(0o100_644);
                                attrs.size = Some(v.len() as u64);
                                list.push(SftpFileEntry::new(rest.to_string(), attrs));
                            }
                        }
                    }
                    Ok(Name { id, files: list })
                }
                _ => Err(StatusCode::Eof),
            }
        }

        async fn extended(
            &mut self,
            id: u32,
            request: String,
            data: Vec<u8>,
        ) -> Result<russh_sftp::protocol::Packet, Self::Error> {
            if request == extensions::FSYNC {
                self.state.telemetry.fsync_calls.fetch_add(1, Ordering::SeqCst);
                return Ok(Self::ok_status(id).into());
            }
            if request == extensions::STATVFS {
                self.state
                    .telemetry
                    .statvfs_calls
                    .fetch_add(1, Ordering::SeqCst);
                if data.len() < 4 {
                    return Err(StatusCode::BadMessage);
                }
                let plen = u32::from_be_bytes([data[0], data[1], data[2], data[3]]) as usize;
                if data.len() < 4 + plen {
                    return Err(StatusCode::BadMessage);
                }
                let qpath = String::from_utf8_lossy(&data[4..4 + plen]).to_string();
                let map = self.state.statvfs_map.lock().unwrap();
                let mut best: Option<(usize, [u64; 11])> = None;
                for (prefix, vals) in map.iter() {
                    let matches = if prefix == "/" {
                        qpath.starts_with('/')
                    } else {
                        qpath == *prefix
                            || (qpath.starts_with(prefix.as_str())
                                && qpath.as_bytes().get(prefix.len()) == Some(&b'/'))
                    };
                    if matches && best.is_none_or(|(l, _)| prefix.len() >= l) {
                        best = Some((prefix.len(), *vals));
                    }
                }
                let Some((_, fields)) = best else {
                    return Err(StatusCode::NoSuchFile);
                };
                let mut payload = Vec::with_capacity(88);
                for f in fields {
                    payload.extend_from_slice(&f.to_be_bytes());
                }
                return Ok(russh_sftp::protocol::ExtendedReply { id, data: payload }.into());
            }
            Err(StatusCode::OpUnsupported)
        }
    }

    struct MiniSshConn {
        state: Arc<TestSftpState>,
        channels: Arc<AsyncMutex<HashMap<ChannelId, Channel<Msg>>>>,
        session_handles: Arc<StdMutex<Vec<russh::server::Handle>>>,
        sftp_tasks: Arc<StdMutex<Vec<JoinHandle<()>>>>,
    }

    impl russh::server::Handler for MiniSshConn {
        type Error = russh::Error;

        async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
            if user == "tester" && password == "pw123" {
                Ok(Auth::Accept)
            } else {
                Ok(Auth::Reject {
                    proceed_with_methods: None,
                    partial_success: false,
                })
            }
        }

        async fn channel_open_session(
            &mut self,
            channel: Channel<Msg>,
            reply: ChannelOpenHandle,
            session: &mut Session,
        ) -> Result<(), Self::Error> {
            self.session_handles.lock().unwrap().push(session.handle());
            self.channels.lock().await.insert(channel.id(), channel);
            let _ = reply.accept().await;
            Ok(())
        }

        async fn subsystem_request(
            &mut self,
            channel_id: ChannelId,
            name: &str,
            session: &mut Session,
        ) -> Result<(), Self::Error> {
            if name == "sftp" {
                if let Some(ch) = self.channels.lock().await.remove(&channel_id) {
                    session.channel_success(channel_id)?;
                    let h = AdvSftpHandler {
                        state: self.state.clone(),
                        next_id: 0,
                        handles: HashMap::new(),
                    };
                    let sftp_jh = tokio::spawn(async move {
                        russh_sftp::server::run(ch.into_stream(), h).await;
                    });
                    self.sftp_tasks.lock().unwrap().push(sftp_jh);
                    return Ok(());
                }
            }
            session.channel_failure(channel_id)?;
            Ok(())
        }
    }

    struct TestServerHarness {
        rt: Runtime,
        port: u16,
        host_fp: String,
        state: Arc<TestSftpState>,
        conn_count: Arc<AtomicUsize>,
        session_handles: Arc<StdMutex<Vec<russh::server::Handle>>>,
        sftp_tasks: Arc<StdMutex<Vec<JoinHandle<()>>>>,
    }

    impl TestServerHarness {
        fn start(initial_files: Vec<(&str, Vec<u8>)>, swap_key_after_first: bool) -> Self {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .unwrap();

            let host_key_1 =
                PrivateKey::from(ssh_key::private::Ed25519Keypair::from_seed(&[0x42u8; 32]));
            let host_key_2 =
                PrivateKey::from(ssh_key::private::Ed25519Keypair::from_seed(&[0x99u8; 32]));
            let host_fp = host_key_1
                .public_key()
                .fingerprint(HashAlg::Sha256)
                .to_string();

            let mut srv_cfg_1 = russh::server::Config::default();
            srv_cfg_1.keys.push(host_key_1);
            let srv_cfg_1 = Arc::new(srv_cfg_1);

            let mut srv_cfg_2 = russh::server::Config::default();
            srv_cfg_2.keys.push(host_key_2);
            let srv_cfg_2 = Arc::new(srv_cfg_2);

            let mut files_map = HashMap::new();
            for (k, v) in initial_files {
                files_map.insert(k.to_string(), v);
            }
            let state = Arc::new(TestSftpState {
                files: StdMutex::new(files_map),
                dirs: StdMutex::new(Vec::new()),
                statvfs_map: StdMutex::new(HashMap::new()),
                telemetry: ServerTelemetry::default(),
            });

            let conn_count = Arc::new(AtomicUsize::new(0));
            let session_handles = Arc::new(StdMutex::new(Vec::new()));
            let sftp_tasks = Arc::new(StdMutex::new(Vec::new()));

            let port = rt.block_on(async {
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let p = listener.local_addr().unwrap().port();
                let cnt = conn_count.clone();
                let handles = session_handles.clone();
                let tasks = sftp_tasks.clone();
                let st = state.clone();
                let c1 = srv_cfg_1.clone();
                let c2 = srv_cfg_2.clone();

                tokio::spawn(async move {
                    while let Ok((stream, _)) = listener.accept().await {
                        let idx = cnt.fetch_add(1, Ordering::SeqCst);
                        let cfg = if swap_key_after_first && idx >= 1 {
                            c2.clone()
                        } else {
                            c1.clone()
                        };
                        let h_ref = handles.clone();
                        let t_ref = tasks.clone();
                        let st_ref = st.clone();
                        tokio::spawn(async move {
                            let handler = MiniSshConn {
                                state: st_ref,
                                channels: Arc::new(AsyncMutex::new(HashMap::new())),
                                session_handles: h_ref,
                                sftp_tasks: t_ref,
                            };
                            let _ = russh::server::run_stream(cfg, stream, handler).await;
                        });
                    }
                });
                p
            });

            Self {
                rt,
                port,
                host_fp,
                state,
                conn_count,
                session_handles,
                sftp_tasks,
            }
        }

        fn make_config(&self) -> SftpConfig {
            let mut cfg = SftpConfig::new(
                "127.0.0.1",
                self.port,
                "tester",
                SftpAuth::Password(SecretString::new("pw123")),
                HostKeyPolicy::PinSha256(self.host_fp.clone()),
            );
            cfg.operation_timeout = Duration::from_secs(5);
            cfg.connect_timeout = Duration::from_secs(5);
            cfg.prewarm_data_session = false;
            cfg
        }

        fn kill_all_sessions(&self) {
            self.rt.block_on(async {
                let to_kill: Vec<_> = self.session_handles.lock().unwrap().drain(..).collect();
                for h in to_kill {
                    let _ = h
                        .disconnect(
                            russh::Disconnect::ConnectionLost,
                            "simulated network drop".into(),
                            "en".into(),
                        )
                        .await;
                }
                let mut tasks = self.sftp_tasks.lock().unwrap();
                for t in tasks.drain(..) {
                    t.abort();
                }
            });
            std::thread::sleep(Duration::from_millis(80));
        }
    }

    #[test]
    fn sftp_transparently_reconnects_after_forced_server_disconnect() {
        let srv = TestServerHarness::start(
            vec![("/hello.txt", b"Auto-Reconnect Survived Drop!".to_vec())],
            false,
        );
        let backend = SftpBackend::connect(srv.make_config()).unwrap();
        assert_eq!(srv.conn_count.load(Ordering::SeqCst), 1);

        // First read lazily spins up a separate Data TCP session (conn #2)!
        let mut buf = [0u8; 64];
        let n = backend.read_at("/hello.txt", 0, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"Auto-Reconnect Survived Drop!");
        assert_eq!(
            srv.conn_count.load(Ordering::SeqCst),
            2,
            "expected separate Metadata TCP + Data TCP connections"
        );

        // Abruptly sever ALL active SSH sessions (both Metadata & Data)!
        srv.kill_all_sessions();

        // Subsequent data read AND metadata list_dir MUST transparently reconnect and succeed!
        let mut buf2 = [0u8; 64];
        let n2 = backend.read_at("/hello.txt", 0, &mut buf2).unwrap();
        assert_eq!(&buf2[..n2], b"Auto-Reconnect Survived Drop!");
        assert!(
            srv.conn_count.load(Ordering::SeqCst) >= 3,
            "expected fresh Data TCP reconnect"
        );
        assert!(backend.reconnect_count() >= 1);

        let entries = backend.list_dir("/").unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "hello.txt");
    }

    #[test]
    fn dual_plane_keeps_metadata_fast_while_data_lane_is_saturated_and_recovers_on_timeout() {
        let big: Vec<u8> = (0..(1024 * 1024))
            .map(|i| ((i * 13 + 5) % 251) as u8)
            .collect();
        let srv = TestServerHarness::start(vec![("/big.bin", big.clone())], false);

        let mut cfg = srv.make_config();
        cfg.data_connections = 1;
        cfg.meta_timeout = Duration::from_millis(600);
        cfg.stall_timeout = Duration::from_millis(600);
        let backend = Arc::new(SftpBackend::connect(cfg).unwrap());

        // 1. Black-hole ONLY the first DATA read (deterministically hangs Data TCP #1, then
        //    fresh Data TCP #2 succeeds immediately upon timeout discard & reconnect!).
        srv.state
            .telemetry
            .blackhole_reads_remaining
            .store(1, Ordering::SeqCst);

        let b_reader = backend.clone();
        let reader_jh = std::thread::spawn(move || {
            let mut out = vec![0u8; 64 * 1024];
            b_reader.read_at("/big.bin", 0, &mut out)
        });

        // Give the data read 80ms to enter the black-holed Data TCP lane.
        std::thread::sleep(Duration::from_millis(80));

        // Metadata `stat` and `list_dir` MUST complete immediately (<250ms) on the separate
        // Metadata TCP session despite the Data lane being completely hung!
        let meta_start = Instant::now();
        let st = backend.stat("/big.bin").unwrap();
        assert_eq!(st.size, big.len() as u64);
        let dir = backend.list_dir("/").unwrap();
        assert_eq!(dir.len(), 1);
        assert!(
            meta_start.elapsed() < Duration::from_millis(300),
            "metadata lane stalled behind hung data lane: {:?}",
            meta_start.elapsed()
        );

        // Reader times out at ~600ms, immediately discards Data TCP #1, dials Data TCP #2, and succeeds!
        let n = reader_jh.join().unwrap().unwrap();
        assert_eq!(n, 64 * 1024);
        assert!(
            backend.reconnect_count() >= 1,
            "timed-out Data session must be immediately discarded and reconnected"
        );
        assert!(
            srv.conn_count.load(Ordering::SeqCst) >= 3,
            "expected Meta TCP #1 + hung Data TCP #2 + recovered Data TCP #3"
        );

        // 2. Also verify Metadata lane timeout immediately discards & reconnects Meta TCP!
        let conns_before_meta_timeout = srv.conn_count.load(Ordering::SeqCst);
        srv.state
            .telemetry
            .blackhole_stats_remaining
            .store(1, Ordering::SeqCst);
        let st2 = backend.stat("/big.bin").unwrap();
        assert_eq!(st2.size, big.len() as u64);
        assert!(
            srv.conn_count.load(Ordering::SeqCst) > conns_before_meta_timeout,
            "timed-out Metadata session must immediately discard & dial a fresh Meta TCP connection"
        );
    }

    #[test]
    fn concurrent_data_reads_scale_across_multiple_independent_data_tcp_sessions() {
        let payload: Vec<u8> = (0..(512 * 1024))
            .map(|i| ((i * 19 + 3) % 251) as u8)
            .collect();
        let srv = TestServerHarness::start(vec![("/stream.bin", payload.clone())], false);
        srv.state.telemetry.read_delay_ms.store(40, Ordering::SeqCst);

        let mut cfg = srv.make_config();
        cfg.data_connections = 3;
        cfg.pool_size = 4;
        let backend = Arc::new(SftpBackend::connect(cfg).unwrap());
        assert_eq!(srv.conn_count.load(Ordering::SeqCst), 1); // Metadata TCP only so far

        // Launch 3 concurrent reads simultaneously -> should lazily spin up 2-3 Data TCP lanes!
        let mut threads = Vec::new();
        for idx in 0..3u64 {
            let b = backend.clone();
            let exp = payload.clone();
            threads.push(std::thread::spawn(move || {
                let mut buf = vec![0u8; 64 * 1024];
                let off = idx * 64 * 1024;
                let n = b.read_at("/stream.bin", off, &mut buf).unwrap();
                assert_eq!(n, 64 * 1024);
                assert_eq!(&buf[..], &exp[off as usize..(off as usize + n)]);
            }));
        }
        for t in threads {
            t.join().unwrap();
        }
        assert!(
            srv.conn_count.load(Ordering::SeqCst) >= 3,
            "expected Metadata TCP + >=2 concurrent Data TCP sessions, got {}",
            srv.conn_count.load(Ordering::SeqCst)
        );
    }

    #[test]
    fn persistent_write_handle_coalesces_pipelines_and_avoids_per_write_open_close_fsync() {
        let srv = TestServerHarness::start(vec![], false);
        let backend = SftpBackend::connect(srv.make_config()).unwrap();

        let total_size = 512 * 1024; // 512 KiB written in 32 small 16 KiB calls!
        let expected: Vec<u8> = (0..total_size)
            .map(|i| ((i * 29 + 11) % 251) as u8)
            .collect();

        let _ = backend.create_file("/upload.bin").unwrap();
        let stats_before_writes = srv.state.telemetry.stat_calls.load(Ordering::SeqCst);

        for (idx, chunk) in expected.chunks(16 * 1024).enumerate() {
            let off = (idx * 16 * 1024) as u64;
            let md = backend.write_at("/upload.bin", off, chunk).unwrap();
            assert_eq!(md.size, off + chunk.len() as u64);
        }

        // Random-offset patch inside the still-open handle (tests ordering & overlap drain!)
        let patch = b"PIPELINED-RANDOM-PATCH-2026";
        let _ = backend.write_at("/upload.bin", 1234, patch).unwrap();
        let mut expected_patched = expected.clone();
        expected_patched[1234..1234 + patch.len()].copy_from_slice(patch);

        // Flush + close handle (as VeloVfs::flush / VeloVfs::cleanup does)
        let flushed = backend.flush_file("/upload.bin").unwrap().unwrap();
        assert_eq!(flushed.size, total_size as u64);
        backend.close_file("/upload.bin").unwrap();

        // Verify byte-for-byte server integrity
        let on_server = srv.state.files.lock().unwrap().get("/upload.bin").unwrap().clone();
        assert_eq!(on_server, expected_patched);

        // Verify algorithmic efficiency invariants:
        // - Exactly ONE `SSH_FXP_OPEN` (from `create_file`, reused across all 33 writes!)
        // - Exactly ONE `SSH_FXP_CLOSE` (from `close_file`)
        // - ZERO extra `SSH_FXP_STAT` RPCs during the 33 writes!
        // - ZERO `fsync@openssh.com` RPCs!
        // - Coalesced 32x 16 KiB contiguous writes into ~8x 64 KiB wire packets (+ 1 patch = 9 writes)!
        assert_eq!(srv.state.telemetry.open_calls.load(Ordering::SeqCst), 1);
        assert_eq!(srv.state.telemetry.close_calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            srv.state.telemetry.stat_calls.load(Ordering::SeqCst),
            stats_before_writes
        );
        assert_eq!(srv.state.telemetry.fsync_calls.load(Ordering::SeqCst), 0);
        let wire_writes = srv.state.telemetry.write_calls.load(Ordering::SeqCst);
        assert!(
            wire_writes <= 12,
            "expected contiguous write coalescing into <=12 packets, got {wire_writes}"
        );
    }

    #[test]
    fn persistent_read_handle_and_raw_pipelining_reuses_handle_across_chunks() {
        let payload: Vec<u8> = (0..(2 * 1024 * 1024))
            .map(|i| ((i * 7 + 3) % 251) as u8)
            .collect();
        let srv = TestServerHarness::start(vec![("/video.mkv", payload.clone())], false);
        // Simulate 32 KiB server read cap & 5ms delay per read packet to verify concurrent pipelining!
        srv.state
            .telemetry
            .read_cap_bytes
            .store(32 * 1024, Ordering::SeqCst);
        srv.state.telemetry.read_delay_ms.store(5, Ordering::SeqCst);

        let mut cfg = srv.make_config();
        cfg.data_connections = 1; // pin to 1 Data lane to verify handle reuse
        cfg.read_pipeline_depth = 32;
        let backend = SftpBackend::connect(cfg).unwrap();

        // Read 2 MiB in 4 consecutive 512 KiB chunks
        let mut reconstructed = Vec::with_capacity(payload.len());
        let t0 = Instant::now();
        for chunk_idx in 0..4u64 {
            let mut buf = vec![0u8; 512 * 1024];
            let n = backend
                .read_at("/video.mkv", chunk_idx * 512 * 1024, &mut buf)
                .unwrap();
            assert_eq!(n, 512 * 1024);
            reconstructed.extend_from_slice(&buf);
        }
        let elapsed = t0.elapsed();

        assert_eq!(reconstructed, payload);
        // All 4 chunk reads MUST have reused the single cached open read handle!
        assert_eq!(
            srv.state.telemetry.open_calls.load(Ordering::SeqCst),
            1,
            "expected persistent read handle reuse across chunks"
        );
        // Without pipelining, 64 sequential 32 KiB reads * 5ms = 320ms+; with pipelining
        // the server processes many reads in parallel!
        assert!(
            srv.state.telemetry.read_calls.load(Ordering::SeqCst) >= 64,
            "expected 32 KiB capped server reads"
        );
        assert!(
            elapsed < Duration::from_secs(3),
            "pipelined read took unexpectedly long: {elapsed:?}"
        );
    }

    #[test]
    fn blocks_split_session_mitm_if_server_key_changes_on_data_connection() {
        // Server swaps host key starting on TCP connection #2 (when Data lane connects)!
        let srv = TestServerHarness::start(vec![("/secret.txt", b"top-secret".to_vec())], true);

        // Even under TrustOnFirstUse (where conn #1 recorded key #1), conn #2 presenting key #2
        // MUST be hard-blocked!
        let kh = std::env::temp_dir().join(format!(
            "velomount_split_mitm_{}.txt",
            winfsp_dl::now_filetime()
        ));
        let _ = std::fs::remove_file(&kh);

        let mut cfg = SftpConfig::new(
            "127.0.0.1",
            srv.port,
            "tester",
            SftpAuth::Password(SecretString::new("pw123")),
            HostKeyPolicy::TrustOnFirstUse { path: kh.clone() },
        );
        cfg.operation_timeout = Duration::from_secs(5);
        cfg.connect_timeout = Duration::from_secs(5);

        // Conn #1 (Metadata) succeeds and pins key #1
        let backend = SftpBackend::connect(cfg).unwrap();

        // Conn #2 (Data lane) gets swapped key #2 -> MUST return PermissionDenied!
        let mut buf = [0u8; 32];
        assert_eq!(
            backend.read_at("/secret.txt", 0, &mut buf).err(),
            Some(BackendError::PermissionDenied),
            "split-session MITM on Data TCP connection must be hard-blocked"
        );

        let _ = std::fs::remove_file(&kh);
    }

    #[test]
    fn prewarm_data_session_warms_first_data_lane_in_background() {
        let srv = TestServerHarness::start(vec![("/ready.txt", b"instant".to_vec())], false);
        let cfg = srv.make_config().with_prewarm_data_session(true);
        let backend = SftpBackend::connect(cfg).unwrap();

        // Wait briefly for the background pre-warm task to finish opening Data TCP #1.
        let deadline = Instant::now() + Duration::from_secs(3);
        while srv.conn_count.load(Ordering::SeqCst) < 2 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(
            srv.conn_count.load(Ordering::SeqCst),
            2,
            "expected Metadata TCP + 1 pre-warmed Data TCP session before first read_at"
        );

        let mut buf = [0u8; 16];
        let n = backend.read_at("/ready.txt", 0, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"instant");
        // First read_at reused the pre-warmed Data TCP #1 without dialing a 3rd connection!
        assert_eq!(srv.conn_count.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn aes256_gcm_negotiated_by_default_and_chacha20_in_low_spec_mode() {
        let srv = TestServerHarness::start(vec![("/probe.txt", b"cipher-ok".to_vec())], false);

        // 1. Default mode MUST negotiate hardware-accelerated `aes256-gcm@openssh.com` first!
        let std_backend = SftpBackend::connect(srv.make_config()).unwrap();
        assert_eq!(
            std_backend.negotiated_cipher().as_deref(),
            Some("aes256-gcm@openssh.com"),
            "standard mode must prioritize aes256-gcm@openssh.com"
        );
        drop(std_backend);

        // 2. Low-Spec Server Mode MUST negotiate `chacha20-poly1305@openssh.com` first,
        //    suppress background pre-warm, and restrict Data TCP pool to 1 lane!
        let conns_before = srv.conn_count.load(Ordering::SeqCst);
        let low_cfg = srv
            .make_config()
            .with_prewarm_data_session(true) // even if true, low_spec_server suppresses idle prewarm
            .with_data_connections(4)
            .with_low_spec_server(true);
        let low_backend = Arc::new(SftpBackend::connect(low_cfg).unwrap());
        assert_eq!(
            low_backend.negotiated_cipher().as_deref(),
            Some("chacha20-poly1305@openssh.com"),
            "low-spec server mode must prioritize chacha20-poly1305@openssh.com"
        );
        std::thread::sleep(Duration::from_millis(60));
        assert_eq!(
            srv.conn_count.load(Ordering::SeqCst) - conns_before,
            1,
            "low-spec mode must not open idle pre-warmed Data TCP connections"
        );

        let mut buf = [0u8; 16];
        let n = low_backend.read_at("/probe.txt", 0, &mut buf).unwrap();
        assert_eq!(&buf[..n], b"cipher-ok");
        assert_eq!(
            srv.conn_count.load(Ordering::SeqCst) - conns_before,
            2,
            "low-spec mode must open at most 1 Data TCP session (+ 1 Metadata TCP)"
        );
    }

    #[test]
    fn sftp_multivolume_discovery_and_zero_byte_vfs_disk_full_blocking() {
        use crate::vfs::{VeloVfs, VeloVfsConfig};
        use winfsp_dl::{
            CreateRequest, FileSystem, FspPath, NtStatus, FILE_ATTRIBUTE_NORMAL,
            FILE_NON_DIRECTORY_FILE,
        };

        const GIB: u64 = 1024 * 1024 * 1024;
        const TIB: u64 = 1024 * GIB;
        let mk_statvfs = |total: u64, free: u64, fsid: u64| -> [u64; 11] {
            let blk = 4096u64;
            [blk, blk, total / blk, free / blk, free / blk, 1_000_000, 900_000, 900_000, fsid, 0, 255]
        };

        let srv = TestServerHarness::start(vec![], false);
        {
            let mut dirs = srv.state.dirs.lock().unwrap();
            dirs.extend(
                [
                    "/Media",
                    "/Backup",
                    "/SmallVol",
                    "/mnt",
                    "/mnt/ext_drive",
                    "/@eaDir",
                    "/#recycle",
                ]
                .into_iter()
                .map(String::from),
            );
            let mut svm = srv.state.statvfs_map.lock().unwrap();
            // Synology DSM `/dev/md0` root: 7.81 GiB total, 5.90 GiB free
            svm.insert(String::from("/"), mk_statvfs(8_385_923_645, 6_335_076_762, 1));
            // Volume 1 (shared by `/Media` & `/Backup`): 16 TiB total, 8 TiB free
            svm.insert(String::from("/Media"), mk_statvfs(16 * TIB, 8 * TIB, 2));
            svm.insert(String::from("/Backup"), mk_statvfs(16 * TIB, 8 * TIB, 2));
            // Volume 2 (`/SmallVol`): 100 GiB total, 40 GiB free
            svm.insert(String::from("/SmallVol"), mk_statvfs(100 * GIB, 40 * GIB, 3));
            // Depth-2 external drive under OS-hosted `/mnt`: 4 TiB total, 2 TiB free
            svm.insert(String::from("/mnt/ext_drive"), mk_statvfs(4 * TIB, 2 * TIB, 4));
        }

        let backend = Arc::new(SftpBackend::connect(srv.make_config()).unwrap());
        let vfs = VeloVfs::new(backend.clone(), VeloVfsConfig::default()).unwrap();

        // 1. VFS GetVolumeInfo reports deduplicated multi-volume total (NOT 7.81 GiB / 5.90 GiB!)
        let vol = vfs.get_volume_info().unwrap();
        assert_eq!(vol.total_size, 20 * TIB + 100 * GIB);
        assert_eq!(vol.free_size, 10 * TIB + 40 * GIB);

        let report = vfs.volume_space_report(false).unwrap();
        assert_eq!(report.volumes.len(), 3);
        assert_eq!(report.volumes[0].paths, vec!["/Backup", "/Media"]);
        assert_eq!(report.volumes[1].paths, vec!["/SmallVol"]);
        assert_eq!(report.volumes[2].paths, vec!["/mnt/ext_drive"]);

        // 2. Zero-byte pre-allocation DiskFull blocking on `/SmallVol` (40 GiB free < 80 GiB file!)
        let opens_before = srv.state.telemetry.open_calls.load(Ordering::SeqCst);
        let w_small_huge: Vec<u16> = r"\SmallVol\huge_80gb.mkv".encode_utf16().collect();
        let p_small_huge = FspPath::from_u16_slice(&w_small_huge);
        let create_err = vfs
            .create(
                &p_small_huge,
                CreateRequest {
                    create_options: FILE_NON_DIRECTORY_FILE,
                    granted_access: 0,
                    file_attributes: FILE_ATTRIBUTE_NORMAL,
                    allocation_size: 80 * GIB,
                    security_descriptor: None,
                },
            )
            .err();
        assert_eq!(
            create_err,
            Some(NtStatus::DISK_FULL),
            "80 GiB pre-allocation into 40 GiB-free volume must fail immediately with DISK_FULL"
        );
        assert_eq!(
            srv.state.telemetry.open_calls.load(Ordering::SeqCst),
            opens_before,
            "rejected create must NOT open or create a remote file"
        );

        // 3. Windows Explorer pattern: `Create(alloc=0)` -> `SetFileSize(80 GiB, alloc=true)`
        let w_small_setlen: Vec<u16> = r"\SmallVol\huge_alloc.mkv".encode_utf16().collect();
        let p_small_setlen = FspPath::from_u16_slice(&w_small_setlen);
        let (ctx, _) = vfs
            .create(
                &p_small_setlen,
                CreateRequest {
                    create_options: FILE_NON_DIRECTORY_FILE,
                    granted_access: 0,
                    file_attributes: FILE_ATTRIBUTE_NORMAL,
                    allocation_size: 0,
                    security_descriptor: None,
                },
            )
            .unwrap();
        assert_eq!(
            vfs.set_file_size(&ctx, 80 * GIB, true).err(),
            Some(NtStatus::DISK_FULL),
            "SetAllocationSize exceeding target volume free space must fail with DISK_FULL at 0 bytes"
        );
        vfs.close(ctx);

        // 4. Accidentally dropping 80 GiB straight into OS root `/` (5.90 GiB free) is ALSO blocked!
        let w_root_huge: Vec<u16> = r"\accidental_root_80gb.iso".encode_utf16().collect();
        let p_root_huge = FspPath::from_u16_slice(&w_root_huge);
        assert_eq!(
            vfs.create(
                &p_root_huge,
                CreateRequest {
                    create_options: FILE_NON_DIRECTORY_FILE,
                    granted_access: 0,
                    file_attributes: FILE_ATTRIBUTE_NORMAL,
                    allocation_size: 80 * GIB,
                    security_descriptor: None,
                },
            )
            .err(),
            Some(NtStatus::DISK_FULL),
            "oversized copy directly into small OS root partition must be blocked"
        );

        // 5. Same 80 GiB file into `/Media` (8 TiB free!) succeeds with 0 extra statvfs!
        let w_media_ok: Vec<u16> = r"\Media\movie_80gb.mkv".encode_utf16().collect();
        let p_media_ok = FspPath::from_u16_slice(&w_media_ok);
        let (ok_ctx, _) = vfs
            .create(
                &p_media_ok,
                CreateRequest {
                    create_options: FILE_NON_DIRECTORY_FILE,
                    granted_access: 0,
                    file_attributes: FILE_ATTRIBUTE_NORMAL,
                    allocation_size: 80 * GIB,
                    security_descriptor: None,
                },
            )
            .unwrap();
        vfs.close(ok_ctx);

        // 6. Verify `map_sftp_err` maps server-side no-space/quota failures to `BackendError::DiskFull`
        for msg in [
            "No space left on device",
            "Disk full while writing",
            "Disk quota exceeded",
        ] {
            let mapped = map_sftp_err(russh_sftp::client::error::Error::Status(Status {
                id: 1,
                status_code: StatusCode::Failure,
                error_message: msg.to_string(),
                language_tag: String::from("en"),
            }));
            assert_eq!(mapped, BackendError::DiskFull);
        }

        // 7. Verify fast steady-state refresh issues 0 `readdir` calls and only 1 probe per unique volume
        {
            let mut guard = backend.transport.space_state.lock().unwrap();
            guard.cached_report = None; // simulate 30s TTL expiry while keeping `discovered = true`
        }
        let readdir_before = srv.state.telemetry.readdir_calls.load(Ordering::SeqCst);
        let statvfs_before = srv.state.telemetry.statvfs_calls.load(Ordering::SeqCst);
        let refreshed = backend.volume_space_report().unwrap();
        assert_eq!(refreshed.volumes.len(), 3);
        assert_eq!(
            srv.state.telemetry.readdir_calls.load(Ordering::SeqCst),
            readdir_before,
            "steady-state 30s refresh must perform ZERO readdir calls (protects sleeping HDDs)"
        );
        assert!(
            srv.state.telemetry.statvfs_calls.load(Ordering::SeqCst) - statvfs_before <= 4,
            "steady-state refresh must only probe unique volume representatives"
        );
    }
}
