// Copyright 2026 VeloMount Contributors
// SPDX-License-Identifier: Apache-2.0

//! Pure-Rust User-Space `SMB 2.1 / 3.0 / 3.0.2` (`MS-SMB2` + `MS-NLMP` NTLMv2 + SPNEGO)
//! `StorageBackend` built strictly under `#![forbid(unsafe_code)]` with zero external C/GPL libraries.
//!
//! Why User-Space SMB2/3 in VeloMount:
//! 1. **Non-445 Custom Port Support** (e.g. `192.168.0.11:4450` over port-forwarding, Docker, or VPN,
//!    which Windows' built-in kernel SMB client hardcodes to TCP 445 and refuses to mount).
//! 2. **Multi-Account Isolation**: Mount multiple shares on the *same* NAS/Samba IP under different
//!    usernames simultaneously without hitting Windows' `"multiple connections to a server or shared
//!    resource by the same user, using more than one user name, are not allowed"` error (`1219`).
//! 3. **Explorer Freeze Immunity**: Enforces strict user-space socket timeouts + `IoSemaphore` +
//!    `ChunkCache` so a stalled VPN/NAS SMB link never locks up the entire Windows desktop shell.
//! 4. **Direct Byte-Offset Random I/O (`WriteStrategy::DirectRandomWrite`)**: Native `SMB2 READ` &
//!    `SMB2 WRITE` with Large-MTU Multi-Credit support + mandatory `HMAC-SHA256` (SMB 2.x) and
//!    `AES-128-CMAC` (`SP800-108` KDF, SMB 3.0/3.0.2) packet signing.

use aes::cipher::{BlockCipherEncrypt, KeyInit};
use aes::Aes128;
use hmac::{Hmac, KeyInit as HmacKeyInit, Mac};
use md5::Md5;
use sha2::Sha256;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::runtime::Runtime;
use tokio::sync::Mutex as AsyncMutex;
use tokio::time::timeout;
use winfsp_dl::now_filetime;

use crate::backend::{
    BackendError, BackendResult, BackendSpace, EntryKind, RemoteEntry, RemoteMetadata,
    StorageBackend, WriteStrategy,
};
use crate::security::{
    check_remote_entry_name, normalize_base_root, EntryNameCheck, SecretString,
};
use crate::volume_space::SPACE_CACHE_TTL;

type HmacMd5 = Hmac<Md5>;
type HmacSha256 = Hmac<Sha256>;

const SMB2_MAGIC: [u8; 4] = [0xFE, b'S', b'M', b'B'];
const SMB2_HDR_LEN: usize = 64;

const CMD_NEGOTIATE: u16 = 0x0000;
const CMD_SESSION_SETUP: u16 = 0x0001;
const CMD_TREE_CONNECT: u16 = 0x0003;
const CMD_CREATE: u16 = 0x0005;
const CMD_CLOSE: u16 = 0x0006;
const CMD_FLUSH: u16 = 0x0007;
const CMD_READ: u16 = 0x0008;
const CMD_WRITE: u16 = 0x0009;
const CMD_QUERY_DIRECTORY: u16 = 0x000E;
const CMD_QUERY_INFO: u16 = 0x0010;
const CMD_SET_INFO: u16 = 0x0011;

const SMB2_FLAGS_SIGNED: u32 = 0x0000_0008;
const SMB2_GLOBAL_CAP_LARGE_MTU: u32 = 0x0000_0004;

const STATUS_SUCCESS: u32 = 0x0000_0000;
const STATUS_MORE_PROCESSING_REQUIRED: u32 = 0xC000_0016;
const STATUS_NO_MORE_FILES: u32 = 0x8000_0006;
const STATUS_END_OF_FILE: u32 = 0xC000_0011;

const FILE_ATTRIBUTE_READONLY_BIT: u32 = 0x0000_0001;
const FILE_ATTRIBUTE_DIRECTORY_BIT: u32 = 0x0000_0010;
const FILE_ATTRIBUTE_NORMAL_BIT: u32 = 0x0000_0080;

// DesiredAccess masks
const FILE_READ_DATA: u32 = 0x0000_0001;
const FILE_LIST_DIRECTORY: u32 = 0x0000_0001;
const FILE_WRITE_DATA: u32 = 0x0000_0002;
const FILE_APPEND_DATA: u32 = 0x0000_0004;
const FILE_READ_ATTRIBUTES: u32 = 0x0000_0080;
const FILE_WRITE_ATTRIBUTES: u32 = 0x0000_0100;
const DELETE_ACCESS: u32 = 0x0001_0000;
const READ_CONTROL: u32 = 0x0002_0000;
const SYNCHRONIZE: u32 = 0x0010_0000;

const SHARE_ALL: u32 = 0x0000_0007; // READ | WRITE | DELETE

// CreateDisposition
const FILE_OPEN: u32 = 0x0000_0001;
const FILE_CREATE: u32 = 0x0000_0002;
#[allow(dead_code)]
const FILE_OVERWRITE_IF: u32 = 0x0000_0005;

// CreateOptions
const FILE_DIRECTORY_FILE: u32 = 0x0000_0001;
const FILE_NON_DIRECTORY_FILE: u32 = 0x0000_0040;

const MAX_SMB_PACKET_BYTES: usize = 8 * 1024 * 1024;

/// Configuration for [`SmbBackend`].
#[derive(Clone, Debug)]
pub struct SmbConfig {
    pub host: String,
    /// SMB TCP port (default `445`, or any custom port such as `4450`).
    pub port: u16,
    /// Share name on the SMB server (e.g. `"veloshare"`, `"public"`).
    pub share: String,
    /// Optional subpath inside `share` (default `"/"`).
    pub remote_root: String,
    pub username: String,
    pub password: SecretString,
    /// Optional Windows/AD workgroup or domain name (default `""`).
    pub domain: String,
    pub io_timeout: Duration,
}

impl SmbConfig {
    pub fn new(
        host: impl Into<String>,
        port: u16,
        share: impl Into<String>,
        username: impl Into<String>,
        password: impl Into<SecretString>,
    ) -> Self {
        Self {
            host: host.into(),
            port: if port == 0 { 445 } else { port },
            share: share.into(),
            remote_root: String::from("/"),
            username: username.into(),
            password: password.into(),
            domain: String::new(),
            io_timeout: Duration::from_secs(20),
        }
    }

    pub fn with_remote_root(mut self, root: impl Into<String>) -> Self {
        self.remote_root = root.into();
        self
    }

    pub fn with_domain(mut self, domain: impl Into<String>) -> Self {
        self.domain = domain.into();
        self
    }
}

#[derive(Clone, Copy)]
enum SigningMode {
    None,
    HmacSha256([u8; 16]),
    Aes128Cmac([u8; 16]),
}

struct RetainedHandle {
    smb_path: String,
    fid: [u8; 16],
    md: RemoteMetadata,
}

struct SmbSession {
    stream: TcpStream,
    dialect: u16,
    large_mtu: bool,
    session_id: u64,
    tree_id: u32,
    next_msg_id: u64,
    signing: SigningMode,
    max_read: usize,
    max_write: usize,
    retained_write: Option<RetainedHandle>,
    retained_read: Option<RetainedHandle>,
}

/// Pure-Rust `SMB 2.1 / 3.0.2` `StorageBackend` (`WriteStrategy::DirectRandomWrite`).
pub struct SmbBackend {
    cfg: SmbConfig,
    base_root: String,
    rt: Runtime,
    meta_sess: AsyncMutex<Option<SmbSession>>,
    data_sess: AsyncMutex<Option<SmbSession>>,
    space_cache: Mutex<Option<(Instant, BackendSpace)>>,
}

impl SmbBackend {
    /// Connects to `host:port`, negotiates SMB 2.1 / 3.0.2, authenticates via NTLMv2 (`SPNEGO`),
    /// connects to `\\host\share`, and verifies `remote_root` exists.
    pub fn connect(mut cfg: SmbConfig) -> BackendResult<Self> {
        cfg.host = cfg.host.trim().to_string();
        cfg.share = cfg
            .share
            .trim()
            .trim_matches(|c| c == '/' || c == '\\')
            .to_string();
        if cfg.host.is_empty() || cfg.share.is_empty() {
            return Err(BackendError::InvalidPath);
        }
        if cfg.port == 0 {
            cfg.port = 445;
        }
        let base_root = normalize_base_root(&cfg.remote_root)?;

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("velomount-smb-io")
            .enable_all()
            .build()
            .map_err(|e| BackendError::Io(format!("failed creating SMB Tokio runtime: {e}")))?;

        let init_sess = rt.block_on(dial_and_setup_smb_tree(&cfg))?;

        let backend = Self {
            cfg,
            base_root,
            rt,
            meta_sess: AsyncMutex::new(Some(init_sess)),
            data_sess: AsyncMutex::new(None),
            space_cache: Mutex::new(None),
        };

        // Verify configured `base_root` exists inside the share
        let root_md = backend.stat("/")?;
        if !root_md.is_dir() {
            return Err(BackendError::NotADirectory);
        }
        Ok(backend)
    }

    pub fn negotiated_dialect(&self) -> u16 {
        self.rt.block_on(async {
            self.meta_sess
                .lock()
                .await
                .as_ref()
                .map(|s| s.dialect)
                .unwrap_or(0x0210)
        })
    }

    /// Converts a VFS relative path (`"/"` or `"/Docs/Report.pdf"`) into a Share-relative
    /// Windows backslash path WITHOUT leading backslash (`""` for share root, `"Docs\\Report.pdf"`).
    fn to_share_backslash_path(&self, rel_path: &str) -> BackendResult<String> {
        if rel_path.is_empty()
            || !rel_path.starts_with('/')
            || rel_path.contains('\0')
            || rel_path.contains('\\')
        {
            return Err(BackendError::InvalidPath);
        }
        let mut parts: Vec<&str> = Vec::new();
        for seg in self.base_root.split('/').filter(|s| !s.is_empty()) {
            parts.push(seg);
        }
        for seg in rel_path.split('/').filter(|s| !s.is_empty()) {
            if check_remote_entry_name(seg) != EntryNameCheck::Valid {
                return Err(BackendError::InvalidPath);
            }
            parts.push(seg);
        }
        Ok(parts.join("\\"))
    }

    async fn with_lane<T, F>(&self, is_data: bool, mut op: F) -> BackendResult<T>
    where
        F: for<'a> FnMut(
            &'a mut SmbSession,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<T, SmbLaneErr>> + Send + 'a>,
        >,
    {
        let slot = if is_data {
            &self.data_sess
        } else {
            &self.meta_sess
        };
        let mut guard = slot.lock().await;
        for attempt in 0..2 {
            if guard.is_none() {
                *guard = Some(dial_and_setup_smb_tree(&self.cfg).await?);
            }
            let sess = guard.as_mut().unwrap();
            match op(sess).await {
                Ok(v) => return Ok(v),
                Err(SmbLaneErr::Protocol(e)) => return Err(e),
                Err(SmbLaneErr::Transport(e)) => {
                    *guard = None;
                    if attempt == 1 {
                        return Err(e);
                    }
                }
            }
        }
        Err(BackendError::Io(String::from("SMB reconnect exhausted")))
    }

    /// Closes any retained read/write FileId on `data_sess` matching `smb_path` (and optionally
    /// any descendant paths under `smb_path\`) without dialing a new SMB2 session when idle.
    fn close_retained_matching(&self, smb_path: &str, include_children: bool) {
        self.rt.block_on(async {
            let mut guard = self.data_sess.lock().await;
            let Some(sess) = guard.as_mut() else {
                return;
            };
            let mut transport_broken = false;
            if sess
                .retained_write
                .as_ref()
                .is_some_and(|h| smb_path_matches_target(&h.smb_path, smb_path, include_children))
            {
                if let Some(hw) = sess.retained_write.take() {
                    if matches!(smb_flush(sess, hw.fid).await, Err(SmbLaneErr::Transport(_))) {
                        transport_broken = true;
                    }
                    if !transport_broken
                        && matches!(smb_close(sess, hw.fid).await, Err(SmbLaneErr::Transport(_)))
                    {
                        transport_broken = true;
                    }
                }
            }
            if !transport_broken
                && sess
                    .retained_read
                    .as_ref()
                    .is_some_and(|h| smb_path_matches_target(&h.smb_path, smb_path, include_children))
            {
                if let Some(hr) = sess.retained_read.take() {
                    if matches!(smb_close(sess, hr.fid).await, Err(SmbLaneErr::Transport(_))) {
                        transport_broken = true;
                    }
                }
            }
            if transport_broken {
                *guard = None;
            }
        });
    }
}

fn smb_path_matches_target(candidate: &str, target: &str, include_children: bool) -> bool {
    let cand_up = candidate.to_uppercase();
    let target_up = target.to_uppercase();
    if cand_up == target_up {
        return true;
    }
    if include_children {
        if target_up.is_empty() {
            return true;
        }
        return cand_up
            .strip_prefix(&target_up)
            .is_some_and(|rest| rest.starts_with('\\'));
    }
    false
}

enum SmbLaneErr {
    Protocol(BackendError),
    Transport(BackendError),
}

impl StorageBackend for SmbBackend {
    fn write_strategy(&self) -> WriteStrategy {
        WriteStrategy::DirectRandomWrite
    }

    fn space_info(&self) -> BackendResult<BackendSpace> {
        {
            let guard = self.space_cache.lock().unwrap_or_else(|e| e.into_inner());
            if let Some((ts, sp)) = *guard {
                if ts.elapsed() < SPACE_CACHE_TTL {
                    return Ok(sp);
                }
            }
        }

        let root_smb = self.to_share_backslash_path("/")?;
        let space = self.rt.block_on(self.with_lane(false, |sess| {
            let p = root_smb.clone();
            Box::pin(async move {
                let (fid, _) = smb_create(
                    sess,
                    &p,
                    FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                    FILE_ATTRIBUTE_DIRECTORY_BIT,
                    SHARE_ALL,
                    FILE_OPEN,
                    FILE_DIRECTORY_FILE,
                )
                .await?;

                // `SMB2_0_INFO_FILESYSTEM (0x02)`, `FileFsSizeInformation (3)` (24 bytes)
                let qres = smb_query_info(sess, 0x02, 3, fid, 64).await;
                let _ = smb_close(sess, fid).await;
                let info = qres?;
                if info.len() >= 24 {
                    let total_units = u64::from_le_bytes(info[0..8].try_into().unwrap());
                    let avail_units = u64::from_le_bytes(info[8..16].try_into().unwrap());
                    let sectors_per_unit = u32::from_le_bytes(info[16..20].try_into().unwrap()) as u64;
                    let bytes_per_sector = u32::from_le_bytes(info[20..24].try_into().unwrap()) as u64;
                    let unit_bytes = sectors_per_unit.saturating_mul(bytes_per_sector);
                    if unit_bytes > 0 && total_units > 0 {
                        let total = total_units.saturating_mul(unit_bytes);
                        let free = avail_units.saturating_mul(unit_bytes).min(total);
                        return Ok(BackendSpace {
                            total_bytes: total,
                            free_bytes: free,
                        });
                    }
                }
                Ok(BackendSpace::default())
            })
        }))?;

        *self.space_cache.lock().unwrap_or_else(|e| e.into_inner()) = Some((Instant::now(), space));
        Ok(space)
    }

    fn invalidate_space_cache(&self) {
        *self.space_cache.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }

    fn stat(&self, rel_path: &str) -> BackendResult<RemoteMetadata> {
        let smb_path = self.to_share_backslash_path(rel_path)?;
        self.rt.block_on(self.with_lane(false, |sess| {
            let p = smb_path.clone();
            Box::pin(async move {
                let (fid, md) = smb_create(
                    sess,
                    &p,
                    FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE,
                    0,
                    SHARE_ALL,
                    FILE_OPEN,
                    0,
                )
                .await?;
                let _ = smb_close(sess, fid).await;
                Ok(md)
            })
        }))
    }

    fn list_dir(&self, rel_path: &str) -> BackendResult<Vec<RemoteEntry>> {
        let smb_path = self.to_share_backslash_path(rel_path)?;
        self.rt.block_on(self.with_lane(false, |sess| {
            let p = smb_path.clone();
            Box::pin(async move {
                let (fid, md) = smb_create(
                    sess,
                    &p,
                    FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                    FILE_ATTRIBUTE_DIRECTORY_BIT,
                    SHARE_ALL,
                    FILE_OPEN,
                    FILE_DIRECTORY_FILE,
                )
                .await?;
                if !md.is_dir() {
                    let _ = smb_close(sess, fid).await;
                    return Err(SmbLaneErr::Protocol(BackendError::NotADirectory));
                }

                let mut entries = Vec::new();
                let mut first = true;
                loop {
                    match smb_query_directory(sess, fid, "*", first).await {
                        Ok(Some(batch)) => {
                            parse_file_id_both_dir_info(&batch, &mut entries);
                            first = false;
                        }
                        Ok(None) => break,
                        Err(e) => {
                            let _ = smb_close(sess, fid).await;
                            return Err(e);
                        }
                    }
                }
                let _ = smb_close(sess, fid).await;
                Ok(entries)
            })
        }))
    }

    fn read_at(&self, rel_path: &str, offset: u64, buf: &mut [u8]) -> BackendResult<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let smb_path = self.to_share_backslash_path(rel_path)?;
        self.rt.block_on(async {
            let mut guard = self.data_sess.lock().await;
            for attempt in 0..2 {
                if guard.is_none() {
                    *guard = Some(dial_and_setup_smb_tree(&self.cfg).await?);
                }
                let sess = guard.as_mut().unwrap();
                let res: Result<usize, SmbLaneErr> = async {
                    if sess
                        .retained_write
                        .as_ref()
                        .is_some_and(|h| h.smb_path == smb_path)
                    {
                        if let Some(hw) = sess.retained_write.take() {
                            let _ = smb_close(sess, hw.fid).await;
                        }
                    }

                    let fid = match &sess.retained_read {
                        Some(hr) if hr.smb_path == smb_path => hr.fid,
                        _ => {
                            if let Some(old) = sess.retained_read.take() {
                                let _ = smb_close(sess, old.fid).await;
                            }
                            let (new_fid, md) = smb_create(
                                sess,
                                &smb_path,
                                FILE_READ_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                                FILE_ATTRIBUTE_NORMAL_BIT,
                                SHARE_ALL,
                                FILE_OPEN,
                                FILE_NON_DIRECTORY_FILE,
                            )
                            .await?;
                            sess.retained_read = Some(RetainedHandle {
                                smb_path: smb_path.clone(),
                                fid: new_fid,
                                md,
                            });
                            new_fid
                        }
                    };

                    let mut filled = 0usize;
                    let mut cur_off = offset;
                    while filled < buf.len() {
                        let step = (buf.len() - filled).min(sess.max_read);
                        match smb_read_chunk_into(
                            sess,
                            fid,
                            cur_off,
                            &mut buf[filled..filled + step],
                        )
                        .await
                        {
                            Ok(0) => break,
                            Ok(n) => {
                                cur_off = cur_off.saturating_add(n as u64);
                                filled += n;
                            }
                            Err(e) => {
                                if let Some(hr) = sess.retained_read.take() {
                                    let _ = smb_close(sess, hr.fid).await;
                                }
                                return Err(e);
                            }
                        }
                    }
                    Ok(filled)
                }
                .await;

                match res {
                    Ok(n) => return Ok(n),
                    Err(SmbLaneErr::Protocol(e)) => return Err(e),
                    Err(SmbLaneErr::Transport(e)) => {
                        *guard = None;
                        if attempt == 1 {
                            return Err(e);
                        }
                    }
                }
            }
            Err(BackendError::Io(String::from("SMB reconnect exhausted")))
        })
    }

    fn create_dir(&self, rel_path: &str) -> BackendResult<RemoteMetadata> {
        if rel_path == "/" {
            return Err(BackendError::AlreadyExists);
        }
        let smb_path = self.to_share_backslash_path(rel_path)?;
        self.rt.block_on(self.with_lane(false, |sess| {
            let p = smb_path.clone();
            Box::pin(async move {
                let (fid, md) = smb_create(
                    sess,
                    &p,
                    FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                    FILE_ATTRIBUTE_DIRECTORY_BIT,
                    SHARE_ALL,
                    FILE_CREATE,
                    FILE_DIRECTORY_FILE,
                )
                .await?;
                let _ = smb_close(sess, fid).await;
                Ok(md)
            })
        }))
    }

    fn create_file(&self, rel_path: &str) -> BackendResult<RemoteMetadata> {
        if rel_path == "/" {
            return Err(BackendError::PermissionDenied);
        }
        let smb_path = self.to_share_backslash_path(rel_path)?;
        self.rt.block_on(self.with_lane(true, |sess| {
            let p = smb_path.clone();
            Box::pin(async move {
                if let Some(old_r) = sess.retained_read.take() {
                    let _ = smb_close(sess, old_r.fid).await;
                }
                if let Some(old_w) = sess.retained_write.take() {
                    let _ = smb_close(sess, old_w.fid).await;
                }
                let (fid, md) = smb_create(
                    sess,
                    &p,
                    FILE_WRITE_DATA
                        | FILE_APPEND_DATA
                        | FILE_READ_ATTRIBUTES
                        | FILE_WRITE_ATTRIBUTES
                        | SYNCHRONIZE,
                    FILE_ATTRIBUTE_NORMAL_BIT,
                    SHARE_ALL,
                    FILE_CREATE,
                    FILE_NON_DIRECTORY_FILE,
                )
                .await?;
                sess.retained_write = Some(RetainedHandle {
                    smb_path: p,
                    fid,
                    md: md.clone(),
                });
                Ok(md)
            })
        }))
    }

    fn write_at(
        &self,
        rel_path: &str,
        offset: u64,
        data: &[u8],
    ) -> BackendResult<RemoteMetadata> {
        if rel_path == "/" {
            return Err(BackendError::PermissionDenied);
        }
        let smb_path = self.to_share_backslash_path(rel_path)?;
        self.rt.block_on(async {
            let mut guard = self.data_sess.lock().await;
            for attempt in 0..2 {
                if guard.is_none() {
                    *guard = Some(dial_and_setup_smb_tree(&self.cfg).await?);
                }
                let sess = guard.as_mut().unwrap();
                let res: Result<RemoteMetadata, SmbLaneErr> = async {
                    if sess
                        .retained_read
                        .as_ref()
                        .is_some_and(|h| h.smb_path == smb_path)
                    {
                        if let Some(hr) = sess.retained_read.take() {
                            let _ = smb_close(sess, hr.fid).await;
                        }
                    }

                    let (fid, mut md) = match &sess.retained_write {
                        Some(hw) if hw.smb_path == smb_path => (hw.fid, hw.md.clone()),
                        _ => {
                            if let Some(old_w) = sess.retained_write.take() {
                                let _ = smb_close(sess, old_w.fid).await;
                            }
                            let (new_fid, new_md) = smb_create(
                                sess,
                                &smb_path,
                                FILE_WRITE_DATA
                                    | FILE_APPEND_DATA
                                    | FILE_READ_ATTRIBUTES
                                    | FILE_WRITE_ATTRIBUTES
                                    | SYNCHRONIZE,
                                FILE_ATTRIBUTE_NORMAL_BIT,
                                SHARE_ALL,
                                FILE_OPEN,
                                FILE_NON_DIRECTORY_FILE,
                            )
                            .await?;
                            sess.retained_write = Some(RetainedHandle {
                                smb_path: smb_path.clone(),
                                fid: new_fid,
                                md: new_md.clone(),
                            });
                            (new_fid, new_md)
                        }
                    };

                    let mut pos = 0usize;
                    while pos < data.len() {
                        let step = (data.len() - pos).min(sess.max_write);
                        match smb_write_chunk(
                            sess,
                            fid,
                            offset.saturating_add(pos as u64),
                            &data[pos..pos + step],
                        )
                        .await
                        {
                            Ok(written) => {
                                if written == 0 {
                                    if let Some(hw) = sess.retained_write.take() {
                                        let _ = smb_close(sess, hw.fid).await;
                                    }
                                    return Err(SmbLaneErr::Protocol(BackendError::Io(
                                        String::from("SMB2 WRITE returned 0 bytes"),
                                    )));
                                }
                                pos += written;
                            }
                            Err(e) => {
                                if let Some(hw) = sess.retained_write.take() {
                                    let _ = smb_close(sess, hw.fid).await;
                                }
                                return Err(e);
                            }
                        }
                    }

                    let end_pos = offset.saturating_add(data.len() as u64);
                    if end_pos > md.size {
                        md.size = end_pos;
                    }
                    md.last_write_time = now_filetime();
                    if let Some(ref mut hw) = sess.retained_write {
                        hw.md = md.clone();
                    }
                    Ok(md)
                }
                .await;

                match res {
                    Ok(md) => return Ok(md),
                    Err(SmbLaneErr::Protocol(e)) => return Err(e),
                    Err(SmbLaneErr::Transport(e)) => {
                        *guard = None;
                        if attempt == 1 {
                            return Err(e);
                        }
                    }
                }
            }
            Err(BackendError::Io(String::from("SMB reconnect exhausted")))
        })
    }

    fn set_len(&self, rel_path: &str, new_size: u64) -> BackendResult<RemoteMetadata> {
        if rel_path == "/" {
            return Err(BackendError::PermissionDenied);
        }
        let smb_path = self.to_share_backslash_path(rel_path)?;
        self.rt.block_on(self.with_lane(true, |sess| {
            let p = smb_path.clone();
            Box::pin(async move {
                if sess.retained_read.as_ref().is_some_and(|h| h.smb_path == p) {
                    if let Some(hr) = sess.retained_read.take() {
                        let _ = smb_close(sess, hr.fid).await;
                    }
                }
                if let Some(ref mut hw) = sess.retained_write {
                    if hw.smb_path == p {
                        let fid = hw.fid;
                        smb_set_info(sess, 0x01, 20, fid, &new_size.to_le_bytes()).await?;
                        if let Some(ref mut hw2) = sess.retained_write {
                            hw2.md.size = new_size;
                            hw2.md.last_write_time = now_filetime();
                            return Ok(hw2.md.clone());
                        }
                    }
                }

                let (fid, mut md) = smb_create(
                    sess,
                    &p,
                    FILE_WRITE_DATA | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES | SYNCHRONIZE,
                    FILE_ATTRIBUTE_NORMAL_BIT,
                    SHARE_ALL,
                    FILE_OPEN,
                    FILE_NON_DIRECTORY_FILE,
                )
                .await?;

                // `SMB2_0_INFO_FILE (0x01)`, `FileEndOfFileInformation (20)` -> 8-byte `EndOfFile`
                let res = smb_set_info(sess, 0x01, 20, fid, &new_size.to_le_bytes()).await;
                let _ = smb_close(sess, fid).await;
                res?;
                md.size = new_size;
                md.last_write_time = now_filetime();
                Ok(md)
            })
        }))
    }

    fn flush_file(&self, rel_path: &str) -> BackendResult<Option<RemoteMetadata>> {
        if rel_path == "/" {
            return Ok(None);
        }
        let smb_path = self.to_share_backslash_path(rel_path)?;
        self.rt.block_on(async {
            let mut guard = self.data_sess.lock().await;
            let Some(sess) = guard.as_mut() else {
                // No open data lane -> no retained write handle exists; avoid spurious SMB dial.
                return Ok(None);
            };
            if let Some(ref hw) = sess.retained_write {
                if hw.smb_path.eq_ignore_ascii_case(&smb_path) {
                    let fid = hw.fid;
                    let md = hw.md.clone();
                    match smb_flush(sess, fid).await {
                        Ok(()) => return Ok(Some(md)),
                        Err(SmbLaneErr::Transport(err)) => {
                            *guard = None;
                            return Err(err);
                        }
                        Err(SmbLaneErr::Protocol(err)) => return Err(err),
                    }
                }
            }
            Ok(None)
        })
    }

    fn close_file(&self, rel_path: &str) -> BackendResult<()> {
        if rel_path == "/" {
            return Ok(());
        }
        let smb_path = self.to_share_backslash_path(rel_path)?;
        self.close_retained_matching(&smb_path, false);
        Ok(())
    }

    fn remove_file(&self, rel_path: &str) -> BackendResult<()> {
        if rel_path == "/" {
            return Err(BackendError::PermissionDenied);
        }
        let smb_path = self.to_share_backslash_path(rel_path)?;
        self.close_retained_matching(&smb_path, false);
        self.rt.block_on(self.with_lane(false, |sess| {
            let p = smb_path.clone();
            Box::pin(async move {
                let (fid, _) = smb_create(
                    sess,
                    &p,
                    DELETE_ACCESS | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                    0,
                    SHARE_ALL,
                    FILE_OPEN,
                    FILE_NON_DIRECTORY_FILE,
                )
                .await?;
                // `FileDispositionInformation (13)`: `DeletePending = 1u8`
                let res = smb_set_info(sess, 0x01, 13, fid, &[1u8]).await;
                let close_res = smb_close(sess, fid).await;
                res?;
                close_res
            })
        }))
    }

    fn remove_dir(&self, rel_path: &str) -> BackendResult<()> {
        if rel_path == "/" {
            return Err(BackendError::PermissionDenied);
        }
        let smb_path = self.to_share_backslash_path(rel_path)?;
        self.close_retained_matching(&smb_path, true);
        self.rt.block_on(self.with_lane(false, |sess| {
            let p = smb_path.clone();
            Box::pin(async move {
                let (fid, _) = smb_create(
                    sess,
                    &p,
                    DELETE_ACCESS | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                    FILE_ATTRIBUTE_DIRECTORY_BIT,
                    SHARE_ALL,
                    FILE_OPEN,
                    FILE_DIRECTORY_FILE,
                )
                .await?;
                let res = smb_set_info(sess, 0x01, 13, fid, &[1u8]).await;
                let close_res = smb_close(sess, fid).await;
                res?;
                close_res
            })
        }))
    }

    fn is_dir_empty_for_delete(&self, rel_path: &str) -> BackendResult<bool> {
        // SMB directory disposition delete is server-side non-recursive (`STATUS_DIRECTORY_NOT_EMPTY`).
        Ok(self.list_dir(rel_path)?.is_empty())
    }

    fn rename(&self, src_path: &str, dst_path: &str, overwrite: bool) -> BackendResult<()> {
        if src_path == "/" || dst_path == "/" {
            return Err(BackendError::PermissionDenied);
        }
        let src_smb = self.to_share_backslash_path(src_path)?;
        let dst_smb = self.to_share_backslash_path(dst_path)?;
        if src_smb == dst_smb {
            return Ok(());
        }
        // Close any retained file handles at or underneath `src_smb` / `dst_smb` so renaming
        // directories never trips `STATUS_SHARING_VIOLATION` or leaves stale child FileIds.
        self.close_retained_matching(&src_smb, true);
        self.close_retained_matching(&dst_smb, true);

        self.rt.block_on(self.with_lane(false, |sess| {
            let s = src_smb.clone();
            let d = dst_smb.clone();
            Box::pin(async move {
                let (fid, _) = smb_create(
                    sess,
                    &s,
                    DELETE_ACCESS | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                    0,
                    SHARE_ALL,
                    FILE_OPEN,
                    0,
                )
                .await?;

                // `FileRenameInformation (10)` (SMB2 64-bit layout: 20-byte header + UTF-16LE TargetName)
                let dst_utf16 = encode_utf16le(&d);
                let mut info = Vec::with_capacity(20 + dst_utf16.len());
                info.push(u8::from(overwrite)); // ReplaceIfExists
                info.extend_from_slice(&[0u8; 7]); // Reserved (7B)
                info.extend_from_slice(&0u64.to_le_bytes()); // RootDirectory = 0
                info.extend_from_slice(&(dst_utf16.len() as u32).to_le_bytes()); // FileNameLength
                info.extend_from_slice(&dst_utf16);

                let res = smb_set_info(sess, 0x01, 10, fid, &info).await;
                let _ = smb_close(sess, fid).await;
                res
            })
        }))
    }
}

// ─── SMB2/3 Handshake (`NEGOTIATE` -> `SESSION_SETUP` NTLMv2 -> `TREE_CONNECT`) ───

async fn dial_and_setup_smb_tree(cfg: &SmbConfig) -> BackendResult<SmbSession> {
    let addr = if cfg.host.contains(':') && !cfg.host.starts_with('[') {
        format!("[{}]:{}", cfg.host, cfg.port)
    } else {
        format!("{}:{}", cfg.host, cfg.port)
    };
    let stream = timeout(cfg.io_timeout, TcpStream::connect(&addr))
        .await
        .map_err(|_| BackendError::Timeout)?
        .map_err(|e| BackendError::Io(format!("SMB TCP connect to {addr} failed: {e}")))?;
    let _ = stream.set_nodelay(true);

    let mut sess = SmbSession {
        stream,
        dialect: 0x0210,
        large_mtu: false,
        session_id: 0,
        tree_id: 0,
        next_msg_id: 0,
        signing: SigningMode::None,
        max_read: 64 * 1024,
        max_write: 64 * 1024,
        retained_write: None,
        retained_read: None,
    };

    // 1. SMB2 NEGOTIATE (`0x0202`, `0x0210`, `0x0300`, `0x0302`)
    let dialects: [u16; 4] = [0x0202, 0x0210, 0x0300, 0x0302];
    let mut client_guid = [0u8; 16];
    let _ = getrandom::fill(&mut client_guid);

    let mut neg_body = Vec::with_capacity(36 + dialects.len() * 2);
    neg_body.extend_from_slice(&36u16.to_le_bytes()); // StructureSize
    neg_body.extend_from_slice(&(dialects.len() as u16).to_le_bytes());
    neg_body.extend_from_slice(&1u16.to_le_bytes()); // SecurityMode = Signing Enabled
    neg_body.extend_from_slice(&0u16.to_le_bytes()); // Reserved
    neg_body.extend_from_slice(&SMB2_GLOBAL_CAP_LARGE_MTU.to_le_bytes());
    neg_body.extend_from_slice(&client_guid);
    neg_body.extend_from_slice(&0u64.to_le_bytes()); // ClientStartTime
    for &d in &dialects {
        neg_body.extend_from_slice(&d.to_le_bytes());
    }

    let (neg_status, neg_resp) = smb_roundtrip(&mut sess, CMD_NEGOTIATE, 1, &neg_body, false)
        .await
        .map_err(unwrap_lane_err)?;
    if neg_status != STATUS_SUCCESS || neg_resp.len() < SMB2_HDR_LEN + 64 {
        return Err(map_smb_ntstatus(neg_status));
    }

    let nb = &neg_resp[SMB2_HDR_LEN..];
    let _srv_sec_mode = u16::from_le_bytes([nb[2], nb[3]]);
    sess.dialect = u16::from_le_bytes([nb[4], nb[5]]);
    let srv_caps = u32::from_le_bytes([nb[24], nb[25], nb[26], nb[27]]);
    sess.large_mtu = sess.dialect >= 0x0210 && (srv_caps & SMB2_GLOBAL_CAP_LARGE_MTU) != 0;
    let max_read = u32::from_le_bytes([nb[32], nb[33], nb[34], nb[35]]) as usize;
    let max_write = u32::from_le_bytes([nb[36], nb[37], nb[38], nb[39]]) as usize;
    sess.max_read = if sess.large_mtu {
        max_read.clamp(64 * 1024, 1024 * 1024)
    } else {
        max_read.clamp(16 * 1024, 64 * 1024)
    };
    sess.max_write = if sess.large_mtu {
        max_write.clamp(64 * 1024, 1024 * 1024)
    } else {
        max_write.clamp(16 * 1024, 64 * 1024)
    };

    let neg_sec_off = u16::from_le_bytes([nb[56], nb[57]]) as usize;
    let neg_sec_len = u16::from_le_bytes([nb[58], nb[59]]) as usize;
    let use_spnego = neg_sec_len > 0
        && neg_sec_off >= SMB2_HDR_LEN
        && neg_sec_off < neg_resp.len()
        && neg_resp[neg_sec_off] == 0x60;

    // 2. SMB2 SESSION_SETUP Round 1 (`NTLMSSP_NEGOTIATE`)
    let ntlm_neg = build_ntlm_negotiate_token();
    let sec_tok1 = if use_spnego {
        wrap_spnego_neg_token_init(&ntlm_neg)
    } else {
        ntlm_neg
    };
    let setup1 = build_session_setup_body(&sec_tok1);
    let (st1, resp1) = smb_roundtrip(&mut sess, CMD_SESSION_SETUP, 1, &setup1, false)
        .await
        .map_err(unwrap_lane_err)?;
    if st1 != STATUS_MORE_PROCESSING_REQUIRED || resp1.len() < SMB2_HDR_LEN + 8 {
        return Err(BackendError::PermissionDenied);
    }
    sess.session_id = u64::from_le_bytes(resp1[40..48].try_into().unwrap());

    let sb1 = &resp1[SMB2_HDR_LEN..];
    let ch_off = u16::from_le_bytes([sb1[4], sb1[5]]) as usize;
    let ch_len = u16::from_le_bytes([sb1[6], sb1[7]]) as usize;
    if ch_off + ch_len > resp1.len() || ch_off < SMB2_HDR_LEN {
        return Err(BackendError::PermissionDenied);
    }
    let raw_challenge_blob = &resp1[ch_off..ch_off + ch_len];
    let ntlm_challenge = extract_ntlmssp_token(raw_challenge_blob)
        .ok_or(BackendError::PermissionDenied)?;

    // 3. SMB2 SESSION_SETUP Round 2 (`NTLMSSP_AUTH` + ExportedSessionKey)
    let (ntlm_auth, exported_session_key) = build_ntlmv2_authenticate_token(
        ntlm_challenge,
        &cfg.username,
        cfg.password.expose(),
        &cfg.domain,
    )?;
    let sec_tok2 = if use_spnego {
        wrap_spnego_neg_token_resp(&ntlm_auth)
    } else {
        ntlm_auth
    };
    let setup2 = build_session_setup_body(&sec_tok2);
    let (st2, resp2) = smb_roundtrip(&mut sess, CMD_SESSION_SETUP, 1, &setup2, false)
        .await
        .map_err(unwrap_lane_err)?;
    if st2 != STATUS_SUCCESS || resp2.len() < SMB2_HDR_LEN + 8 {
        return Err(BackendError::PermissionDenied);
    }
    let session_flags = u16::from_le_bytes([resp2[SMB2_HDR_LEN + 2], resp2[SMB2_HDR_LEN + 3]]);
    let is_guest_or_null = (session_flags & 0x0003) != 0;

    // Activate SMB2 / SMB3 cryptographic packet signing for all subsequent Tree/File operations!
    if !is_guest_or_null {
        sess.signing = if sess.dialect >= 0x0300 {
            let k = derive_smb3_signing_key(&exported_session_key);
            SigningMode::Aes128Cmac(k)
        } else {
            SigningMode::HmacSha256(exported_session_key)
        };
    }

    // 4. SMB2 TREE_CONNECT (`\\host\share`)
    let unc = format!("\\\\{}\\{}", cfg.host, cfg.share);
    let unc_utf16 = encode_utf16le(&unc);
    let mut tree_body = Vec::with_capacity(8 + unc_utf16.len());
    tree_body.extend_from_slice(&9u16.to_le_bytes()); // StructureSize = 9
    tree_body.extend_from_slice(&0u16.to_le_bytes()); // Flags
    tree_body.extend_from_slice(&((SMB2_HDR_LEN + 8) as u16).to_le_bytes()); // PathOffset
    tree_body.extend_from_slice(&(unc_utf16.len() as u16).to_le_bytes()); // PathLength
    tree_body.extend_from_slice(&unc_utf16);

    let (tst, tresp) = smb_roundtrip(&mut sess, CMD_TREE_CONNECT, 1, &tree_body, true)
        .await
        .map_err(unwrap_lane_err)?;
    if tst != STATUS_SUCCESS {
        return Err(map_smb_ntstatus(tst));
    }
    sess.tree_id = u32::from_le_bytes(tresp[36..40].try_into().unwrap());

    Ok(sess)
}

fn unwrap_lane_err(e: SmbLaneErr) -> BackendError {
    match e {
        SmbLaneErr::Protocol(b) | SmbLaneErr::Transport(b) => b,
    }
}

fn build_session_setup_body(sec_buf: &[u8]) -> Vec<u8> {
    let mut b = Vec::with_capacity(24 + sec_buf.len());
    b.extend_from_slice(&25u16.to_le_bytes()); // StructureSize = 25
    b.push(0); // Flags
    b.push(1); // SecurityMode = Signing Enabled
    b.extend_from_slice(&0u32.to_le_bytes()); // Capabilities
    b.extend_from_slice(&0u32.to_le_bytes()); // Channel
    b.extend_from_slice(&((SMB2_HDR_LEN + 24) as u16).to_le_bytes()); // SecurityBufferOffset
    b.extend_from_slice(&(sec_buf.len() as u16).to_le_bytes()); // SecurityBufferLength
    b.extend_from_slice(&0u64.to_le_bytes()); // PreviousSessionId
    b.extend_from_slice(sec_buf);
    b
}

// ─── SMB2 File / Directory Operations (`CREATE`, `CLOSE`, `READ`, `WRITE`, `QUERY`, `SET`) ───

async fn smb_create(
    sess: &mut SmbSession,
    share_rel_path: &str,
    desired_access: u32,
    file_attributes: u32,
    share_access: u32,
    create_disposition: u32,
    create_options: u32,
) -> Result<([u8; 16], RemoteMetadata), SmbLaneErr> {
    let name_utf16 = encode_utf16le(share_rel_path);
    let mut b = Vec::with_capacity(56 + name_utf16.len().max(2));
    b.extend_from_slice(&57u16.to_le_bytes()); // StructureSize = 57
    b.push(0); // SecurityFlags
    b.push(0); // RequestedOplockLevel = NONE
    b.extend_from_slice(&2u32.to_le_bytes()); // ImpersonationLevel = Impersonation
    b.extend_from_slice(&0u64.to_le_bytes()); // SmbCreateFlags
    b.extend_from_slice(&0u64.to_le_bytes()); // Reserved
    b.extend_from_slice(&desired_access.to_le_bytes());
    b.extend_from_slice(&file_attributes.to_le_bytes());
    b.extend_from_slice(&share_access.to_le_bytes());
    b.extend_from_slice(&create_disposition.to_le_bytes());
    b.extend_from_slice(&create_options.to_le_bytes());
    b.extend_from_slice(&((SMB2_HDR_LEN + 56) as u16).to_le_bytes()); // NameOffset
    b.extend_from_slice(&(name_utf16.len() as u16).to_le_bytes()); // NameLength
    b.extend_from_slice(&0u32.to_le_bytes()); // CreateContextsOffset
    b.extend_from_slice(&0u32.to_le_bytes()); // CreateContextsLength
    if name_utf16.is_empty() {
        b.extend_from_slice(&[0u8, 0u8]);
    } else {
        b.extend_from_slice(&name_utf16);
    }

    let (st, resp) = smb_roundtrip(sess, CMD_CREATE, 1, &b, true).await?;
    if st != STATUS_SUCCESS || resp.len() < SMB2_HDR_LEN + 88 {
        return Err(SmbLaneErr::Protocol(map_smb_ntstatus(st)));
    }

    let cb = &resp[SMB2_HDR_LEN..];
    let ctime = u64::from_le_bytes(cb[8..16].try_into().unwrap());
    let atime = u64::from_le_bytes(cb[16..24].try_into().unwrap());
    let mtime = u64::from_le_bytes(cb[24..32].try_into().unwrap());
    let end_of_file = u64::from_le_bytes(cb[48..56].try_into().unwrap());
    let attrs = u32::from_le_bytes(cb[56..60].try_into().unwrap());
    let mut fid = [0u8; 16];
    fid.copy_from_slice(&cb[64..80]);

    let is_dir = (attrs & FILE_ATTRIBUTE_DIRECTORY_BIT) != 0;
    let now = now_filetime();
    Ok((
        fid,
        RemoteMetadata {
            kind: if is_dir {
                EntryKind::Directory
            } else {
                EntryKind::File
            },
            size: if is_dir { 0 } else { end_of_file },
            read_only: (attrs & FILE_ATTRIBUTE_READONLY_BIT) != 0,
            creation_time: if ctime > 0 { ctime } else { now },
            last_access_time: if atime > 0 { atime } else { now },
            last_write_time: if mtime > 0 { mtime } else { now },
            etag: None,
        },
    ))
}

async fn smb_close(sess: &mut SmbSession, fid: [u8; 16]) -> Result<(), SmbLaneErr> {
    let mut b = Vec::with_capacity(24);
    b.extend_from_slice(&24u16.to_le_bytes());
    b.extend_from_slice(&0u16.to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes());
    b.extend_from_slice(&fid);
    let (st, _) = smb_roundtrip(sess, CMD_CLOSE, 1, &b, true).await?;
    if st != STATUS_SUCCESS {
        return Err(SmbLaneErr::Protocol(map_smb_ntstatus(st)));
    }
    Ok(())
}

async fn smb_flush(sess: &mut SmbSession, fid: [u8; 16]) -> Result<(), SmbLaneErr> {
    let mut b = Vec::with_capacity(24);
    b.extend_from_slice(&24u16.to_le_bytes());
    b.extend_from_slice(&0u16.to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes());
    b.extend_from_slice(&fid);
    let (st, _) = smb_roundtrip(sess, CMD_FLUSH, 1, &b, true).await?;
    if st != STATUS_SUCCESS {
        return Err(SmbLaneErr::Protocol(map_smb_ntstatus(st)));
    }
    Ok(())
}

async fn smb_read_chunk_into(
    sess: &mut SmbSession,
    fid: [u8; 16],
    offset: u64,
    dst: &mut [u8],
) -> Result<usize, SmbLaneErr> {
    let length = dst.len() as u32;
    let charge = if sess.large_mtu {
        (((length as usize).saturating_sub(1)) / 65536 + 1) as u16
    } else {
        1
    };

    let mut b = [0u8; 49];
    b[0..2].copy_from_slice(&49u16.to_le_bytes());
    b[4..8].copy_from_slice(&length.to_le_bytes());
    b[8..16].copy_from_slice(&offset.to_le_bytes());
    b[16..32].copy_from_slice(&fid);
    b[32..36].copy_from_slice(&1u32.to_le_bytes()); // MinimumCount = 1

    let (st, resp) = smb_roundtrip(sess, CMD_READ, charge, &b, true).await?;
    if st == STATUS_END_OF_FILE {
        return Ok(0);
    }
    if st != STATUS_SUCCESS || resp.len() < SMB2_HDR_LEN + 16 {
        return Err(SmbLaneErr::Protocol(map_smb_ntstatus(st)));
    }
    let rb = &resp[SMB2_HDR_LEN..];
    let data_off = rb[2] as usize;
    let data_len = u32::from_le_bytes(rb[4..8].try_into().unwrap()) as usize;
    if data_off + data_len > resp.len() || data_off < SMB2_HDR_LEN {
        return Err(SmbLaneErr::Protocol(BackendError::Io(String::from(
            "invalid SMB2 READ data offset",
        ))));
    }
    let copy_len = data_len.min(dst.len());
    dst[..copy_len].copy_from_slice(&resp[data_off..data_off + copy_len]);
    Ok(copy_len)
}

async fn smb_write_chunk(
    sess: &mut SmbSession,
    fid: [u8; 16],
    offset: u64,
    data: &[u8],
) -> Result<usize, SmbLaneErr> {
    let charge = if sess.large_mtu {
        ((data.len().max(1) - 1) / 65536 + 1) as u16
    } else {
        1
    };

    let mut hdr = [0u8; 48];
    hdr[0..2].copy_from_slice(&49u16.to_le_bytes()); // StructureSize = 49
    hdr[2..4].copy_from_slice(&((SMB2_HDR_LEN + 48) as u16).to_le_bytes()); // DataOffset = 112
    hdr[4..8].copy_from_slice(&(data.len() as u32).to_le_bytes());
    hdr[8..16].copy_from_slice(&offset.to_le_bytes());
    hdr[16..32].copy_from_slice(&fid);

    let (st, resp) = smb_roundtrip_parts(sess, CMD_WRITE, charge, &hdr, data, true).await?;
    if st != STATUS_SUCCESS || resp.len() < SMB2_HDR_LEN + 16 {
        return Err(SmbLaneErr::Protocol(map_smb_ntstatus(st)));
    }
    let count = u32::from_le_bytes(resp[SMB2_HDR_LEN + 4..SMB2_HDR_LEN + 8].try_into().unwrap()) as usize;
    Ok(count)
}

async fn smb_query_directory(
    sess: &mut SmbSession,
    fid: [u8; 16],
    pattern: &str,
    restart_scans: bool,
) -> Result<Option<Vec<u8>>, SmbLaneErr> {
    let pat_utf16 = encode_utf16le(pattern);
    let out_max: u32 = 65536;

    let mut b = Vec::with_capacity(32 + pat_utf16.len());
    b.extend_from_slice(&33u16.to_le_bytes()); // StructureSize = 33
    b.push(0x25); // FileIdBothDirectoryInformation = 0x25 (37)
    b.push(if restart_scans { 0x01 } else { 0x00 }); // SMB2_RESTART_SCANS
    b.extend_from_slice(&0u32.to_le_bytes()); // FileIndex
    b.extend_from_slice(&fid);
    b.extend_from_slice(&((SMB2_HDR_LEN + 32) as u16).to_le_bytes()); // FileNameOffset
    b.extend_from_slice(&(pat_utf16.len() as u16).to_le_bytes());
    b.extend_from_slice(&out_max.to_le_bytes());
    b.extend_from_slice(&pat_utf16);

    let (st, resp) = smb_roundtrip(sess, CMD_QUERY_DIRECTORY, 1, &b, true).await?;
    if st == STATUS_NO_MORE_FILES {
        return Ok(None);
    }
    if st != STATUS_SUCCESS || resp.len() < SMB2_HDR_LEN + 8 {
        return Err(SmbLaneErr::Protocol(map_smb_ntstatus(st)));
    }
    let qb = &resp[SMB2_HDR_LEN..];
    let off = u16::from_le_bytes([qb[2], qb[3]]) as usize;
    let len = u32::from_le_bytes(qb[4..8].try_into().unwrap()) as usize;
    if len == 0 {
        return Ok(None);
    }
    if off + len > resp.len() || off < SMB2_HDR_LEN {
        return Err(SmbLaneErr::Protocol(BackendError::Io(String::from(
            "invalid SMB2 QUERY_DIRECTORY buffer offset",
        ))));
    }
    Ok(Some(resp[off..off + len].to_vec()))
}

async fn smb_query_info(
    sess: &mut SmbSession,
    info_type: u8,
    info_class: u8,
    fid: [u8; 16],
    max_out: u32,
) -> Result<Vec<u8>, SmbLaneErr> {
    let mut b = Vec::with_capacity(41);
    b.extend_from_slice(&41u16.to_le_bytes());
    b.push(info_type);
    b.push(info_class);
    b.extend_from_slice(&max_out.to_le_bytes());
    b.extend_from_slice(&0u16.to_le_bytes()); // InputBufferOffset
    b.extend_from_slice(&0u16.to_le_bytes()); // Reserved
    b.extend_from_slice(&0u32.to_le_bytes()); // InputBufferLength
    b.extend_from_slice(&0u32.to_le_bytes()); // AdditionalInformation
    b.extend_from_slice(&0u32.to_le_bytes()); // Flags
    b.extend_from_slice(&fid);
    b.push(0);

    let (st, resp) = smb_roundtrip(sess, CMD_QUERY_INFO, 1, &b, true).await?;
    if st != STATUS_SUCCESS || resp.len() < SMB2_HDR_LEN + 8 {
        return Err(SmbLaneErr::Protocol(map_smb_ntstatus(st)));
    }
    let qb = &resp[SMB2_HDR_LEN..];
    let off = u16::from_le_bytes([qb[2], qb[3]]) as usize;
    let len = u32::from_le_bytes(qb[4..8].try_into().unwrap()) as usize;
    if off + len > resp.len() || off < SMB2_HDR_LEN {
        return Err(SmbLaneErr::Protocol(BackendError::Io(String::from(
            "invalid SMB2 QUERY_INFO buffer offset",
        ))));
    }
    Ok(resp[off..off + len].to_vec())
}

async fn smb_set_info(
    sess: &mut SmbSession,
    info_type: u8,
    info_class: u8,
    fid: [u8; 16],
    buf: &[u8],
) -> Result<(), SmbLaneErr> {
    let mut b = Vec::with_capacity(32 + buf.len());
    b.extend_from_slice(&33u16.to_le_bytes()); // StructureSize = 33
    b.push(info_type);
    b.push(info_class);
    b.extend_from_slice(&(buf.len() as u32).to_le_bytes());
    b.extend_from_slice(&((SMB2_HDR_LEN + 32) as u16).to_le_bytes()); // BufferOffset = 96
    b.extend_from_slice(&0u16.to_le_bytes()); // Reserved
    b.extend_from_slice(&0u32.to_le_bytes()); // AdditionalInformation
    b.extend_from_slice(&fid);
    b.extend_from_slice(buf);

    let (st, _) = smb_roundtrip(sess, CMD_SET_INFO, 1, &b, true).await?;
    if st != STATUS_SUCCESS {
        return Err(SmbLaneErr::Protocol(map_smb_ntstatus(st)));
    }
    Ok(())
}

fn parse_file_id_both_dir_info(buf: &[u8], out: &mut Vec<RemoteEntry>) {
    let mut pos = 0usize;
    let now = now_filetime();

    while pos + 104 <= buf.len() {
        let entry_slice = &buf[pos..];
        let next_off = u32::from_le_bytes(entry_slice[0..4].try_into().unwrap()) as usize;
        let ctime = u64::from_le_bytes(entry_slice[8..16].try_into().unwrap());
        let atime = u64::from_le_bytes(entry_slice[16..24].try_into().unwrap());
        let mtime = u64::from_le_bytes(entry_slice[24..32].try_into().unwrap());
        let end_of_file = u64::from_le_bytes(entry_slice[40..48].try_into().unwrap());
        let attrs = u32::from_le_bytes(entry_slice[56..60].try_into().unwrap());
        let name_len = u32::from_le_bytes(entry_slice[60..64].try_into().unwrap()) as usize;

        if 104 + name_len <= entry_slice.len() {
            let name = decode_utf16le(&entry_slice[104..104 + name_len]);
            if check_remote_entry_name(&name) == EntryNameCheck::Valid {
                let is_dir = (attrs & FILE_ATTRIBUTE_DIRECTORY_BIT) != 0;
                out.push(RemoteEntry {
                    name,
                    metadata: RemoteMetadata {
                        kind: if is_dir {
                            EntryKind::Directory
                        } else {
                            EntryKind::File
                        },
                        size: if is_dir { 0 } else { end_of_file },
                        read_only: (attrs & FILE_ATTRIBUTE_READONLY_BIT) != 0,
                        creation_time: if ctime > 0 { ctime } else { now },
                        last_access_time: if atime > 0 { atime } else { now },
                        last_write_time: if mtime > 0 { mtime } else { now },
                        etag: None,
                    },
                });
            }
        }

        if next_off == 0 || pos + next_off <= pos {
            break;
        }
        pos += next_off;
    }
}

// ─── SMB2 Wire Framing & Packet Signing (`HMAC-SHA256` & `AES-128-CMAC`) ─────

async fn smb_roundtrip(
    sess: &mut SmbSession,
    command: u16,
    credit_charge: u16,
    body: &[u8],
    sign: bool,
) -> Result<(u32, Vec<u8>), SmbLaneErr> {
    smb_roundtrip_parts(sess, command, credit_charge, body, &[], sign).await
}

async fn smb_roundtrip_parts(
    sess: &mut SmbSession,
    command: u16,
    credit_charge: u16,
    body_prefix: &[u8],
    body_payload: &[u8],
    sign: bool,
) -> Result<(u32, Vec<u8>), SmbLaneErr> {
    let charge = if sess.large_mtu {
        credit_charge.max(1)
    } else {
        0 // SMB 2.0.2 / non-LargeMTU requires CreditCharge == 0 in header!
    };
    let seq_step = u64::from(credit_charge.max(1));
    let msg_id = sess.next_msg_id;
    sess.next_msg_id = sess.next_msg_id.wrapping_add(seq_step);

    let should_sign = sign && !matches!(sess.signing, SigningMode::None);
    let flags: u32 = if should_sign { SMB2_FLAGS_SIGNED } else { 0 };

    let pkt_len = SMB2_HDR_LEN + body_prefix.len() + body_payload.len();
    let mut frame = Vec::with_capacity(4 + pkt_len);
    frame.extend_from_slice(&(pkt_len as u32).to_be_bytes());
    frame[0] = 0x00;

    // 64-byte SMB2 Header
    frame.extend_from_slice(&SMB2_MAGIC);
    frame.extend_from_slice(&64u16.to_le_bytes());
    frame.extend_from_slice(&charge.to_le_bytes());
    frame.extend_from_slice(&0u32.to_le_bytes()); // Status = 0
    frame.extend_from_slice(&command.to_le_bytes());
    frame.extend_from_slice(&64u16.to_le_bytes()); // CreditRequest = 64
    frame.extend_from_slice(&flags.to_le_bytes());
    frame.extend_from_slice(&0u32.to_le_bytes()); // NextCommand = 0
    frame.extend_from_slice(&msg_id.to_le_bytes());
    frame.extend_from_slice(&0u32.to_le_bytes()); // Reserved / ProcessId
    frame.extend_from_slice(&sess.tree_id.to_le_bytes());
    frame.extend_from_slice(&sess.session_id.to_le_bytes());
    frame.extend_from_slice(&[0u8; 16]); // Signature placeholder
    frame.extend_from_slice(body_prefix);
    if !body_payload.is_empty() {
        frame.extend_from_slice(body_payload);
    }

    if should_sign {
        let sig = compute_smb_signature(&sess.signing, &frame[4..]);
        frame[4 + 48..4 + 64].copy_from_slice(&sig);
    }

    let dur = Duration::from_secs(20);
    timeout(dur, async {
        sess.stream.write_all(&frame).await?;
        sess.stream.flush().await
    })
    .await
    .map_err(|_| SmbLaneErr::Transport(BackendError::Timeout))?
    .map_err(|e| SmbLaneErr::Transport(BackendError::Io(format!("SMB write error: {e}"))))?;

    // Loop past any `STATUS_PENDING (0x00000103)` interim async response!
    loop {
        let mut len_hdr = [0u8; 4];
        timeout(dur, sess.stream.read_exact(&mut len_hdr))
            .await
            .map_err(|_| SmbLaneErr::Transport(BackendError::Timeout))?
            .map_err(|e| SmbLaneErr::Transport(BackendError::Io(format!("SMB read error: {e}"))))?;

        let resp_len = ((len_hdr[1] as usize) << 16)
            | ((len_hdr[2] as usize) << 8)
            | (len_hdr[3] as usize);
        if !(SMB2_HDR_LEN..=MAX_SMB_PACKET_BYTES).contains(&resp_len) {
            return Err(SmbLaneErr::Transport(BackendError::Io(format!(
                "invalid SMB2 packet length {resp_len}"
            ))));
        }

        let mut pkt = vec![0u8; resp_len];
        timeout(dur, sess.stream.read_exact(&mut pkt))
            .await
            .map_err(|_| SmbLaneErr::Transport(BackendError::Timeout))?
            .map_err(|e| SmbLaneErr::Transport(BackendError::Io(format!("SMB body read error: {e}"))))?;

        if pkt[0..4] != SMB2_MAGIC {
            return Err(SmbLaneErr::Transport(BackendError::Io(String::from(
                "unexpected non-SMB2 packet magic (server may require SMB3 encryption)",
            ))));
        }
        let status = u32::from_le_bytes(pkt[8..12].try_into().unwrap());
        let resp_flags = u32::from_le_bytes(pkt[16..20].try_into().unwrap());
        // `SMB2_FLAGS_ASYNC_COMMAND (0x02)` + `STATUS_PENDING (0x00000103)` -> wait for final response
        if (resp_flags & 0x02) != 0 && status == 0x0000_0103 {
            continue;
        }
        return Ok((status, pkt));
    }
}

fn compute_smb_signature(mode: &SigningMode, pkt: &[u8]) -> [u8; 16] {
    match mode {
        SigningMode::None => [0u8; 16],
        SigningMode::HmacSha256(key) => {
            let mut mac = <HmacSha256 as HmacKeyInit>::new_from_slice(key)
                .expect("16-byte HMAC-SHA256 key is always valid");
            mac.update(pkt);
            let out = mac.finalize().into_bytes();
            let mut sig = [0u8; 16];
            sig.copy_from_slice(&out[..16]);
            sig
        }
        SigningMode::Aes128Cmac(key) => aes128_cmac(key, pkt),
    }
}

/// SP800-108 Counter Mode KDF (`HMAC-SHA256`) for SMB 3.0 / 3.0.2 SigningKey (`MS-SMB2 §3.1.4.2`).
fn derive_smb3_signing_key(session_key: &[u8; 16]) -> [u8; 16] {
    // Counter(1) || Label("SMB2AESCMAC\0") || 0x00 || Context("SmbSign\0") || L(128 bits BE)
    let mut input = Vec::with_capacity(32);
    input.extend_from_slice(&1u32.to_be_bytes());
    input.extend_from_slice(b"SMB2AESCMAC\0");
    input.push(0x00);
    input.extend_from_slice(b"SmbSign\0");
    input.extend_from_slice(&128u32.to_be_bytes());

    let mut mac = <HmacSha256 as HmacKeyInit>::new_from_slice(session_key)
        .expect("16-byte KDF key is valid");
    mac.update(&input);
    let digest = mac.finalize().into_bytes();
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[..16]);
    out
}

/// RFC 4493 `AES-128-CMAC` implementation built on audited `aes::Aes128`.
fn aes128_cmac(key: &[u8; 16], msg: &[u8]) -> [u8; 16] {
    let cipher = Aes128::new(key.into());
    let mut l = [0u8; 16];
    cipher.encrypt_block((&mut l).into());
    let k1 = dbl_128(&l);
    let k2 = dbl_128(&k1);

    let n = if msg.is_empty() {
        1
    } else {
        msg.len().div_ceil(16)
    };
    let complete = !msg.is_empty() && msg.len().is_multiple_of(16);

    let mut x = [0u8; 16];
    for blk_idx in 0..(n - 1) {
        let slice = &msg[blk_idx * 16..(blk_idx + 1) * 16];
        for i in 0..16 {
            x[i] ^= slice[i];
        }
        cipher.encrypt_block((&mut x).into());
    }

    let mut m_last = [0u8; 16];
    let tail = &msg[(n - 1) * 16..];
    m_last[..tail.len()].copy_from_slice(tail);
    if complete {
        for i in 0..16 {
            m_last[i] ^= k1[i];
        }
    } else {
        m_last[tail.len()] = 0x80;
        for i in 0..16 {
            m_last[i] ^= k2[i];
        }
    }
    for i in 0..16 {
        x[i] ^= m_last[i];
    }
    cipher.encrypt_block((&mut x).into());
    x
}

fn dbl_128(b: &[u8; 16]) -> [u8; 16] {
    let mut out = [0u8; 16];
    let mut carry = 0u8;
    for i in (0..16).rev() {
        let next_carry = b[i] >> 7;
        out[i] = (b[i] << 1) | carry;
        carry = next_carry;
    }
    if (b[0] & 0x80) != 0 {
        out[15] ^= 0x87;
    }
    out
}

// ─── NTLMv2 (`MS-NLMP`) + Minimal SPNEGO ASN.1 Wrappers + RFC 1320 `MD4` ─────

const NTLMSSP_SIG: &[u8; 8] = b"NTLMSSP\0";
const NTLMSSP_NEGOTIATE_UNICODE: u32 = 0x0000_0001;
const NTLMSSP_REQUEST_TARGET: u32 = 0x0000_0004;
const NTLMSSP_NEGOTIATE_SIGN: u32 = 0x0000_0010;
const NTLMSSP_NEGOTIATE_NTLM: u32 = 0x0000_0200;
const NTLMSSP_NEGOTIATE_ALWAYS_SIGN: u32 = 0x0000_8000;
const NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY: u32 = 0x0008_0000;
const NTLMSSP_NEGOTIATE_128: u32 = 0x2000_0000;
const NTLMSSP_NEGOTIATE_KEY_EXCH: u32 = 0x4000_0000;
const NTLMSSP_NEGOTIATE_56: u32 = 0x8000_0000;

fn build_ntlm_negotiate_token() -> Vec<u8> {
    let flags = NTLMSSP_NEGOTIATE_UNICODE
        | NTLMSSP_REQUEST_TARGET
        | NTLMSSP_NEGOTIATE_SIGN
        | NTLMSSP_NEGOTIATE_NTLM
        | NTLMSSP_NEGOTIATE_ALWAYS_SIGN
        | NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY
        | NTLMSSP_NEGOTIATE_128
        | NTLMSSP_NEGOTIATE_KEY_EXCH
        | NTLMSSP_NEGOTIATE_56;

    let mut b = Vec::with_capacity(32);
    b.extend_from_slice(NTLMSSP_SIG);
    b.extend_from_slice(&1u32.to_le_bytes()); // MessageType = 1 (NEGOTIATE)
    b.extend_from_slice(&flags.to_le_bytes());
    b.extend_from_slice(&[0u8; 8]); // DomainNameFields
    b.extend_from_slice(&[0u8; 8]); // WorkstationFields
    b
}

fn extract_ntlmssp_token(blob: &[u8]) -> Option<&[u8]> {
    let pos = blob.windows(8).position(|w| w == NTLMSSP_SIG)?;
    Some(&blob[pos..])
}

fn build_ntlmv2_authenticate_token(
    challenge_msg: &[u8],
    username: &str,
    password: &str,
    domain: &str,
) -> BackendResult<(Vec<u8>, [u8; 16])> {
    if challenge_msg.len() < 48 || &challenge_msg[0..8] != NTLMSSP_SIG {
        return Err(BackendError::PermissionDenied);
    }
    let msg_type = u32::from_le_bytes(challenge_msg[8..12].try_into().unwrap());
    if msg_type != 2 {
        return Err(BackendError::PermissionDenied);
    }

    let srv_flags = u32::from_le_bytes(challenge_msg[20..24].try_into().unwrap());
    let mut server_challenge = [0u8; 8];
    server_challenge.copy_from_slice(&challenge_msg[24..32]);

    let ti_len = u16::from_le_bytes([challenge_msg[40], challenge_msg[41]]) as usize;
    let ti_off = u32::from_le_bytes(challenge_msg[44..48].try_into().unwrap()) as usize;
    let target_info = if ti_len > 0 && ti_off + ti_len <= challenge_msg.len() {
        &challenge_msg[ti_off..ti_off + ti_len]
    } else {
        &[][..]
    };

    let timestamp = extract_av_timestamp(target_info).unwrap_or_else(now_filetime);

    // 1. NTOWFv2: `ResponseKeyNT = HMAC_MD5(MD4(UTF16LE(password)), UTF16LE(Uppercase(user) + domain))`
    let nt_hash = md4_digest(&encode_utf16le(password));
    let user_dom_ident = format!("{}{}", username.to_uppercase(), domain);
    let resp_key_nt = hmac_md5(&nt_hash, &encode_utf16le(&user_dom_ident));

    // 2. Client challenge & `temp` blob (`MS-NLMP §2.2.2.7`)
    let mut client_challenge = [0u8; 8];
    let _ = getrandom::fill(&mut client_challenge);

    let mut temp = Vec::with_capacity(32 + target_info.len());
    temp.extend_from_slice(&[0x01, 0x01, 0x00, 0x00]); // RespType=1, HiRespType=1
    temp.extend_from_slice(&[0u8; 4]); // Reserved
    temp.extend_from_slice(&timestamp.to_le_bytes());
    temp.extend_from_slice(&client_challenge);
    temp.extend_from_slice(&[0u8; 4]); // Reserved3
    temp.extend_from_slice(target_info);
    temp.extend_from_slice(&[0u8; 4]); // Trailing 4 zero bytes

    // 3. `NTProofStr = HMAC_MD5(ResponseKeyNT, ServerChallenge || temp)`
    let mut proof_in = Vec::with_capacity(8 + temp.len());
    proof_in.extend_from_slice(&server_challenge);
    proof_in.extend_from_slice(&temp);
    let nt_proof_str = hmac_md5(&resp_key_nt, &proof_in);

    let mut nt_challenge_resp = Vec::with_capacity(16 + temp.len());
    nt_challenge_resp.extend_from_slice(&nt_proof_str);
    nt_challenge_resp.extend_from_slice(&temp);

    let lm_challenge_resp = [0u8; 24];

    // 4. `SessionBaseKey = HMAC_MD5(ResponseKeyNT, NTProofStr)`
    let session_base_key = hmac_md5(&resp_key_nt, &nt_proof_str);
    let (exported_session_key, encrypted_random_session_key) =
        if (srv_flags & NTLMSSP_NEGOTIATE_KEY_EXCH) != 0 {
            let mut exp = [0u8; 16];
            let _ = getrandom::fill(&mut exp);
            let enc = rc4_apply(&session_base_key, &exp);
            (exp, enc)
        } else {
            (session_base_key, Vec::new())
        };

    // 5. Assemble Type 3 `AUTHENTICATE_MESSAGE` (64-byte fixed header + variable payload)
    let dom_b = encode_utf16le(domain);
    let user_b = encode_utf16le(username);
    let ws_b = encode_utf16le("VELOMOUNT");

    let mut payload = Vec::new();
    let base_off = 64u32;

    let push_sec = |payload: &mut Vec<u8>, slice: &[u8]| -> [u8; 8] {
        let off = base_off + (payload.len() as u32);
        let len = slice.len() as u16;
        payload.extend_from_slice(slice);
        let mut f = [0u8; 8];
        f[0..2].copy_from_slice(&len.to_le_bytes());
        f[2..4].copy_from_slice(&len.to_le_bytes());
        f[4..8].copy_from_slice(&off.to_le_bytes());
        f
    };

    let f_dom = push_sec(&mut payload, &dom_b);
    let f_user = push_sec(&mut payload, &user_b);
    let f_ws = push_sec(&mut payload, &ws_b);
    let f_lm = push_sec(&mut payload, &lm_challenge_resp);
    let f_nt = push_sec(&mut payload, &nt_challenge_resp);
    let f_sess = push_sec(&mut payload, &encrypted_random_session_key);

    let mut msg = Vec::with_capacity(64 + payload.len());
    msg.extend_from_slice(NTLMSSP_SIG);
    msg.extend_from_slice(&3u32.to_le_bytes()); // MessageType = 3 (AUTHENTICATE)
    msg.extend_from_slice(&f_lm);
    msg.extend_from_slice(&f_nt);
    msg.extend_from_slice(&f_dom);
    msg.extend_from_slice(&f_user);
    msg.extend_from_slice(&f_ws);
    msg.extend_from_slice(&f_sess);
    msg.extend_from_slice(&srv_flags.to_le_bytes());
    msg.extend_from_slice(&payload);

    Ok((msg, exported_session_key))
}

fn extract_av_timestamp(target_info: &[u8]) -> Option<u64> {
    let mut pos = 0usize;
    while pos + 4 <= target_info.len() {
        let av_id = u16::from_le_bytes([target_info[pos], target_info[pos + 1]]);
        let av_len = u16::from_le_bytes([target_info[pos + 2], target_info[pos + 3]]) as usize;
        pos += 4;
        if av_id == 0 || pos + av_len > target_info.len() {
            break;
        }
        if av_id == 7 && av_len == 8 {
            return Some(u64::from_le_bytes(
                target_info[pos..pos + 8].try_into().unwrap(),
            ));
        }
        pos += av_len;
    }
    None
}

fn asn1_wrap(tag: u8, content: &[u8]) -> Vec<u8> {
    let len = content.len();
    let mut out = Vec::with_capacity(4 + len);
    out.push(tag);
    if len < 128 {
        out.push(len as u8);
    } else if len <= 0xFF {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push((len & 0xFF) as u8);
    }
    out.extend_from_slice(content);
    out
}

/// Wraps an NTLMSSP Type 1 token inside a standard GSS-API SPNEGO `NegTokenInit` (`RFC 4178`).
fn wrap_spnego_neg_token_init(ntlm_token: &[u8]) -> Vec<u8> {
    // OID 1.3.6.1.5.5.2 (SPNEGO)
    const OID_SPNEGO: &[u8] = &[0x06, 0x06, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x02];
    // OID 1.3.6.1.4.1.311.2.2.10 (NTLMSSP)
    const OID_NTLMSSP: &[u8] = &[
        0x06, 0x0A, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0A,
    ];

    let mech_types_seq = asn1_wrap(0x30, OID_NTLMSSP);
    let ctx0 = asn1_wrap(0xA0, &mech_types_seq);
    let mech_tok_oct = asn1_wrap(0x04, ntlm_token);
    let ctx2 = asn1_wrap(0xA2, &mech_tok_oct);

    let mut init_seq_body = Vec::with_capacity(ctx0.len() + ctx2.len());
    init_seq_body.extend_from_slice(&ctx0);
    init_seq_body.extend_from_slice(&ctx2);
    let init_seq = asn1_wrap(0x30, &init_seq_body);
    let neg_init = asn1_wrap(0xA0, &init_seq);

    let mut app_body = Vec::with_capacity(OID_SPNEGO.len() + neg_init.len());
    app_body.extend_from_slice(OID_SPNEGO);
    app_body.extend_from_slice(&neg_init);
    asn1_wrap(0x60, &app_body)
}

/// Wraps an NTLMSSP Type 3 token inside a standard SPNEGO `NegTokenResp` (`[1] SEQUENCE { [2] OCTET STRING }`).
fn wrap_spnego_neg_token_resp(ntlm_auth: &[u8]) -> Vec<u8> {
    let oct = asn1_wrap(0x04, ntlm_auth);
    let ctx2 = asn1_wrap(0xA2, &oct);
    let seq = asn1_wrap(0x30, &ctx2);
    asn1_wrap(0xA1, &seq)
}

fn hmac_md5(key: &[u8], data: &[u8]) -> [u8; 16] {
    let mut mac = <HmacMd5 as HmacKeyInit>::new_from_slice(key).expect("HMAC-MD5 accepts any key");
    mac.update(data);
    let res = mac.finalize().into_bytes();
    let mut out = [0u8; 16];
    out.copy_from_slice(&res);
    out
}

fn rc4_apply(key: &[u8], input: &[u8]) -> Vec<u8> {
    let mut s = [0u8; 256];
    for (idx, slot) in s.iter_mut().enumerate() {
        *slot = idx as u8;
    }
    let mut j = 0usize;
    for i in 0..256 {
        j = (j + usize::from(s[i]) + usize::from(key[i % key.len()])) & 0xFF;
        s.swap(i, j);
    }
    let mut i = 0usize;
    j = 0;
    let mut out = Vec::with_capacity(input.len());
    for &b in input {
        i = (i + 1) & 0xFF;
        j = (j + usize::from(s[i])) & 0xFF;
        s.swap(i, j);
        let k = s[(usize::from(s[i]) + usize::from(s[j])) & 0xFF];
        out.push(b ^ k);
    }
    out
}

/// Pure safe Rust RFC 1320 `MD4` digest (used strictly for NTLMv2 password hash derivation `NTOWFv2`).
fn md4_digest(input: &[u8]) -> [u8; 16] {
    let bit_len = (input.len() as u64).wrapping_mul(8);
    let mut msg = input.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0x00);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());

    let mut a0: u32 = 0x6745_2301;
    let mut b0: u32 = 0xEFCD_AB89;
    let mut c0: u32 = 0x98BA_DCFE;
    let mut d0: u32 = 0x1032_5476;

    for chunk in msg.as_chunks::<64>().0 {
        let mut x = [0u32; 16];
        for (i, word) in x.iter_mut().enumerate() {
            *word = u32::from_le_bytes(chunk[i * 4..i * 4 + 4].try_into().unwrap());
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);

        // Round 1
        let f = |x: u32, y: u32, z: u32| (x & y) | (!x & z);
        for &(k, s) in &[
            (0usize, 3u32), (1, 7), (2, 11), (3, 19),
            (4, 3), (5, 7), (6, 11), (7, 19),
            (8, 3), (9, 7), (10, 11), (11, 19),
            (12, 3), (13, 7), (14, 11), (15, 19),
        ] {
            a = a.wrapping_add(f(b, c, d)).wrapping_add(x[k]).rotate_left(s);
            let tmp = d; d = c; c = b; b = a; a = tmp;
        }

        // Round 2
        let g = |x: u32, y: u32, z: u32| (x & y) | (x & z) | (y & z);
        for &(k, s) in &[
            (0usize, 3u32), (4, 5), (8, 9), (12, 13),
            (1, 3), (5, 5), (9, 9), (13, 13),
            (2, 3), (6, 5), (10, 9), (14, 13),
            (3, 3), (7, 5), (11, 9), (15, 13),
        ] {
            a = a
                .wrapping_add(g(b, c, d))
                .wrapping_add(x[k])
                .wrapping_add(0x5A82_7999)
                .rotate_left(s);
            let tmp = d; d = c; c = b; b = a; a = tmp;
        }

        // Round 3
        let h = |x: u32, y: u32, z: u32| x ^ y ^ z;
        for &(k, s) in &[
            (0usize, 3u32), (8, 9), (4, 11), (12, 15),
            (2, 3), (10, 9), (6, 11), (14, 15),
            (1, 3), (9, 9), (5, 11), (13, 15),
            (3, 3), (11, 9), (7, 11), (15, 15),
        ] {
            a = a
                .wrapping_add(h(b, c, d))
                .wrapping_add(x[k])
                .wrapping_add(0x6ED9_EBA1)
                .rotate_left(s);
            let tmp = d; d = c; c = b; b = a; a = tmp;
        }

        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }

    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&a0.to_le_bytes());
    out[4..8].copy_from_slice(&b0.to_le_bytes());
    out[8..12].copy_from_slice(&c0.to_le_bytes());
    out[12..16].copy_from_slice(&d0.to_le_bytes());
    out
}

fn encode_utf16le(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len() * 2);
    for u in s.encode_utf16() {
        out.extend_from_slice(&u.to_le_bytes());
    }
    out
}

fn decode_utf16le(bytes: &[u8]) -> String {
    let mut u16s = Vec::with_capacity(bytes.len() / 2);
    for chunk in bytes.as_chunks::<2>().0 {
        u16s.push(u16::from_le_bytes([chunk[0], chunk[1]]));
    }
    String::from_utf16_lossy(&u16s)
}

fn map_smb_ntstatus(st: u32) -> BackendError {
    match st {
        0xC000_0034 | 0xC000_003A | 0xC000_00CC => BackendError::NotFound, // OBJECT_NAME/PATH_NOT_FOUND / BAD_NETWORK_NAME
        0xC000_0035 => BackendError::AlreadyExists,                        // OBJECT_NAME_COLLISION
        0xC000_0043 => BackendError::Locked { owner: None },               // SHARING_VIOLATION
        0xC000_0022 | 0xC000_006D | 0xC000_006A | 0xC000_0121 => BackendError::PermissionDenied, // ACCESS_DENIED / LOGON_FAILURE / CANNOT_DELETE
        0xC000_0103 => BackendError::NotADirectory,                        // NOT_A_DIRECTORY
        0xC000_00BA => BackendError::IsADirectory,                         // FILE_IS_A_DIRECTORY
        0xC000_0101 => BackendError::DirectoryNotEmpty,                    // DIRECTORY_NOT_EMPTY
        0xC000_007F => BackendError::DiskFull,                             // DISK_FULL
        0xC000_00A2 => BackendError::ReadOnly,                             // MEDIA_WRITE_PROTECTED
        0xC000_0033 => BackendError::InvalidPath,                          // OBJECT_NAME_INVALID
        _ => BackendError::Io(format!("SMB2 NTSTATUS 0x{st:08X}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifies_rfc1320_md4_and_rfc4493_aes128_cmac_official_vectors() {
        // 1. RFC 1320 Appendix A.5 MD4("abc") = a448017aaf21d8525fc10ae87aa6729d
        assert_eq!(
            md4_digest(b"abc"),
            [
                0xa4, 0x48, 0x01, 0x7a, 0xaf, 0x21, 0xd8, 0x52,
                0x5f, 0xc1, 0x0a, 0xe8, 0x7a, 0xa6, 0x72, 0x9d
            ]
        );
        // MS-NLMP §4.2.1 NT Hash of "Password" = a4f49c406510bdcab6824ee7c30fd852
        assert_eq!(
            md4_digest(&encode_utf16le("Password")),
            [
                0xa4, 0xf4, 0x9c, 0x40, 0x65, 0x10, 0xbd, 0xca,
                0xb6, 0x82, 0x4e, 0xe7, 0xc3, 0x0f, 0xd8, 0x52
            ]
        );

        // 2. RFC 4493 §4 Test Vector (AES-128-CMAC, 16-byte & 40-byte messages)
        let key: [u8; 16] = [
            0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
            0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c,
        ];
        let m16: [u8; 16] = [
            0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96,
            0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17, 0x2a,
        ];
        assert_eq!(
            aes128_cmac(&key, &m16),
            [
                0x07, 0x0a, 0x16, 0xb4, 0x6b, 0x4d, 0x41, 0x44,
                0xf7, 0x9b, 0xdd, 0x9d, 0xd0, 0x4a, 0x28, 0x7c
            ]
        );
        assert_eq!(
            aes128_cmac(&key, &[]),
            [
                0xbb, 0x1d, 0x69, 0x29, 0xe9, 0x59, 0x37, 0x28,
                0x7f, 0xa3, 0x7d, 0x12, 0x9b, 0x75, 0x67, 0x46
            ]
        );
    }

    #[test]
    fn smb_retained_handle_prefix_matching_and_sharing_violation_mapping() {
        assert!(smb_path_matches_target("Media\\Clip.mp4", "media\\clip.mp4", false));
        assert!(!smb_path_matches_target("Media\\Clip.mp4", "Media", false));
        assert!(smb_path_matches_target("Media\\Clip.mp4", "Media", true));
        assert!(smb_path_matches_target("Media\\Sub\\Clip.mp4", "media", true));
        // Must NOT false-match sibling prefixes (`Media2` vs `Media`)
        assert!(!smb_path_matches_target("Media2\\Clip.mp4", "Media", true));
        assert_eq!(
            map_smb_ntstatus(0xC000_0043),
            BackendError::Locked { owner: None }
        );
    }
}
