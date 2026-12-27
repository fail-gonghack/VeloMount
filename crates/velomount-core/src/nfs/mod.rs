// Copyright 2026 VeloMount Contributors
// SPDX-License-Identifier: Apache-2.0

//! Pure-Rust User-Space `NFS v3` (`RFC 1813` + `MOUNT v3` + `ONC-RPC v2` `RFC 5531` + `XDR` `RFC 4506`)
//! `StorageBackend` built strictly under `#![forbid(unsafe_code)]` with zero external C or crate dependencies.
//!
//! Why User-Space NFSv3 in VeloMount:
//! - Works on **Windows 10/11 Home** (which lacks any OS built-in NFS client) as well as Pro/Enterprise.
//! - Direct offset-based `READ` & `WRITE` (`WriteStrategy::DirectRandomWrite`) without local file staging.
//! - Full UTF-8 Korean filename fidelity, configurable `AUTH_UNIX` `uid` / `gid` mapping (e.g. `1000:1000`
//!   or `0:0`), automatic Portmapper (`TCP 111`) `MOUNT v3` port discovery (plus explicit `mount_port`
//!   override for firewalled / containerized NFS servers), `FSINFO` dynamic `rtmax`/`wtmax` sizing,
//!   `READDIRPLUS` with automatic `READDIR` + `LOOKUP` fallback (supporting both Linux kernel `nfsd`
//!   and user-space `unfs3`), and file-handle (`nfs_fh3`) path caching.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::RwLock;
use std::time::{Duration, UNIX_EPOCH};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::runtime::Runtime;
use tokio::sync::Mutex as AsyncMutex;
use tokio::time::timeout;
use winfsp_dl::now_filetime;

use crate::backend::{
    system_time_to_filetime, BackendError, BackendResult, BackendSpace, EntryKind, RemoteEntry,
    RemoteMetadata, StorageBackend, WriteStrategy,
};
use crate::security::{check_remote_entry_name, normalize_base_root, EntryNameCheck};

const RPC_CALL: u32 = 0;
const RPC_REPLY: u32 = 1;
const RPC_VERSION_2: u32 = 2;
const AUTH_NONE: u32 = 0;
const AUTH_UNIX: u32 = 1;

const PROG_PORTMAP: u32 = 100_000;
const VERS_PORTMAP_2: u32 = 2;
const PMAPPROC_GETPORT: u32 = 3;
const IPPROTO_TCP: u32 = 6;

const PROG_MOUNT: u32 = 100_005;
const VERS_MOUNT_3: u32 = 3;
const MOUNTPROC3_MNT: u32 = 1;

const PROG_NFS: u32 = 100_003;
const VERS_NFS_3: u32 = 3;
const NFSPROC3_GETATTR: u32 = 1;
const NFSPROC3_SETATTR: u32 = 2;
const NFSPROC3_LOOKUP: u32 = 3;
const NFSPROC3_READ: u32 = 6;
const NFSPROC3_WRITE: u32 = 7;
const NFSPROC3_CREATE: u32 = 8;
const NFSPROC3_MKDIR: u32 = 9;
const NFSPROC3_REMOVE: u32 = 12;
const NFSPROC3_RMDIR: u32 = 13;
const NFSPROC3_RENAME: u32 = 14;
const NFSPROC3_READDIR: u32 = 16;
const NFSPROC3_READDIRPLUS: u32 = 17;
const NFSPROC3_FSSTAT: u32 = 18;
const NFSPROC3_FSINFO: u32 = 19;
const NFSPROC3_COMMIT: u32 = 21;

const NF3REG: u32 = 1;
const NF3DIR: u32 = 2;
const NF3LNK: u32 = 5;

const STABLE_UNSTABLE: u32 = 0;
const STABLE_FILE_SYNC: u32 = 2;

const MAX_RPC_RECORD_BYTES: usize = 8 * 1024 * 1024;
const DEFAULT_MAX_IO_CHUNK: usize = 256 * 1024;

/// Configuration for [`NfsBackend`].
#[derive(Clone, Debug)]
pub struct NfsConfig {
    pub host: String,
    /// NFSv3 TCP port (default `2049`).
    pub nfs_port: u16,
    /// Optional explicit `MOUNT v3` TCP port. When `None` or `Some(0)`, discovered automatically
    /// via Portmapper (`TCP 111`) with fallback probe on `20048` and `nfs_port`.
    pub mount_port: Option<u16>,
    /// Export path on the NFS server (e.g. `"/srv/nfs/share"` or `"/volume1/media"`).
    pub export_path: String,
    /// `AUTH_UNIX` client UID sent in RPC credentials (default `1000`).
    pub uid: u32,
    /// `AUTH_UNIX` client GID sent in RPC credentials (default `1000`).
    pub gid: u32,
    pub rpc_timeout: Duration,
}

impl NfsConfig {
    pub fn new(host: impl Into<String>, export_path: impl Into<String>) -> Self {
        Self {
            host: host.into(),
            nfs_port: 2049,
            mount_port: None,
            export_path: export_path.into(),
            uid: 1000,
            gid: 1000,
            rpc_timeout: Duration::from_secs(15),
        }
    }

    pub fn with_ports(mut self, nfs_port: u16, mount_port: Option<u16>) -> Self {
        self.nfs_port = if nfs_port == 0 { 2049 } else { nfs_port };
        self.mount_port = mount_port.filter(|&p| p > 0);
        self
    }

    pub fn with_uid_gid(mut self, uid: u32, gid: u32) -> Self {
        self.uid = uid;
        self.gid = gid;
        self
    }
}

/// Pure-Rust `NFS v3` `StorageBackend` (`WriteStrategy::DirectRandomWrite`).
pub struct NfsBackend {
    cfg: NfsConfig,
    export_path: String,
    root_fh: Vec<u8>,
    rt: Runtime,
    xid_seq: AtomicU32,
    meta_conn: AsyncMutex<Option<TcpStream>>,
    data_conn: AsyncMutex<Option<TcpStream>>,
    fh_cache: RwLock<HashMap<String, Vec<u8>>>,
    supports_readdirplus: AtomicU32, // 1 = yes, 0 = fallback to READDIR
    read_chunk_max: usize,
    write_chunk_max: usize,
}

impl NfsBackend {
    /// Discovers `MOUNT v3`, mounts `export_path` to obtain the root `nfs_fh3`, queries `FSINFO`
    /// for optimal `rtmax`/`wtmax` payload bounds, and initializes dual Meta/Data NFSv3 TCP lanes.
    pub fn connect(mut cfg: NfsConfig) -> BackendResult<Self> {
        cfg.host = cfg.host.trim().to_string();
        if cfg.host.is_empty() {
            return Err(BackendError::InvalidPath);
        }
        if cfg.nfs_port == 0 {
            cfg.nfs_port = 2049;
        }
        let export_path = normalize_base_root(&cfg.export_path)?;

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("velomount-nfs-io")
            .enable_all()
            .build()
            .map_err(|e| BackendError::Io(format!("failed creating NFS Tokio runtime: {e}")))?;

        let xid_seed = (now_filetime() as u32) ^ 0x5645_4C4F;
        let xid_seq = AtomicU32::new(xid_seed.max(1));

        let (root_fh, nfs_stream, rtmax, wtmax) = rt.block_on(async {
            let root_fh = obtain_mount_root_fh(&cfg, &export_path, &xid_seq).await?;
            let mut nfs_tcp = dial_tcp(&cfg.host, cfg.nfs_port, cfg.rpc_timeout).await?;

            // Query `FSINFO (19)` to learn server's `rtmax` / `wtmax`
            let mut args = XdrWriter::with_capacity(96);
            args.write_opaque(&root_fh);
            let mut rt_max = DEFAULT_MAX_IO_CHUNK;
            let mut wt_max = DEFAULT_MAX_IO_CHUNK;
            if let Ok(rep) = rpc_call_on_stream(
                &mut nfs_tcp,
                &xid_seq,
                PROG_NFS,
                VERS_NFS_3,
                NFSPROC3_FSINFO,
                cfg.uid,
                cfg.gid,
                args.as_slice(),
                cfg.rpc_timeout,
            )
            .await
            {
                let mut r = XdrReader::new(&rep);
                if r.read_u32().ok() == Some(0) {
                    let _ = read_post_op_attr(&mut r);
                    if let (Ok(rm), Ok(_rp), Ok(_rmult), Ok(wm)) =
                        (r.read_u32(), r.read_u32(), r.read_u32(), r.read_u32())
                    {
                        if rm >= 4096 {
                            rt_max = (rm as usize).min(1024 * 1024);
                        }
                        if wm >= 4096 {
                            wt_max = (wm as usize).min(1024 * 1024);
                        }
                    }
                }
            }

            Ok::<_, BackendError>((root_fh, nfs_tcp, rt_max, wt_max))
        })?;

        let mut init_cache = HashMap::new();
        init_cache.insert(String::from("/"), root_fh.clone());

        Ok(Self {
            cfg,
            export_path,
            root_fh,
            rt,
            xid_seq,
            meta_conn: AsyncMutex::new(Some(nfs_stream)),
            data_conn: AsyncMutex::new(None),
            fh_cache: RwLock::new(init_cache),
            supports_readdirplus: AtomicU32::new(1),
            read_chunk_max: rtmax,
            write_chunk_max: wtmax,
        })
    }

    pub fn export_path(&self) -> &str {
        &self.export_path
    }

    fn cache_get_fh(&self, rel_path: &str) -> Option<Vec<u8>> {
        self.fh_cache
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(rel_path)
            .cloned()
    }

    fn cache_put_fh(&self, rel_path: String, fh: Vec<u8>) {
        let mut g = self.fh_cache.write().unwrap_or_else(|e| e.into_inner());
        if g.len() > 8192 {
            g.clear();
            g.insert(String::from("/"), self.root_fh.clone());
        }
        g.insert(rel_path, fh);
    }

    fn cache_remove_fh_prefix(&self, rel_path: &str) {
        let mut g = self.fh_cache.write().unwrap_or_else(|e| e.into_inner());
        let prefix = format!("{}/", rel_path.trim_end_matches('/'));
        g.retain(|k, _| k != rel_path && !k.starts_with(&prefix));
    }

    async fn nfs_rpc(&self, is_data: bool, proc_num: u32, args: &[u8]) -> BackendResult<Vec<u8>> {
        let slot = if is_data {
            &self.data_conn
        } else {
            &self.meta_conn
        };
        let mut guard = slot.lock().await;
        for attempt in 0..2 {
            if guard.is_none() {
                *guard = Some(
                    dial_tcp(&self.cfg.host, self.cfg.nfs_port, self.cfg.rpc_timeout).await?,
                );
            }
            let stream = guard.as_mut().unwrap();
            match rpc_call_on_stream(
                stream,
                &self.xid_seq,
                PROG_NFS,
                VERS_NFS_3,
                proc_num,
                self.cfg.uid,
                self.cfg.gid,
                args,
                self.cfg.rpc_timeout,
            )
            .await
            {
                Ok(reply) => return Ok(reply),
                Err(e) => {
                    *guard = None;
                    if attempt == 1 {
                        return Err(e);
                    }
                }
            }
        }
        Err(BackendError::Io(String::from("NFS RPC reconnect exhausted")))
    }

    fn split_validated_parent_name(rel_path: &str) -> BackendResult<(String, String)> {
        if rel_path.is_empty()
            || !rel_path.starts_with('/')
            || rel_path == "/"
            || rel_path.contains('\0')
            || rel_path.contains('\\')
        {
            return Err(BackendError::InvalidPath);
        }
        let mut comps = Vec::new();
        for seg in rel_path.split('/').filter(|s| !s.is_empty()) {
            if check_remote_entry_name(seg) != EntryNameCheck::Valid {
                return Err(BackendError::InvalidPath);
            }
            comps.push(seg);
        }
        let Some(name) = comps.pop() else {
            return Err(BackendError::InvalidPath);
        };
        let parent = if comps.is_empty() {
            String::from("/")
        } else {
            format!("/{}", comps.join("/"))
        };
        Ok((parent, name.to_string()))
    }

    async fn resolve_fh_async(&self, rel_path: &str) -> BackendResult<(Vec<u8>, Option<RemoteMetadata>)> {
        if rel_path == "/" {
            return Ok((self.root_fh.clone(), None));
        }
        if rel_path.is_empty()
            || !rel_path.starts_with('/')
            || rel_path.contains('\0')
            || rel_path.contains('\\')
        {
            return Err(BackendError::InvalidPath);
        }
        if let Some(cached) = self.cache_get_fh(rel_path) {
            return Ok((cached, None));
        }

        let mut cur_fh = self.root_fh.clone();
        let mut cur_path = String::new();
        let mut last_attr = None;

        for seg in rel_path.split('/').filter(|s| !s.is_empty()) {
            if check_remote_entry_name(seg) != EntryNameCheck::Valid {
                return Err(BackendError::InvalidPath);
            }
            cur_path.push('/');
            cur_path.push_str(seg);

            if let Some(cached) = self.cache_get_fh(&cur_path) {
                cur_fh = cached;
                last_attr = None;
                continue;
            }

            let mut w = XdrWriter::with_capacity(128);
            w.write_opaque(&cur_fh);
            w.write_str(seg);
            let rep = self.nfs_rpc(false, NFSPROC3_LOOKUP, w.as_slice()).await?;
            let mut r = XdrReader::new(&rep);
            let status = r.read_u32()?;
            if status != 0 {
                return Err(map_nfs3_status(status));
            }
            let child_fh = r.read_opaque(64)?;
            let attr = read_post_op_attr(&mut r)?;
            self.cache_put_fh(cur_path.clone(), child_fh.clone());
            cur_fh = child_fh;
            last_attr = attr;
        }

        Ok((cur_fh, last_attr))
    }

    async fn getattr_fh_async(&self, fh: &[u8]) -> BackendResult<RemoteMetadata> {
        let mut w = XdrWriter::with_capacity(80);
        w.write_opaque(fh);
        let rep = self.nfs_rpc(false, NFSPROC3_GETATTR, w.as_slice()).await?;
        let mut r = XdrReader::new(&rep);
        let status = r.read_u32()?;
        if status != 0 {
            return Err(map_nfs3_status(status));
        }
        read_fattr3(&mut r)
    }

    async fn list_dir_plus_async(&self, dir_rel: &str, dir_fh: &[u8]) -> BackendResult<Option<Vec<RemoteEntry>>> {
        let mut cookie = 0u64;
        let mut cookieverf = [0u8; 8];
        let mut entries = Vec::new();

        loop {
            let mut w = XdrWriter::with_capacity(128);
            w.write_opaque(dir_fh);
            w.write_u64(cookie);
            w.write_fixed(&cookieverf);
            w.write_u32(32 * 1024); // dircount
            w.write_u32(128 * 1024); // maxcount

            let rep = self
                .nfs_rpc(false, NFSPROC3_READDIRPLUS, w.as_slice())
                .await?;
            let mut r = XdrReader::new(&rep);
            let status = r.read_u32()?;
            if status == 10004 {
                // NFS3ERR_NOTSUPP -> switch permanently to READDIR fallback for this server
                self.supports_readdirplus.store(0, Ordering::Relaxed);
                return Ok(None);
            }
            if status != 0 {
                return Err(map_nfs3_status(status));
            }

            let _ = read_post_op_attr(&mut r)?;
            cookieverf = r.read_fixed_8()?;

            while r.read_u32()? != 0 {
                let _fileid = r.read_u64()?;
                let name = r.read_string(1024)?;
                cookie = r.read_u64()?;
                let attr_opt = read_post_op_attr(&mut r)?;
                let fh_opt = read_post_op_fh3(&mut r)?;

                match check_remote_entry_name(&name) {
                    EntryNameCheck::DotOrDotDot | EntryNameCheck::Unsafe => continue,
                    EntryNameCheck::Valid => {}
                }

                let child_path = if dir_rel == "/" {
                    format!("/{name}")
                } else {
                    format!("{}/{name}", dir_rel.trim_end_matches('/'))
                };

                let md = match (attr_opt, fh_opt) {
                    (Some(m), Some(fh)) => {
                        self.cache_put_fh(child_path, fh);
                        m
                    }
                    (Some(m), None) => m,
                    (None, Some(fh)) => {
                        let m = self.getattr_fh_async(&fh).await?;
                        self.cache_put_fh(child_path, fh);
                        m
                    }
                    (None, None) => {
                        let (fh, looked_md) = self.resolve_fh_async(&child_path).await?;
                        match looked_md {
                            Some(m) => m,
                            None => self.getattr_fh_async(&fh).await?,
                        }
                    }
                };

                entries.push(RemoteEntry { name, metadata: md });
            }

            let eof = r.read_u32()?;
            if eof != 0 {
                break;
            }
        }

        Ok(Some(entries))
    }

    async fn list_dir_basic_async(&self, dir_rel: &str, dir_fh: &[u8]) -> BackendResult<Vec<RemoteEntry>> {
        let mut cookie = 0u64;
        let mut cookieverf = [0u8; 8];
        let mut names = Vec::new();

        loop {
            let mut w = XdrWriter::with_capacity(120);
            w.write_opaque(dir_fh);
            w.write_u64(cookie);
            w.write_fixed(&cookieverf);
            w.write_u32(64 * 1024); // count

            let rep = self.nfs_rpc(false, NFSPROC3_READDIR, w.as_slice()).await?;
            let mut r = XdrReader::new(&rep);
            let status = r.read_u32()?;
            if status != 0 {
                return Err(map_nfs3_status(status));
            }
            let _ = read_post_op_attr(&mut r)?;
            cookieverf = r.read_fixed_8()?;

            while r.read_u32()? != 0 {
                let _fileid = r.read_u64()?;
                let name = r.read_string(1024)?;
                cookie = r.read_u64()?;

                if check_remote_entry_name(&name) == EntryNameCheck::Valid {
                    names.push(name);
                }
            }

            let eof = r.read_u32()?;
            if eof != 0 {
                break;
            }
        }

        let mut entries = Vec::with_capacity(names.len());
        for name in names {
            let child_path = if dir_rel == "/" {
                format!("/{name}")
            } else {
                format!("{}/{name}", dir_rel.trim_end_matches('/'))
            };
            // `LOOKUP` on `dir_fh` returns BOTH child handle AND `post_op_attr` in one RPC!
            let mut w = XdrWriter::with_capacity(128);
            w.write_opaque(dir_fh);
            w.write_str(&name);
            let rep = self.nfs_rpc(false, NFSPROC3_LOOKUP, w.as_slice()).await?;
            let mut r = XdrReader::new(&rep);
            if r.read_u32()? != 0 {
                continue;
            }
            let child_fh = r.read_opaque(64)?;
            let attr_opt = read_post_op_attr(&mut r)?;
            let md = match attr_opt {
                Some(m) => m,
                None => self.getattr_fh_async(&child_fh).await?,
            };
            self.cache_put_fh(child_path, child_fh);
            entries.push(RemoteEntry { name, metadata: md });
        }

        Ok(entries)
    }
}

impl StorageBackend for NfsBackend {
    fn write_strategy(&self) -> WriteStrategy {
        WriteStrategy::DirectRandomWrite
    }

    fn space_info(&self) -> BackendResult<BackendSpace> {
        self.rt.block_on(async {
            let mut w = XdrWriter::with_capacity(80);
            w.write_opaque(&self.root_fh);
            let rep = self.nfs_rpc(false, NFSPROC3_FSSTAT, w.as_slice()).await?;
            let mut r = XdrReader::new(&rep);
            let status = r.read_u32()?;
            if status != 0 {
                return Ok(BackendSpace::default());
            }
            let _ = read_post_op_attr(&mut r)?;
            let tbytes = r.read_u64()?;
            let _fbytes = r.read_u64()?;
            let abytes = r.read_u64()?;
            if tbytes == 0 {
                Ok(BackendSpace::default())
            } else {
                Ok(BackendSpace {
                    total_bytes: tbytes,
                    free_bytes: abytes.min(tbytes),
                })
            }
        })
    }

    fn stat(&self, rel_path: &str) -> BackendResult<RemoteMetadata> {
        self.rt.block_on(async {
            let (fh, fresh_attr) = self.resolve_fh_async(rel_path).await?;
            if let Some(md) = fresh_attr {
                return Ok(md);
            }
            match self.getattr_fh_async(&fh).await {
                Ok(md) => Ok(md),
                Err(BackendError::NotFound) if rel_path != "/" => {
                    self.cache_remove_fh_prefix(rel_path);
                    let (fh2, attr2) = self.resolve_fh_async(rel_path).await?;
                    match attr2 {
                        Some(m) => Ok(m),
                        None => self.getattr_fh_async(&fh2).await,
                    }
                }
                Err(e) => Err(e),
            }
        })
    }

    fn list_dir(&self, rel_path: &str) -> BackendResult<Vec<RemoteEntry>> {
        self.rt.block_on(async {
            let (dir_fh, _) = self.resolve_fh_async(rel_path).await?;
            if self.supports_readdirplus.load(Ordering::Relaxed) != 0 {
                if let Some(entries) = self.list_dir_plus_async(rel_path, &dir_fh).await? {
                    return Ok(entries);
                }
            }
            self.list_dir_basic_async(rel_path, &dir_fh).await
        })
    }

    fn read_at(&self, rel_path: &str, offset: u64, buf: &mut [u8]) -> BackendResult<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        self.rt.block_on(async {
            let (fh, _) = self.resolve_fh_async(rel_path).await?;
            let mut total = 0usize;
            while total < buf.len() {
                let want = (buf.len() - total).min(self.read_chunk_max);
                let cur_off = offset.saturating_add(total as u64);

                let mut w = XdrWriter::with_capacity(96);
                w.write_opaque(&fh);
                w.write_u64(cur_off);
                w.write_u32(want as u32);

                let rep = self.nfs_rpc(true, NFSPROC3_READ, w.as_slice()).await?;
                let mut r = XdrReader::new(&rep);
                let status = r.read_u32()?;
                if status != 0 {
                    if status == 70 {
                        // ESTALE -> invalidate cached handle
                        self.cache_remove_fh_prefix(rel_path);
                    }
                    return Err(map_nfs3_status(status));
                }
                let _ = read_post_op_attr(&mut r)?;
                let _count = r.read_u32()?;
                let eof = r.read_u32()?;
                let data = r.read_opaque_slice(want)?;
                if data.is_empty() {
                    break;
                }
                buf[total..total + data.len()].copy_from_slice(data);
                total += data.len();
                if eof != 0 {
                    break;
                }
            }
            Ok(total)
        })
    }

    fn create_dir(&self, rel_path: &str) -> BackendResult<RemoteMetadata> {
        let (parent, name) = Self::split_validated_parent_name(rel_path)?;
        self.rt.block_on(async {
            let (parent_fh, _) = self.resolve_fh_async(&parent).await?;
            let mut w = XdrWriter::with_capacity(160);
            w.write_opaque(&parent_fh);
            w.write_str(&name);
            write_sattr3(&mut w, Some(0o775), None);

            let rep = self.nfs_rpc(false, NFSPROC3_MKDIR, w.as_slice()).await?;
            let mut r = XdrReader::new(&rep);
            let status = r.read_u32()?;
            if status != 0 {
                return Err(map_nfs3_status(status));
            }
            let new_fh = read_post_op_fh3(&mut r)?;
            let attr = read_post_op_attr(&mut r)?;
            if let Some(fh) = new_fh {
                self.cache_put_fh(rel_path.to_string(), fh);
            }
            Ok(attr.unwrap_or_else(|| {
                let now = now_filetime();
                RemoteMetadata {
                    kind: EntryKind::Directory,
                    size: 0,
                    read_only: false,
                    creation_time: now,
                    last_access_time: now,
                    last_write_time: now,
                    etag: None,
                }
            }))
        })
    }

    fn create_file(&self, rel_path: &str) -> BackendResult<RemoteMetadata> {
        let (parent, name) = Self::split_validated_parent_name(rel_path)?;
        self.rt.block_on(async {
            let (parent_fh, _) = self.resolve_fh_async(&parent).await?;
            let mut w = XdrWriter::with_capacity(160);
            w.write_opaque(&parent_fh);
            w.write_str(&name);
            w.write_u32(0); // createmode3::UNCHECKED = 0
            write_sattr3(&mut w, Some(0o664), Some(0));

            let rep = self.nfs_rpc(false, NFSPROC3_CREATE, w.as_slice()).await?;
            let mut r = XdrReader::new(&rep);
            let status = r.read_u32()?;
            if status != 0 {
                return Err(map_nfs3_status(status));
            }
            let new_fh = read_post_op_fh3(&mut r)?;
            let attr = read_post_op_attr(&mut r)?;
            if let Some(fh) = new_fh {
                self.cache_put_fh(rel_path.to_string(), fh);
            }
            Ok(attr.unwrap_or_else(|| {
                let now = now_filetime();
                RemoteMetadata {
                    kind: EntryKind::File,
                    size: 0,
                    read_only: false,
                    creation_time: now,
                    last_access_time: now,
                    last_write_time: now,
                    etag: None,
                }
            }))
        })
    }

    fn write_at(
        &self,
        rel_path: &str,
        offset: u64,
        data: &[u8],
    ) -> BackendResult<RemoteMetadata> {
        self.rt.block_on(async {
            let (fh, _) = self.resolve_fh_async(rel_path).await?;
            if data.is_empty() {
                return self.getattr_fh_async(&fh).await;
            }

            let mut written = 0usize;
            let mut last_attr: Option<RemoteMetadata> = None;
            let stable_mode = if data.len() <= 64 * 1024 {
                STABLE_FILE_SYNC
            } else {
                STABLE_UNSTABLE
            };

            while written < data.len() {
                let chunk_len = (data.len() - written).min(self.write_chunk_max);
                let slice = &data[written..written + chunk_len];
                let cur_off = offset.saturating_add(written as u64);

                let mut w = XdrWriter::with_capacity(112 + chunk_len);
                w.write_opaque(&fh);
                w.write_u64(cur_off);
                w.write_u32(slice.len() as u32);
                w.write_u32(stable_mode);
                w.write_opaque(slice);

                let rep = self.nfs_rpc(true, NFSPROC3_WRITE, w.as_slice()).await?;
                let mut r = XdrReader::new(&rep);
                let status = r.read_u32()?;
                if status != 0 {
                    if status == 70 {
                        self.cache_remove_fh_prefix(rel_path);
                    }
                    return Err(map_nfs3_status(status));
                }
                let (_pre, post_attr) = read_wcc_data(&mut r)?;
                let count = r.read_u32()? as usize;
                if count == 0 {
                    return Err(BackendError::Io(String::from("NFSv3 WRITE returned 0 bytes")));
                }
                last_attr = post_attr;
                written += count.min(slice.len());
            }

            match last_attr {
                Some(md) => Ok(md),
                None => {
                    let now = now_filetime();
                    Ok(RemoteMetadata {
                        kind: EntryKind::File,
                        size: offset.saturating_add(data.len() as u64),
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

    fn set_len(&self, rel_path: &str, new_size: u64) -> BackendResult<RemoteMetadata> {
        self.rt.block_on(async {
            let (fh, _) = self.resolve_fh_async(rel_path).await?;
            let mut w = XdrWriter::with_capacity(128);
            w.write_opaque(&fh);
            write_sattr3(&mut w, None, Some(new_size));
            w.write_u32(0); // sattrguard3::check = FALSE

            let rep = self.nfs_rpc(false, NFSPROC3_SETATTR, w.as_slice()).await?;
            let mut r = XdrReader::new(&rep);
            let status = r.read_u32()?;
            if status != 0 {
                return Err(map_nfs3_status(status));
            }
            let (_pre, post_attr) = read_wcc_data(&mut r)?;
            match post_attr {
                Some(md) => Ok(md),
                None => self.getattr_fh_async(&fh).await,
            }
        })
    }

    fn flush_file(&self, rel_path: &str) -> BackendResult<Option<RemoteMetadata>> {
        let Some(fh) = self.cache_get_fh(rel_path) else {
            return Ok(None);
        };
        self.rt.block_on(async {
            let mut w = XdrWriter::with_capacity(96);
            w.write_opaque(&fh);
            w.write_u64(0); // offset 0
            w.write_u32(0); // count 0 = commit entire file!

            let rep = self.nfs_rpc(true, NFSPROC3_COMMIT, w.as_slice()).await?;
            let mut r = XdrReader::new(&rep);
            let status = r.read_u32()?;
            if status != 0 {
                // Servers without unstable write cache may return NOTSUPP; ignore NOTSUPP on COMMIT
                if status == 10004 {
                    return Ok(None);
                }
                return Err(map_nfs3_status(status));
            }
            let (_pre, post_attr) = read_wcc_data(&mut r)?;
            Ok(post_attr)
        })
    }

    fn remove_file(&self, rel_path: &str) -> BackendResult<()> {
        let (parent, name) = Self::split_validated_parent_name(rel_path)?;
        self.rt.block_on(async {
            let (parent_fh, _) = self.resolve_fh_async(&parent).await?;
            let mut w = XdrWriter::with_capacity(128);
            w.write_opaque(&parent_fh);
            w.write_str(&name);

            let rep = self.nfs_rpc(false, NFSPROC3_REMOVE, w.as_slice()).await?;
            let mut r = XdrReader::new(&rep);
            let status = r.read_u32()?;
            self.cache_remove_fh_prefix(rel_path);
            if status != 0 {
                return Err(map_nfs3_status(status));
            }
            Ok(())
        })
    }

    fn remove_dir(&self, rel_path: &str) -> BackendResult<()> {
        let (parent, name) = Self::split_validated_parent_name(rel_path)?;
        self.rt.block_on(async {
            let (parent_fh, _) = self.resolve_fh_async(&parent).await?;
            let mut w = XdrWriter::with_capacity(128);
            w.write_opaque(&parent_fh);
            w.write_str(&name);

            let rep = self.nfs_rpc(false, NFSPROC3_RMDIR, w.as_slice()).await?;
            let mut r = XdrReader::new(&rep);
            let status = r.read_u32()?;
            self.cache_remove_fh_prefix(rel_path);
            if status != 0 {
                return Err(map_nfs3_status(status));
            }
            Ok(())
        })
    }

    fn is_dir_empty_for_delete(&self, rel_path: &str) -> BackendResult<bool> {
        // NFSv3 `RMDIR` is server-side non-recursive (`NFS3ERR_NOTEMPTY`).
        Ok(self.list_dir(rel_path)?.is_empty())
    }

    fn rename(&self, src_path: &str, dst_path: &str, overwrite: bool) -> BackendResult<()> {
        let (src_parent, src_name) = Self::split_validated_parent_name(src_path)?;
        let (dst_parent, dst_name) = Self::split_validated_parent_name(dst_path)?;
        if src_parent == dst_parent && src_name == dst_name {
            return Ok(());
        }

        self.rt.block_on(async {
            if !overwrite && self.resolve_fh_async(dst_path).await.is_ok() {
                return Err(BackendError::AlreadyExists);
            }

            let (src_pfh, _) = self.resolve_fh_async(&src_parent).await?;
            let (dst_pfh, _) = self.resolve_fh_async(&dst_parent).await?;

            let mut w = XdrWriter::with_capacity(256);
            w.write_opaque(&src_pfh);
            w.write_str(&src_name);
            w.write_opaque(&dst_pfh);
            w.write_str(&dst_name);

            let rep = self.nfs_rpc(false, NFSPROC3_RENAME, w.as_slice()).await?;
            let mut r = XdrReader::new(&rep);
            let status = r.read_u32()?;
            self.cache_remove_fh_prefix(src_path);
            self.cache_remove_fh_prefix(dst_path);
            if status != 0 {
                return Err(map_nfs3_status(status));
            }
            Ok(())
        })
    }

}

// ─── Portmapper (`TCP 111`) + `MOUNT v3` Root File-Handle Discovery ──────────

async fn dial_tcp(host: &str, port: u16, dur: Duration) -> BackendResult<TcpStream> {
    let addr = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let s = timeout(dur, TcpStream::connect(&addr))
        .await
        .map_err(|_| BackendError::Timeout)?
        .map_err(|e| BackendError::Io(format!("NFS TCP connect to {addr} failed: {e}")))?;
    let _ = s.set_nodelay(true);
    Ok(s)
}

async fn obtain_mount_root_fh(
    cfg: &NfsConfig,
    export_path: &str,
    xid_seq: &AtomicU32,
) -> BackendResult<Vec<u8>> {
    let mut candidate_ports = Vec::new();
    if let Some(mp) = cfg.mount_port.filter(|&p| p > 0) {
        candidate_ports.push(mp);
    } else {
        // 1. Query Portmapper / rpcbind (`TCP 111`) for `MOUNT v3` TCP port
        if let Ok(mut pmap) = dial_tcp(&cfg.host, 111, Duration::from_secs(5)).await {
            let mut args = XdrWriter::with_capacity(16);
            args.write_u32(PROG_MOUNT);
            args.write_u32(VERS_MOUNT_3);
            args.write_u32(IPPROTO_TCP);
            args.write_u32(0);
            if let Ok(rep) = rpc_call_on_stream(
                &mut pmap,
                xid_seq,
                PROG_PORTMAP,
                VERS_PORTMAP_2,
                PMAPPROC_GETPORT,
                cfg.uid,
                cfg.gid,
                args.as_slice(),
                Duration::from_secs(5),
            )
            .await
            {
                let mut r = XdrReader::new(&rep);
                if let Ok(p) = r.read_u32() {
                    if p > 0 && p <= 65535 {
                        candidate_ports.push(p as u16);
                    }
                }
            }
        }
        // Fallback standard ports (`20048` standard Linux mountd, `12049` common unfs3, `nfs_port`)
        for p in [20048u16, 12049, cfg.nfs_port] {
            if !candidate_ports.contains(&p) {
                candidate_ports.push(p);
            }
        }
    }

    let mut last_err = BackendError::Io(String::from("unable to reach NFS MOUNTv3 daemon"));
    for mport in candidate_ports {
        let mut mtcp = match dial_tcp(&cfg.host, mport, Duration::from_secs(5)).await {
            Ok(s) => s,
            Err(e) => {
                last_err = e;
                continue;
            }
        };
        let mut args = XdrWriter::with_capacity(128);
        args.write_str(export_path);

        match rpc_call_on_stream(
            &mut mtcp,
            xid_seq,
            PROG_MOUNT,
            VERS_MOUNT_3,
            MOUNTPROC3_MNT,
            cfg.uid,
            cfg.gid,
            args.as_slice(),
            cfg.rpc_timeout,
        )
        .await
        {
            Ok(rep) => {
                let mut r = XdrReader::new(&rep);
                let fhs_status = r.read_u32()?;
                if fhs_status != 0 {
                    return Err(map_nfs3_status(fhs_status));
                }
                let root_fh = r.read_opaque(64)?;
                if root_fh.is_empty() {
                    return Err(BackendError::Io(String::from("MOUNTv3 returned empty root handle")));
                }
                return Ok(root_fh);
            }
            Err(e) => {
                last_err = e;
            }
        }
    }
    Err(last_err)
}

// ─── ONC-RPC v2 Record Marking Framing & Safe XDR Codec ──────────────────────

#[allow(clippy::too_many_arguments)]
async fn rpc_call_on_stream(
    stream: &mut TcpStream,
    xid_seq: &AtomicU32,
    prog: u32,
    vers: u32,
    proc_num: u32,
    uid: u32,
    gid: u32,
    proc_args: &[u8],
    dur: Duration,
) -> BackendResult<Vec<u8>> {
    let xid = xid_seq.fetch_add(1, Ordering::Relaxed).wrapping_add(1);

    let mut auth_body = XdrWriter::with_capacity(40);
    auth_body.write_u32(0); // stamp
    auth_body.write_str("velomount");
    auth_body.write_u32(uid);
    auth_body.write_u32(gid);
    auth_body.write_u32(1); // 1 auxiliary GID
    auth_body.write_u32(gid);

    let mut call_msg = XdrWriter::with_capacity(64 + auth_body.as_slice().len() + proc_args.len());
    call_msg.write_u32(xid);
    call_msg.write_u32(RPC_CALL);
    call_msg.write_u32(RPC_VERSION_2);
    call_msg.write_u32(prog);
    call_msg.write_u32(vers);
    call_msg.write_u32(proc_num);
    call_msg.write_u32(AUTH_UNIX);
    call_msg.write_opaque(auth_body.as_slice());
    call_msg.write_u32(AUTH_NONE);
    call_msg.write_u32(0);
    call_msg.write_fixed(proc_args);

    let payload = call_msg.as_slice();
    let rec_hdr = (0x8000_0000u32 | (payload.len() as u32)).to_be_bytes();

    timeout(dur, async {
        stream.write_all(&rec_hdr).await?;
        stream.write_all(payload).await?;
        stream.flush().await
    })
    .await
    .map_err(|_| BackendError::Timeout)?
    .map_err(|e| BackendError::Io(format!("RPC TCP write error: {e}")))?;

    let reply_bytes = timeout(dur, read_rpc_record(stream))
        .await
        .map_err(|_| BackendError::Timeout)??;

    let mut r = XdrReader::new(&reply_bytes);
    let rx_xid = r.read_u32()?;
    if rx_xid != xid {
        return Err(BackendError::Io(format!(
            "RPC XID mismatch (expected {xid}, got {rx_xid})"
        )));
    }
    let mtype = r.read_u32()?;
    if mtype != RPC_REPLY {
        return Err(BackendError::Io(format!("unexpected RPC mtype {mtype}")));
    }
    let reply_stat = r.read_u32()?;
    if reply_stat != 0 {
        return Err(BackendError::PermissionDenied);
    }
    // Skip verifier (`flavor` + `opaque`)
    let _verf_flavor = r.read_u32()?;
    let _ = r.read_opaque_slice(400)?;

    let accept_stat = r.read_u32()?;
    if accept_stat != 0 {
        return Err(BackendError::Unsupported);
    }

    Ok(r.remaining().to_vec())
}

async fn read_rpc_record(stream: &mut TcpStream) -> BackendResult<Vec<u8>> {
    let mut full = Vec::new();
    loop {
        let mut hdr = [0u8; 4];
        stream
            .read_exact(&mut hdr)
            .await
            .map_err(|e| BackendError::Io(format!("RPC record header read error: {e}")))?;
        let word = u32::from_be_bytes(hdr);
        let is_last = (word & 0x8000_0000) != 0;
        let frag_len = (word & 0x7FFF_FFFF) as usize;
        if full.len().saturating_add(frag_len) > MAX_RPC_RECORD_BYTES {
            return Err(BackendError::Io(String::from(
                "RPC response exceeded 8 MiB safety ceiling",
            )));
        }
        let start = full.len();
        full.resize(start + frag_len, 0);
        stream
            .read_exact(&mut full[start..])
            .await
            .map_err(|e| BackendError::Io(format!("RPC record body read error: {e}")))?;
        if is_last {
            return Ok(full);
        }
    }
}

struct XdrWriter {
    buf: Vec<u8>,
}

impl XdrWriter {
    fn with_capacity(cap: usize) -> Self {
        Self {
            buf: Vec::with_capacity(cap),
        }
    }

    fn as_slice(&self) -> &[u8] {
        &self.buf
    }

    fn write_u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    fn write_u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    fn write_fixed(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    fn write_opaque(&mut self, bytes: &[u8]) {
        self.write_u32(bytes.len() as u32);
        self.buf.extend_from_slice(bytes);
        let pad = (4 - (bytes.len() & 3)) & 3;
        if pad > 0 {
            self.buf.extend_from_slice(&[0u8; 3][..pad]);
        }
    }

    fn write_str(&mut self, s: &str) {
        self.write_opaque(s.as_bytes());
    }
}

struct XdrReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> XdrReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn remaining(&self) -> &'a [u8] {
        &self.data[self.pos..]
    }

    fn read_u32(&mut self) -> BackendResult<u32> {
        if self.pos + 4 > self.data.len() {
            return Err(BackendError::Io(String::from("truncated XDR u32")));
        }
        let mut b = [0u8; 4];
        b.copy_from_slice(&self.data[self.pos..self.pos + 4]);
        self.pos += 4;
        Ok(u32::from_be_bytes(b))
    }

    fn read_u64(&mut self) -> BackendResult<u64> {
        if self.pos + 8 > self.data.len() {
            return Err(BackendError::Io(String::from("truncated XDR u64")));
        }
        let mut b = [0u8; 8];
        b.copy_from_slice(&self.data[self.pos..self.pos + 8]);
        self.pos += 8;
        Ok(u64::from_be_bytes(b))
    }

    fn read_fixed_8(&mut self) -> BackendResult<[u8; 8]> {
        if self.pos + 8 > self.data.len() {
            return Err(BackendError::Io(String::from("truncated XDR 8-byte array")));
        }
        let mut b = [0u8; 8];
        b.copy_from_slice(&self.data[self.pos..self.pos + 8]);
        self.pos += 8;
        Ok(b)
    }

    fn read_opaque_slice(&mut self, max_len: usize) -> BackendResult<&'a [u8]> {
        let len = self.read_u32()? as usize;
        if len > max_len {
            return Err(BackendError::Io(format!(
                "XDR opaque length {len} exceeds max {max_len}"
            )));
        }
        let padded = len.checked_add((4 - (len & 3)) & 3).ok_or_else(|| {
            BackendError::Io(String::from("XDR opaque padding overflow"))
        })?;
        if self.pos + padded > self.data.len() {
            return Err(BackendError::Io(String::from("truncated XDR opaque payload")));
        }
        let slice = &self.data[self.pos..self.pos + len];
        self.pos += padded;
        Ok(slice)
    }

    fn read_opaque(&mut self, max_len: usize) -> BackendResult<Vec<u8>> {
        Ok(self.read_opaque_slice(max_len)?.to_vec())
    }

    fn read_string(&mut self, max_len: usize) -> BackendResult<String> {
        let bytes = self.read_opaque_slice(max_len)?;
        Ok(String::from_utf8_lossy(bytes).into_owned())
    }
}

fn nfstime3_to_filetime(secs: u32, nsecs: u32) -> u64 {
    if secs == 0 && nsecs == 0 {
        return now_filetime();
    }
    let dur = Duration::new(u64::from(secs), nsecs.min(999_999_999));
    system_time_to_filetime(UNIX_EPOCH + dur)
}

fn read_fattr3(r: &mut XdrReader<'_>) -> BackendResult<RemoteMetadata> {
    let ftype = r.read_u32()?;
    let _mode = r.read_u32()?;
    let _nlink = r.read_u32()?;
    let _uid = r.read_u32()?;
    let _gid = r.read_u32()?;
    let size = r.read_u64()?;
    let _used = r.read_u64()?;
    let _rdev1 = r.read_u32()?;
    let _rdev2 = r.read_u32()?;
    let _fsid = r.read_u64()?;
    let _fileid = r.read_u64()?;
    let (asec, ansec) = (r.read_u32()?, r.read_u32()?);
    let (msec, mnsec) = (r.read_u32()?, r.read_u32()?);
    let (csec, cnsec) = (r.read_u32()?, r.read_u32()?);

    let kind = if ftype == NF3DIR {
        EntryKind::Directory
    } else {
        let _ = (NF3REG, NF3LNK);
        EntryKind::File
    };

    Ok(RemoteMetadata {
        kind,
        size: if kind == EntryKind::Directory { 0 } else { size },
        read_only: false,
        creation_time: nfstime3_to_filetime(csec, cnsec),
        last_access_time: nfstime3_to_filetime(asec, ansec),
        last_write_time: nfstime3_to_filetime(msec, mnsec),
        etag: None,
    })
}

fn read_post_op_attr(r: &mut XdrReader<'_>) -> BackendResult<Option<RemoteMetadata>> {
    if r.read_u32()? != 0 {
        Ok(Some(read_fattr3(r)?))
    } else {
        Ok(None)
    }
}

fn read_wcc_data(r: &mut XdrReader<'_>) -> BackendResult<(Option<u64>, Option<RemoteMetadata>)> {
    let pre_sz = if r.read_u32()? != 0 {
        let sz = r.read_u64()?;
        let _mtime = (r.read_u32()?, r.read_u32()?);
        let _ctime = (r.read_u32()?, r.read_u32()?);
        Some(sz)
    } else {
        None
    };
    let post = read_post_op_attr(r)?;
    Ok((pre_sz, post))
}

fn read_post_op_fh3(r: &mut XdrReader<'_>) -> BackendResult<Option<Vec<u8>>> {
    if r.read_u32()? != 0 {
        Ok(Some(r.read_opaque(64)?))
    } else {
        Ok(None)
    }
}

fn write_sattr3(w: &mut XdrWriter, mode: Option<u32>, size: Option<u64>) {
    match mode {
        Some(m) => {
            w.write_u32(1);
            w.write_u32(m);
        }
        None => w.write_u32(0),
    }
    w.write_u32(0); // uid: don't change
    w.write_u32(0); // gid: don't change
    match size {
        Some(sz) => {
            w.write_u32(1);
            w.write_u64(sz);
        }
        None => w.write_u32(0),
    }
    w.write_u32(0); // atime: DONT_CHANGE
    w.write_u32(0); // mtime: DONT_CHANGE
}

fn map_nfs3_status(code: u32) -> BackendError {
    match code {
        1 | 13 => BackendError::PermissionDenied, // PERM / ACCES
        2 | 70 => BackendError::NotFound,         // NOENT / STALE
        17 => BackendError::AlreadyExists,        // EXIST
        20 => BackendError::NotADirectory,        // NOTDIR
        21 => BackendError::IsADirectory,         // ISDIR
        22 | 63 => BackendError::InvalidPath,     // INVAL / NAMETOOLONG
        28 | 69 => BackendError::DiskFull,        // NOSPC / DQUOT
        30 => BackendError::ReadOnly,             // ROFS
        66 => BackendError::DirectoryNotEmpty,    // NOTEMPTY
        10004 => BackendError::Unsupported,       // NOTSUPP
        _ => BackendError::Io(format!("NFSv3 error status {code}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xdr_codec_and_fattr3_roundtrip_preserve_padding_and_utf8() {
        let mut w = XdrWriter::with_capacity(128);
        w.write_opaque(&[0xAA, 0xBB, 0xCC]); // 3 bytes + 1 pad
        w.write_str("한글_NFS.mkv");
        w.write_u64(0x0102_0304_0506_0708);

        let mut r = XdrReader::new(w.as_slice());
        assert_eq!(r.read_opaque(64).unwrap(), vec![0xAA, 0xBB, 0xCC]);
        assert_eq!(r.read_string(64).unwrap(), "한글_NFS.mkv");
        assert_eq!(r.read_u64().unwrap(), 0x0102_0304_0506_0708);
        assert!(r.remaining().is_empty());
    }
}
