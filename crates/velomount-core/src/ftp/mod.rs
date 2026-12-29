// Copyright 2026 VeloMount Contributors
// SPDX-License-Identifier: Apache-2.0

//! High-performance Dual-Plane `FTP / FTPS` (`Plain`, `ExplicitTls` FTPES, `ImplicitTls` FTPS)
//! `StorageBackend` built strictly under `#![forbid(unsafe_code)]`.
//!
//! Architecture & Hardening:
//! - **Dual-Plane Control/Data Pool**: Dedicated Metadata control session (`stat`, `list_dir`,
//!   `mkdir`, `remove`, `rename`) physically isolated from a Passive Data session pool
//!   (`data_connections = 2`), preventing Windows Explorer HoL freezing during large transfers.
//! - **Zero Full-File Download (`REST` + `RETR`)**: Uses `REST <offset>` + passive `RETR` to stream
//!   only the requested `ChunkCache` byte slice and aborts/closes cleanly without downloading the
//!   remainder of multi-gigabyte files.
//! - **FTP Bounce / SSRF Protection (`CVE-2020-8284`)**: Passive data connections (`EPSV` / `PASV`)
//!   always pin to the control socket's verified peer IP address rather than trusting arbitrary
//!   third-party IP addresses advertised in a server's `227` response.
//! - **Korean Legacy Filename Compatibility (`UTF-8` + `CP949 / EUC-KR` fallback)**: Negotiates
//!   `OPTS UTF8 ON` when supported, and automatically decodes/encodes `CP949` (`EUC-KR` UHC)
//!   filenames for legacy Korean routers (`iptime`), older NAS devices, and Windows IIS FTP servers.
//! - **LAN Self-Signed TLS Pinning (`TlsCertPolicy`)**: Shares a single `Arc<rustls::ClientConfig>`
//!   (with `ClientSessionMemoryCache` session resumption for `vsftpd` `require_ssl_reuse` servers)
//!   across control and `PROT P` data channels.

use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, UNIX_EPOCH};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::runtime::Runtime;
use tokio::sync::Mutex as AsyncMutex;
use tokio::time::timeout;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

use rustls_pki_types::ServerName;
use winfsp_dl::now_filetime;

use crate::backend::{
    system_time_to_filetime, BackendError, BackendResult, EntryKind, RemoteEntry, RemoteMetadata,
    StorageBackend, WriteStrategy,
};
use crate::security::{
    check_remote_entry_name, normalize_base_root, resolve_jailed_remote_path, EntryNameCheck,
    SecretString,
};
use crate::tls::{build_rustls_client_config, TlsCertPolicy, TlsPeerFingerprintSlot};

/// FTP transport security mode.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum FtpSecurityMode {
    /// Unencrypted FTP (standard port 21; intended only for trusted isolated LAN devices).
    Plain,
    /// Explicit FTPS (`FTPES`, standard port 21): upgrades via `AUTH TLS` + `PBSZ 0` + `PROT P`.
    #[default]
    ExplicitTls,
    /// Implicit FTPS (`FTPS`, standard port 990): TLS handshake starts immediately on connect.
    ImplicitTls,
}

/// Filename character encoding policy for FTP control commands and directory listings.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum FtpEncoding {
    /// Negotiates `OPTS UTF8 ON` when available; automatically falls back to `CP949 (EUC-KR)`
    /// when decoding non-UTF-8 listing bytes or when the server rejects `UTF8`.
    #[default]
    AutoUtf8OrCp949,
    /// Forces `CP949 / EUC-KR` encoding and decoding for legacy Korean FTP servers that misreport UTF-8.
    ForceCp949,
}

/// Configuration for [`FtpBackend`].
#[derive(Clone, Debug)]
pub struct FtpConfig {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: SecretString,
    pub remote_root: String,
    pub security: FtpSecurityMode,
    pub tls_policy: TlsCertPolicy,
    pub encoding: FtpEncoding,
    pub data_connections: usize,
    pub command_timeout: Duration,
    pub transfer_timeout: Duration,
}

impl FtpConfig {
    pub fn new(
        host: impl Into<String>,
        port: u16,
        username: impl Into<String>,
        password: impl Into<SecretString>,
    ) -> Self {
        Self {
            host: host.into(),
            port,
            username: username.into(),
            password: password.into(),
            remote_root: String::from("/"),
            security: FtpSecurityMode::Plain,
            tls_policy: TlsCertPolicy::SystemRoots,
            encoding: FtpEncoding::AutoUtf8OrCp949,
            data_connections: 2,
            command_timeout: Duration::from_secs(15),
            transfer_timeout: Duration::from_secs(45),
        }
    }

    pub fn with_remote_root(mut self, root: impl Into<String>) -> Self {
        self.remote_root = root.into();
        self
    }

    pub fn with_security(mut self, security: FtpSecurityMode, tls_policy: TlsCertPolicy) -> Self {
        self.security = security;
        self.tls_policy = tls_policy;
        self
    }

    pub fn with_encoding(mut self, encoding: FtpEncoding) -> Self {
        self.encoding = encoding;
        self
    }
}

enum MaybeTlsStream {
    Plain(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
}

impl AsyncRead for MaybeTlsStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for MaybeTlsStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Self::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

#[derive(Debug)]
struct FtpReply {
    code: u16,
    raw_bytes: Vec<u8>,
}

impl FtpReply {
    fn text_lossy(&self) -> String {
        decode_ftp_bytes(&self.raw_bytes)
    }
}

struct FtpSession {
    stream: MaybeTlsStream,
    read_buf: Vec<u8>,
    peer_ip: IpAddr,
    use_cp949_tx: bool,
    has_mlsd: bool,
    has_epsv: bool,
    prot_private: bool,
}

struct DataSlot {
    active_ops: AtomicUsize,
    session: AsyncMutex<Option<FtpSession>>,
}

/// Dual-Plane `FTP / FTPS` `StorageBackend`.
pub struct FtpBackend {
    cfg: FtpConfig,
    base_root: String,
    rt: Runtime,
    tls_connector: Option<TlsConnector>,
    server_name: Option<ServerName<'static>>,
    tls_peer_slot: Option<Arc<TlsPeerFingerprintSlot>>,
    meta_session: AsyncMutex<Option<FtpSession>>,
    data_pool: Vec<DataSlot>,
    rr_cursor: AtomicUsize,
    /// Server-wide capability overrides persisted across session reconnects so `500`/`502`
    /// fallbacks (`MLSD -> LIST`, `EPSV -> PASV`) are never undone by `FEAT` on redial.
    mlsd_disabled: AtomicBool,
    epsv_disabled: AtomicBool,
}

impl FtpBackend {
    /// Connects to the FTP/FTPS server, authenticates, verifies `remote_root` exists,
    /// and initializes the Dual-Plane session pool.
    pub fn connect(mut cfg: FtpConfig) -> BackendResult<Self> {
        cfg.host = cfg.host.trim().to_string();
        if cfg.host.is_empty() || cfg.port == 0 {
            return Err(BackendError::InvalidPath);
        }
        if cfg.username.trim().is_empty() {
            cfg.username = String::from("anonymous");
        }
        let base_root = normalize_base_root(&cfg.remote_root)?;
        let pool_len = cfg.data_connections.clamp(1, 4);

        let (tls_connector, server_name, tls_peer_slot) = match cfg.security {
            FtpSecurityMode::Plain => (None, None, None),
            FtpSecurityMode::ExplicitTls | FtpSecurityMode::ImplicitTls => {
                let (rustls_cfg, slot) =
                    build_rustls_client_config(&cfg.tls_policy, &cfg.host, cfg.port)?;
                let clean_host = cfg
                    .host
                    .trim_start_matches('[')
                    .trim_end_matches(']')
                    .to_string();
                let sni = ServerName::try_from(clean_host)
                    .map_err(|_| BackendError::InvalidPath)?;
                (
                    Some(TlsConnector::from(Arc::new(rustls_cfg))),
                    Some(sni),
                    Some(slot),
                )
            }
        };

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("velomount-ftp-io")
            .enable_all()
            .build()
            .map_err(|e| BackendError::Io(format!("failed creating FTP Tokio runtime: {e}")))?;

        let mut data_pool = Vec::with_capacity(pool_len);
        for _ in 0..pool_len {
            data_pool.push(DataSlot {
                active_ops: AtomicUsize::new(0),
                session: AsyncMutex::new(None),
            });
        }

        let backend = Self {
            cfg,
            base_root,
            rt,
            tls_connector,
            server_name,
            tls_peer_slot,
            meta_session: AsyncMutex::new(None),
            data_pool,
            rr_cursor: AtomicUsize::new(0),
            mlsd_disabled: AtomicBool::new(false),
            epsv_disabled: AtomicBool::new(false),
        };

        // Eagerly establish metadata control session and verify `base_root` is reachable!
        backend.rt.block_on(async {
            let mut sess = backend.dial_new_session().await?;
            let cwd_cmd = backend.encode_cmd_with_path(&sess, "CWD", &backend.base_root);
            let rep = backend.cmd(&mut sess, &cwd_cmd).await?;
            if rep.code != 250 && rep.code != 200 {
                return Err(map_ftp_code(rep.code, &rep.text_lossy()));
            }
            *backend.meta_session.lock().await = Some(sess);
            Ok(())
        })?;

        Ok(backend)
    }

    /// Returns the verified server leaf TLS certificate fingerprint (`"SHA256:<base64>"`) on FTPS.
    pub fn peer_tls_sha256(&self) -> Option<String> {
        self.tls_peer_slot
            .as_ref()
            .and_then(|s| s.observed_sha256_string())
    }

    fn resolve_path(&self, rel_path: &str) -> BackendResult<String> {
        resolve_jailed_remote_path(&self.base_root, rel_path)
    }

    fn encode_cmd_with_path(&self, sess: &FtpSession, verb: &str, path: &str) -> Vec<u8> {
        let mut out = Vec::with_capacity(verb.len() + path.len() + 4);
        out.extend_from_slice(verb.as_bytes());
        out.push(b' ');
        if sess.use_cp949_tx {
            let (cow, _, _) = encoding_rs::EUC_KR.encode(path);
            out.extend_from_slice(&cow);
        } else {
            out.extend_from_slice(path.as_bytes());
        }
        out.extend_from_slice(b"\r\n");
        out
    }

    async fn dial_new_session(&self) -> BackendResult<FtpSession> {
        let addr_str = if self.cfg.host.contains(':') && !self.cfg.host.starts_with('[') {
            format!("[{}]:{}", self.cfg.host, self.cfg.port)
        } else {
            format!("{}:{}", self.cfg.host, self.cfg.port)
        };

        let tcp = timeout(self.cfg.command_timeout, TcpStream::connect(&addr_str))
            .await
            .map_err(|_| BackendError::Timeout)?
            .map_err(|e| BackendError::Io(format!("FTP TCP connect to {addr_str} failed: {e}")))?;
        let _ = tcp.set_nodelay(true);
        let peer_ip = tcp
            .peer_addr()
            .map_err(|e| BackendError::Io(format!("FTP peer_addr failed: {e}")))?
            .ip();

        let stream = match self.cfg.security {
            FtpSecurityMode::Plain | FtpSecurityMode::ExplicitTls => MaybeTlsStream::Plain(tcp),
            FtpSecurityMode::ImplicitTls => {
                let conn = self.tls_connector.as_ref().ok_or(BackendError::InvalidPath)?;
                let sni = self.server_name.clone().ok_or(BackendError::InvalidPath)?;
                let tls = timeout(self.cfg.command_timeout, conn.connect(sni, tcp))
                    .await
                    .map_err(|_| BackendError::Timeout)?
                    .map_err(|e| {
                        if let Some(rej) =
                            self.tls_peer_slot.as_ref().and_then(|s| s.take_rejection())
                        {
                            BackendError::TlsUntrusted(rej)
                        } else {
                            BackendError::PermissionDenied.or_tls_err(e)
                        }
                    })?;
                MaybeTlsStream::Tls(Box::new(tls))
            }
        };

        let mut sess = FtpSession {
            stream,
            read_buf: Vec::with_capacity(4096),
            peer_ip,
            use_cp949_tx: self.cfg.encoding == FtpEncoding::ForceCp949,
            has_mlsd: false,
            has_epsv: !self.epsv_disabled.load(Ordering::Relaxed),
            prot_private: false,
        };

        // 1. Greeting (220)
        let greet = self.read_reply(&mut sess).await?;
        if greet.code != 220 {
            return Err(map_ftp_code(greet.code, &greet.text_lossy()));
        }

        // 2. Explicit FTPS upgrade (`AUTH TLS`) prior to sending credentials!
        if self.cfg.security == FtpSecurityMode::ExplicitTls {
            let auth_rep = self.cmd(&mut sess, b"AUTH TLS\r\n").await?;
            if auth_rep.code != 234 {
                return Err(BackendError::PermissionDenied);
            }
            return self.finish_explicit_tls_login(sess).await;
        }

        self.authenticate_and_negotiate(&mut sess).await?;
        Ok(sess)
    }

    async fn finish_explicit_tls_login(&self, mut sess: FtpSession) -> BackendResult<FtpSession> {
        let tcp = match sess.stream {
            MaybeTlsStream::Plain(t) => t,
            MaybeTlsStream::Tls(_) => return Err(BackendError::Io(String::from("already TLS"))),
        };
        let conn = self.tls_connector.as_ref().ok_or(BackendError::InvalidPath)?;
        let sni = self.server_name.clone().ok_or(BackendError::InvalidPath)?;
        let tls = timeout(self.cfg.command_timeout, conn.connect(sni, tcp))
            .await
            .map_err(|_| BackendError::Timeout)?
            .map_err(|e| {
                if let Some(rej) = self.tls_peer_slot.as_ref().and_then(|s| s.take_rejection()) {
                    BackendError::TlsUntrusted(rej)
                } else {
                    BackendError::PermissionDenied.or_tls_err(e)
                }
            })?;
        sess.stream = MaybeTlsStream::Tls(Box::new(tls));
        sess.read_buf.clear();
        self.authenticate_and_negotiate(&mut sess).await?;
        Ok(sess)
    }

    async fn authenticate_and_negotiate(&self, sess: &mut FtpSession) -> BackendResult<()> {
        // USER / PASS (disallow CR/LF injection in username/password)
        if self.cfg.username.contains('\r')
            || self.cfg.username.contains('\n')
            || self.cfg.password.expose().contains('\r')
            || self.cfg.password.expose().contains('\n')
        {
            return Err(BackendError::InvalidPath);
        }

        let user_cmd = format!("USER {}\r\n", self.cfg.username);
        let urep = self.cmd(sess, user_cmd.as_bytes()).await?;
        match urep.code {
            230 => {}
            331 => {
                let pass_cmd = format!("PASS {}\r\n", self.cfg.password.expose());
                let prep = self.cmd(sess, pass_cmd.as_bytes()).await?;
                if prep.code != 230 && prep.code != 202 {
                    return Err(BackendError::PermissionDenied);
                }
            }
            _ => return Err(BackendError::PermissionDenied),
        }

        // Enable encrypted passive data channel (`PBSZ 0` + `PROT P`) on FTPS
        if matches!(
            self.cfg.security,
            FtpSecurityMode::ExplicitTls | FtpSecurityMode::ImplicitTls
        ) {
            let _ = self.cmd(sess, b"PBSZ 0\r\n").await?;
            let prot = self.cmd(sess, b"PROT P\r\n").await?;
            if prot.code == 200 {
                sess.prot_private = true;
            } else {
                return Err(BackendError::PermissionDenied);
            }
        }

        // Probe server features (`FEAT`)
        let mut feat_utf8 = false;
        if let Ok(feat) = self.cmd(sess, b"FEAT\r\n").await {
            if feat.code == 211 {
                let upper = feat.text_lossy().to_ascii_uppercase();
                sess.has_mlsd = !self.mlsd_disabled.load(Ordering::Relaxed)
                    && (upper.contains("MLST") || upper.contains("MLSD"));
                feat_utf8 = upper.contains("UTF8");
            }
        }

        // Negotiate UTF-8 vs legacy Korean CP949
        if self.cfg.encoding == FtpEncoding::ForceCp949 {
            sess.use_cp949_tx = true;
        } else {
            let utf_rep = self.cmd(sess, b"OPTS UTF8 ON\r\n").await;
            match utf_rep {
                Ok(r) if r.code == 200 || r.code == 202 => {
                    sess.use_cp949_tx = false;
                }
                _ if feat_utf8 => {
                    // Many modern servers (e.g. Pure-FTPd / vsftpd) enable UTF-8 by default
                    // and return 501/500 to `OPTS UTF8 ON` when `FEAT` already lists `UTF8`.
                    sess.use_cp949_tx = false;
                }
                _ => {
                    sess.use_cp949_tx = true;
                }
            }
        }

        // Binary image mode (`TYPE I`) is mandatory for exact byte-offset `REST` & `SIZE`!
        let trep = self.cmd(sess, b"TYPE I\r\n").await?;
        if trep.code != 200 {
            return Err(map_ftp_code(trep.code, &trep.text_lossy()));
        }

        Ok(())
    }

    async fn cmd(&self, sess: &mut FtpSession, raw_cmd: &[u8]) -> BackendResult<FtpReply> {
        timeout(self.cfg.command_timeout, async {
            sess.stream.write_all(raw_cmd).await?;
            sess.stream.flush().await
        })
        .await
        .map_err(|_| BackendError::Timeout)?
        .map_err(|e| BackendError::Io(format!("FTP command write failed: {e}")))?;

        self.read_reply(sess).await
    }

    async fn read_reply(&self, sess: &mut FtpSession) -> BackendResult<FtpReply> {
        timeout(self.cfg.command_timeout, async {
            let mut full = Vec::new();
            let mut expected_end_prefix: Option<[u8; 4]> = None;

            loop {
                let line = read_crlf_line(&mut sess.stream, &mut sess.read_buf).await?;
                full.extend_from_slice(&line);

                if line.len() >= 4
                    && line[0].is_ascii_digit()
                    && line[1].is_ascii_digit()
                    && line[2].is_ascii_digit()
                {
                    if let Some(end_p) = expected_end_prefix {
                        if line[..4] == end_p {
                            let code = parse_3digits(&line[..3]);
                            return Ok(FtpReply {
                                code,
                                raw_bytes: full,
                            });
                        }
                    } else if line[3] == b' ' || line[3] == b'\r' || line[3] == b'\n' {
                        let code = parse_3digits(&line[..3]);
                        return Ok(FtpReply {
                            code,
                            raw_bytes: full,
                        });
                    } else if line[3] == b'-' {
                        expected_end_prefix = Some([line[0], line[1], line[2], b' ']);
                    }
                }
            }
        })
        .await
        .map_err(|_| BackendError::Timeout)?
    }

    /// Runs a metadata closure on the dedicated metadata control session with 1 automatic
    /// reconnect on transient idle disconnect (`421` / broken pipe).
    async fn with_meta<T, F>(&self, mut op_kind: F) -> BackendResult<T>
    where
        F: for<'a> FnMut(
            &'a Self,
            &'a mut FtpSession,
        ) -> Pin<
            Box<dyn std::future::Future<Output = Result<T, MetaAttemptErr>> + Send + 'a>,
        >,
    {
        let mut guard = self.meta_session.lock().await;
        for attempt in 0..2 {
            if guard.is_none() {
                *guard = Some(self.dial_new_session().await?);
            }
            let sess = guard.as_mut().unwrap();
            match op_kind(self, sess).await {
                Ok(val) => return Ok(val),
                Err(MetaAttemptErr::Fatal(e)) => return Err(e),
                Err(MetaAttemptErr::BrokenSession(e)) => {
                    *guard = None;
                    if attempt == 1 {
                        return Err(e);
                    }
                }
            }
        }
        Err(BackendError::Io(String::from("FTP metadata reconnect exhausted")))
    }

    fn pick_data_slot(&self) -> usize {
        let len = self.data_pool.len();
        let start = self.rr_cursor.fetch_add(1, Ordering::Relaxed) % len;
        let mut best_idx = start;
        let mut best_load = usize::MAX;
        for offset in 0..len {
            let idx = (start + offset) % len;
            let load = self.data_pool[idx].active_ops.load(Ordering::Relaxed);
            if load == 0 {
                return idx;
            }
            if load < best_load {
                best_load = load;
                best_idx = idx;
            }
        }
        best_idx
    }

    /// Opens a Passive Data TCP connection (`EPSV` with `PASV` fallback), pinning the data target
    /// IP to `sess.peer_ip` to block FTP Bounce SSRF (`CVE-2020-8284`) and NAT misconfiguration.
    async fn open_passive_tcp(&self, sess: &mut FtpSession) -> Result<TcpStream, MetaAttemptErr> {
        let mut port_opt = None;
        if sess.has_epsv {
            let rep = self
                .cmd(sess, b"EPSV\r\n")
                .await
                .map_err(MetaAttemptErr::BrokenSession)?;
            if rep.code == 229 {
                port_opt = parse_epsv_port(&rep.text_lossy());
            } else if rep.code == 421 {
                return Err(MetaAttemptErr::BrokenSession(BackendError::Timeout));
            } else {
                sess.has_epsv = false;
                self.epsv_disabled.store(true, Ordering::Relaxed);
            }
        }

        if port_opt.is_none() {
            let rep = self
                .cmd(sess, b"PASV\r\n")
                .await
                .map_err(MetaAttemptErr::BrokenSession)?;
            if rep.code == 227 {
                port_opt = parse_pasv_port(&rep.text_lossy());
            } else if rep.code == 421 {
                return Err(MetaAttemptErr::BrokenSession(BackendError::Timeout));
            } else {
                return Err(MetaAttemptErr::Fatal(map_ftp_code(
                    rep.code,
                    &rep.text_lossy(),
                )));
            }
        }

        let data_port = port_opt.ok_or_else(|| {
            MetaAttemptErr::Fatal(BackendError::Io(String::from(
                "failed parsing passive data port from FTP server",
            )))
        })?;

        let target = SocketAddr::new(sess.peer_ip, data_port);
        let tcp = timeout(self.cfg.command_timeout, TcpStream::connect(target))
            .await
            .map_err(|_| MetaAttemptErr::BrokenSession(BackendError::Timeout))?
            .map_err(|e| {
                MetaAttemptErr::BrokenSession(BackendError::Io(format!(
                    "FTP passive connect to {target} failed: {e}"
                )))
            })?;
        let _ = tcp.set_nodelay(true);
        Ok(tcp)
    }

    async fn upgrade_data_stream(&self, sess: &FtpSession, tcp: TcpStream) -> BackendResult<MaybeTlsStream> {
        if sess.prot_private {
            let conn = self.tls_connector.as_ref().ok_or(BackendError::InvalidPath)?;
            let sni = self.server_name.clone().ok_or(BackendError::InvalidPath)?;
            let tls = timeout(self.cfg.command_timeout, conn.connect(sni, tcp))
                .await
                .map_err(|_| BackendError::Timeout)?
                .map_err(|e| BackendError::PermissionDenied.or_tls_err(e))?;
            Ok(MaybeTlsStream::Tls(Box::new(tls)))
        } else {
            Ok(MaybeTlsStream::Plain(tcp))
        }
    }

    async fn query_mdtm_filetime(&self, sess: &mut FtpSession, full_path: &str) -> u64 {
        let cmd = self.encode_cmd_with_path(sess, "MDTM", full_path);
        if let Ok(rep) = self.cmd(sess, &cmd).await {
            if rep.code == 213 {
                let txt = rep.text_lossy();
                let ts_part = txt.trim().strip_prefix("213").unwrap_or(&txt).trim();
                if let Some(ft) = parse_ftp_yyyymmddhhmmss(ts_part) {
                    return ft;
                }
            }
        }
        now_filetime()
    }
}

enum MetaAttemptErr {
    Fatal(BackendError),
    BrokenSession(BackendError),
}

trait TlsErrMap {
    fn or_tls_err(self, err: std::io::Error) -> BackendError;
}

impl TlsErrMap for BackendError {
    fn or_tls_err(self, err: std::io::Error) -> BackendError {
        eprintln!("[velomount-ftp] FTPS TLS handshake failed: {err}");
        self
    }
}

impl StorageBackend for FtpBackend {
    fn write_strategy(&self) -> WriteStrategy {
        WriteStrategy::StageAndUpload
    }

    fn stat(&self, rel_path: &str) -> BackendResult<RemoteMetadata> {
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
        let full_path = self.resolve_path(rel_path)?;

        self.rt.block_on(self.with_meta(|this, sess| {
            let full = full_path.clone();
            Box::pin(async move {
                // 1. Check `SIZE <path>` first (succeeds with 213 for regular files)
                let size_cmd = this.encode_cmd_with_path(sess, "SIZE", &full);
                let srep = this
                    .cmd(sess, &size_cmd)
                    .await
                    .map_err(MetaAttemptErr::BrokenSession)?;
                if srep.code == 421 {
                    return Err(MetaAttemptErr::BrokenSession(BackendError::Timeout));
                }
                if srep.code == 213 {
                    let txt = srep.text_lossy();
                    let num_s = txt.trim().strip_prefix("213").unwrap_or(&txt).trim();
                    if let Ok(sz) = num_s.parse::<u64>() {
                        let mtime = this.query_mdtm_filetime(sess, &full).await;
                        return Ok(RemoteMetadata {
                            kind: EntryKind::File,
                            size: sz,
                            read_only: false,
                            creation_time: mtime,
                            last_access_time: mtime,
                            last_write_time: mtime,
                            etag: None,
                        });
                    }
                }

                // 2. Otherwise probe `CWD <path>` to check if it is an existing directory
                let cwd_cmd = this.encode_cmd_with_path(sess, "CWD", &full);
                let crep = this
                    .cmd(sess, &cwd_cmd)
                    .await
                    .map_err(MetaAttemptErr::BrokenSession)?;
                if crep.code == 421 {
                    return Err(MetaAttemptErr::BrokenSession(BackendError::Timeout));
                }
                if crep.code == 250 || crep.code == 200 {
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

                Err(MetaAttemptErr::Fatal(BackendError::NotFound))
            })
        }))
    }

    fn list_dir(&self, rel_path: &str) -> BackendResult<Vec<RemoteEntry>> {
        let full_dir = self.resolve_path(rel_path)?;

        self.rt.block_on(self.with_meta(|this, sess| {
            let dir = full_dir.clone();
            Box::pin(async move {
                // `CWD <dir>` first so bare `MLSD` / `LIST` needs zero argument escaping!
                let cwd_cmd = this.encode_cmd_with_path(sess, "CWD", &dir);
                let crep = this
                    .cmd(sess, &cwd_cmd)
                    .await
                    .map_err(MetaAttemptErr::BrokenSession)?;
                if crep.code == 421 {
                    return Err(MetaAttemptErr::BrokenSession(BackendError::Timeout));
                }
                if crep.code != 250 && crep.code != 200 {
                    return Err(MetaAttemptErr::Fatal(map_ftp_code(
                        crep.code,
                        &crep.text_lossy(),
                    )));
                }

                let mut data_tcp = this.open_passive_tcp(sess).await?;
                let mut use_mlsd = sess.has_mlsd && !this.mlsd_disabled.load(Ordering::Relaxed);
                let list_verb: &[u8] = if use_mlsd { b"MLSD\r\n" } else { b"LIST\r\n" };
                let mut prep = this
                    .cmd(sess, list_verb)
                    .await
                    .map_err(MetaAttemptErr::BrokenSession)?;

                if prep.code != 150
                    && prep.code != 125
                    && use_mlsd
                    && (prep.code == 500 || prep.code == 502)
                {
                    // Server advertised MLST/MLSD in FEAT but rejects MLSD: persist disable
                    // flag across reconnects and immediately retry LIST on this session.
                    sess.has_mlsd = false;
                    this.mlsd_disabled.store(true, Ordering::Relaxed);
                    drop(data_tcp);
                    use_mlsd = false;
                    data_tcp = this.open_passive_tcp(sess).await?;
                    prep = this
                        .cmd(sess, b"LIST\r\n")
                        .await
                        .map_err(MetaAttemptErr::BrokenSession)?;
                }

                if prep.code != 150 && prep.code != 125 {
                    if prep.code == 421 {
                        return Err(MetaAttemptErr::BrokenSession(BackendError::Timeout));
                    }
                    return Err(MetaAttemptErr::Fatal(map_ftp_code(
                        prep.code,
                        &prep.text_lossy(),
                    )));
                }

                let mut data_stream = this
                    .upgrade_data_stream(sess, data_tcp)
                    .await
                    .map_err(MetaAttemptErr::BrokenSession)?;

                let mut raw_listing = Vec::with_capacity(8192);
                timeout(this.cfg.transfer_timeout, data_stream.read_to_end(&mut raw_listing))
                    .await
                    .map_err(|_| MetaAttemptErr::BrokenSession(BackendError::Timeout))?
                    .map_err(|e| {
                        MetaAttemptErr::BrokenSession(BackendError::Io(format!(
                            "FTP directory read failed: {e}"
                        )))
                    })?;
                let _ = data_stream.shutdown().await;
                drop(data_stream);

                let done = this
                    .read_reply(sess)
                    .await
                    .map_err(MetaAttemptErr::BrokenSession)?;
                if done.code != 226 && done.code != 250 {
                    return Err(MetaAttemptErr::BrokenSession(map_ftp_code(
                        done.code,
                        &done.text_lossy(),
                    )));
                }

                Ok(parse_ftp_directory_payload(&raw_listing, use_mlsd))
            })
        }))
    }

    fn read_at(&self, rel_path: &str, offset: u64, buf: &mut [u8]) -> BackendResult<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let full_path = self.resolve_path(rel_path)?;
        let slot_idx = self.pick_data_slot();
        let slot = &self.data_pool[slot_idx];
        slot.active_ops.fetch_add(1, Ordering::Relaxed);
        struct OpGuard<'a>(&'a AtomicUsize);
        impl Drop for OpGuard<'_> {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::Relaxed);
            }
        }
        let _op_guard = OpGuard(&slot.active_ops);

        self.rt.block_on(async {
            let mut guard = slot.session.lock().await;
            for attempt in 0..2 {
                if guard.is_none() {
                    *guard = Some(self.dial_new_session().await?);
                }
                let sess = guard.as_mut().unwrap();

                let res: Result<usize, MetaAttemptErr> = async {
                    let data_tcp = self.open_passive_tcp(sess).await?;

                    if offset > 0 {
                        let rest_cmd = format!("REST {offset}\r\n");
                        let rrep = self
                            .cmd(sess, rest_cmd.as_bytes())
                            .await
                            .map_err(MetaAttemptErr::BrokenSession)?;
                        if rrep.code != 350 {
                            return Err(MetaAttemptErr::Fatal(map_ftp_code(
                                rrep.code,
                                &rrep.text_lossy(),
                            )));
                        }
                    }

                    let retr_cmd = self.encode_cmd_with_path(sess, "RETR", &full_path);
                    let prep = self
                        .cmd(sess, &retr_cmd)
                        .await
                        .map_err(MetaAttemptErr::BrokenSession)?;
                    if prep.code == 421 {
                        return Err(MetaAttemptErr::BrokenSession(BackendError::Timeout));
                    }
                    if prep.code != 150 && prep.code != 125 {
                        if offset > 0 {
                            let _ = self.cmd(sess, b"REST 0\r\n").await;
                        }
                        return Err(MetaAttemptErr::Fatal(map_ftp_code(
                            prep.code,
                            &prep.text_lossy(),
                        )));
                    }

                    let mut data_stream = self
                        .upgrade_data_stream(sess, data_tcp)
                        .await
                        .map_err(MetaAttemptErr::BrokenSession)?;

                    let mut total = 0usize;
                    let mut hit_eof = false;
                    while total < buf.len() {
                        let n = timeout(
                            self.cfg.transfer_timeout,
                            data_stream.read(&mut buf[total..]),
                        )
                        .await
                        .map_err(|_| MetaAttemptErr::BrokenSession(BackendError::Timeout))?
                        .map_err(|e| {
                            MetaAttemptErr::BrokenSession(BackendError::Io(format!(
                                "FTP RETR read error: {e}"
                            )))
                        })?;
                        if n == 0 {
                            hit_eof = true;
                            break;
                        }
                        total += n;
                    }

                    // Close data stream immediately so the server stops sending remaining gigabytes!
                    let _ = data_stream.shutdown().await;
                    drop(data_stream);

                    if hit_eof {
                        match self.read_reply(sess).await {
                            Ok(done) if done.code == 226 || done.code == 250 => {}
                            _ => {
                                // Recycle desynchronized/broken control socket while still returning valid bytes!
                                sess.read_buf.clear();
                                return Err(MetaAttemptErr::Fatal(BackendError::Io(format!(
                                    "__EARLY_CLOSE_OK__:{total}"
                                ))));
                            }
                        }
                    } else {
                        // Early chunk cut-off: try reading fast 226/426 reply; if the server
                        // stalls waiting or sends multi-reply ABOR noise, drop this session
                        // after returning `total` so the next chunk starts from a clean slate!
                        match timeout(Duration::from_millis(250), self.read_reply(sess)).await {
                            Ok(Ok(rep)) if rep.code == 226 || rep.code == 250 || rep.code == 426 => {}
                            _ => {
                                // Mark for fresh reconnect on next use, still returning our valid bytes!
                                sess.read_buf.clear();
                                return Err(MetaAttemptErr::Fatal(BackendError::Io(format!(
                                    "__EARLY_CLOSE_OK__:{total}"
                                ))));
                            }
                        }
                    }

                    Ok(total)
                }
                .await;

                match res {
                    Ok(n) => return Ok(n),
                    Err(MetaAttemptErr::Fatal(BackendError::Io(ref tag)))
                        if tag.starts_with("__EARLY_CLOSE_OK__:") =>
                    {
                        let n = tag
                            .trim_start_matches("__EARLY_CLOSE_OK__:")
                            .parse::<usize>()
                            .unwrap_or(0);
                        *guard = None;
                        return Ok(n);
                    }
                    Err(MetaAttemptErr::Fatal(e)) => return Err(e),
                    Err(MetaAttemptErr::BrokenSession(e)) => {
                        *guard = None;
                        if attempt == 1 {
                            return Err(e);
                        }
                    }
                }
            }
            Err(BackendError::Io(String::from("FTP read_at reconnect exhausted")))
        })
    }

    fn create_dir(&self, rel_path: &str) -> BackendResult<RemoteMetadata> {
        if rel_path == "/" {
            return Err(BackendError::AlreadyExists);
        }
        let full_path = self.resolve_path(rel_path)?;

        self.rt.block_on(self.with_meta(|this, sess| {
            let full = full_path.clone();
            Box::pin(async move {
                let cmd = this.encode_cmd_with_path(sess, "MKD", &full);
                let rep = this
                    .cmd(sess, &cmd)
                    .await
                    .map_err(MetaAttemptErr::BrokenSession)?;
                if rep.code == 421 {
                    return Err(MetaAttemptErr::BrokenSession(BackendError::Timeout));
                }
                if rep.code == 257 || rep.code == 250 || rep.code == 200 {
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
                Err(MetaAttemptErr::Fatal(map_ftp_code(
                    rep.code,
                    &rep.text_lossy(),
                )))
            })
        }))
    }

    fn remove_file(&self, rel_path: &str) -> BackendResult<()> {
        if rel_path == "/" {
            return Err(BackendError::PermissionDenied);
        }
        let full_path = self.resolve_path(rel_path)?;

        self.rt.block_on(self.with_meta(|this, sess| {
            let full = full_path.clone();
            Box::pin(async move {
                let cmd = this.encode_cmd_with_path(sess, "DELE", &full);
                let rep = this
                    .cmd(sess, &cmd)
                    .await
                    .map_err(MetaAttemptErr::BrokenSession)?;
                if rep.code == 421 {
                    return Err(MetaAttemptErr::BrokenSession(BackendError::Timeout));
                }
                if rep.code == 250 || rep.code == 200 {
                    return Ok(());
                }
                Err(MetaAttemptErr::Fatal(map_ftp_code(
                    rep.code,
                    &rep.text_lossy(),
                )))
            })
        }))
    }

    fn remove_dir(&self, rel_path: &str) -> BackendResult<()> {
        if rel_path == "/" {
            return Err(BackendError::PermissionDenied);
        }
        let full_path = self.resolve_path(rel_path)?;

        self.rt.block_on(self.with_meta(|this, sess| {
            let full = full_path.clone();
            Box::pin(async move {
                // Ensure we are not currently `CWD`ed inside the directory being removed!
                let root_cwd = this.encode_cmd_with_path(sess, "CWD", &this.base_root);
                let _ = this.cmd(sess, &root_cwd).await;

                let cmd = this.encode_cmd_with_path(sess, "RMD", &full);
                let rep = this
                    .cmd(sess, &cmd)
                    .await
                    .map_err(MetaAttemptErr::BrokenSession)?;
                if rep.code == 421 {
                    return Err(MetaAttemptErr::BrokenSession(BackendError::Timeout));
                }
                if rep.code == 250 || rep.code == 200 {
                    return Ok(());
                }
                Err(MetaAttemptErr::Fatal(map_ftp_code(
                    rep.code,
                    &rep.text_lossy(),
                )))
            })
        }))
    }

    fn is_dir_empty_for_delete(&self, rel_path: &str) -> BackendResult<bool> {
        // FTP `RMD` is server-side non-recursive and rejects non-empty directories.
        Ok(self.list_dir(rel_path)?.is_empty())
    }

    fn rename(&self, src_path: &str, dst_path: &str, overwrite: bool) -> BackendResult<()> {
        if src_path == "/" || dst_path == "/" {
            return Err(BackendError::PermissionDenied);
        }
        let full_src = self.resolve_path(src_path)?;
        let full_dst = self.resolve_path(dst_path)?;
        if full_src == full_dst {
            return Ok(());
        }

        let same_ci = full_src.to_uppercase() == full_dst.to_uppercase();
        self.rt.block_on(self.with_meta(|this, sess| {
            let src = full_src.clone();
            let dst = full_dst.clone();
            Box::pin(async move {
                // Only check destination collision when `!overwrite` and NOT a case-only rename
                // (on case-insensitive FTP servers, `SIZE dst` resolves to `src` itself).
                if !overwrite && !same_ci {
                    let dst_size_cmd = this.encode_cmd_with_path(sess, "SIZE", &dst);
                    let srep = this
                        .cmd(sess, &dst_size_cmd)
                        .await
                        .map_err(MetaAttemptErr::BrokenSession)?;
                    if srep.code == 421 {
                        return Err(MetaAttemptErr::BrokenSession(BackendError::Timeout));
                    }
                    if srep.code == 213 {
                        return Err(MetaAttemptErr::Fatal(BackendError::AlreadyExists));
                    }
                }

                // Always verify `src` exists via `RNFR` BEFORE ever deleting `dst` so a missing
                // source can never destroy an existing destination file.
                let rnfr = this.encode_cmd_with_path(sess, "RNFR", &src);
                let r1 = this
                    .cmd(sess, &rnfr)
                    .await
                    .map_err(MetaAttemptErr::BrokenSession)?;
                if r1.code == 421 {
                    return Err(MetaAttemptErr::BrokenSession(BackendError::Timeout));
                }
                if r1.code != 350 {
                    return Err(MetaAttemptErr::Fatal(map_ftp_code(
                        r1.code,
                        &r1.text_lossy(),
                    )));
                }

                let rnto = this.encode_cmd_with_path(sess, "RNTO", &dst);
                let r2 = this
                    .cmd(sess, &rnto)
                    .await
                    .map_err(MetaAttemptErr::BrokenSession)?;
                if r2.code == 250 || r2.code == 200 {
                    return Ok(());
                }
                if r2.code == 421 {
                    return Err(MetaAttemptErr::BrokenSession(BackendError::Timeout));
                }

                // Some non-POSIX FTP servers (e.g. Windows IIS) reject `RNTO` onto an existing
                // target even when overwrite is requested. Only delete `dst` now that `src` was
                // verified above and `!same_ci` guarantees we cannot self-delete `src`.
                if overwrite && !same_ci && (r2.code == 550 || r2.code == 553) {
                    let del_cmd = this.encode_cmd_with_path(sess, "DELE", &dst);
                    let drep = this
                        .cmd(sess, &del_cmd)
                        .await
                        .map_err(MetaAttemptErr::BrokenSession)?;
                    if drep.code == 421 {
                        return Err(MetaAttemptErr::BrokenSession(BackendError::Timeout));
                    }
                    if drep.code == 250 || drep.code == 200 {
                        let r1_retry = this
                            .cmd(sess, &rnfr)
                            .await
                            .map_err(MetaAttemptErr::BrokenSession)?;
                        if r1_retry.code == 421 {
                            return Err(MetaAttemptErr::BrokenSession(BackendError::Timeout));
                        }
                        if r1_retry.code != 350 {
                            return Err(MetaAttemptErr::Fatal(map_ftp_code(
                                r1_retry.code,
                                &r1_retry.text_lossy(),
                            )));
                        }
                        let r2_retry = this
                            .cmd(sess, &rnto)
                            .await
                            .map_err(MetaAttemptErr::BrokenSession)?;
                        if r2_retry.code == 250 || r2_retry.code == 200 {
                            return Ok(());
                        }
                        if r2_retry.code == 421 {
                            return Err(MetaAttemptErr::BrokenSession(BackendError::Timeout));
                        }
                        return Err(MetaAttemptErr::Fatal(map_ftp_code(
                            r2_retry.code,
                            &r2_retry.text_lossy(),
                        )));
                    }
                }

                Err(MetaAttemptErr::Fatal(map_ftp_code(
                    r2.code,
                    &r2.text_lossy(),
                )))
            })
        }))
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
        if rel_path == "/" {
            return Err(BackendError::PermissionDenied);
        }
        let full_path = self.resolve_path(rel_path)?;
        let staged_owned = staged_path.to_path_buf();

        let slot_idx = self.pick_data_slot();
        let slot = &self.data_pool[slot_idx];
        slot.active_ops.fetch_add(1, Ordering::Relaxed);
        struct OpGuard<'a>(&'a AtomicUsize);
        impl Drop for OpGuard<'_> {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::Relaxed);
            }
        }
        let _op_guard = OpGuard(&slot.active_ops);

        self.rt.block_on(async {
            let mut guard = slot.session.lock().await;
            for attempt in 0..2 {
                on_progress(0);
                if guard.is_none() {
                    *guard = Some(self.dial_new_session().await?);
                }
                let sess = guard.as_mut().unwrap();

                let res: Result<RemoteMetadata, MetaAttemptErr> = async {
                    let data_tcp = self.open_passive_tcp(sess).await?;
                    let stor_cmd = self.encode_cmd_with_path(sess, "STOR", &full_path);
                    let prep = self
                        .cmd(sess, &stor_cmd)
                        .await
                        .map_err(MetaAttemptErr::BrokenSession)?;
                    if prep.code == 421 {
                        return Err(MetaAttemptErr::BrokenSession(BackendError::Timeout));
                    }
                    if prep.code != 150 && prep.code != 125 {
                        return Err(MetaAttemptErr::Fatal(map_ftp_code(
                            prep.code,
                            &prep.text_lossy(),
                        )));
                    }

                    let mut data_stream = self
                        .upgrade_data_stream(sess, data_tcp)
                        .await
                        .map_err(MetaAttemptErr::BrokenSession)?;

                    if expected_size > 0 {
                        let mut f = tokio::fs::File::open(&staged_owned)
                            .await
                            .map_err(|e| {
                                MetaAttemptErr::Fatal(BackendError::Io(format!(
                                    "failed opening staged file: {e}"
                                )))
                            })?;
                        let mut copy_buf = vec![0u8; 256 * 1024];
                        let mut sent = 0u64;
                        loop {
                            let n = f.read(&mut copy_buf).await.map_err(|e| {
                                MetaAttemptErr::Fatal(BackendError::Io(format!(
                                    "staged file read error: {e}"
                                )))
                            })?;
                            if n == 0 {
                                break;
                            }
                            timeout(
                                self.cfg.transfer_timeout,
                                data_stream.write_all(&copy_buf[..n]),
                            )
                            .await
                            .map_err(|_| MetaAttemptErr::BrokenSession(BackendError::Timeout))?
                            .map_err(|e| {
                                MetaAttemptErr::BrokenSession(BackendError::Io(format!(
                                    "FTP STOR write error: {e}"
                                )))
                            })?;
                            sent += n as u64;
                            on_progress(sent);
                        }
                    }

                    timeout(self.cfg.command_timeout, async {
                        data_stream.flush().await?;
                        data_stream.shutdown().await
                    })
                    .await
                    .map_err(|_| MetaAttemptErr::BrokenSession(BackendError::Timeout))?
                    .map_err(|e| {
                        MetaAttemptErr::BrokenSession(BackendError::Io(format!(
                            "FTP STOR close error: {e}"
                        )))
                    })?;
                    // Drain post-handshake TLS 1.3 `NewSessionTicket` / server `close_notify`
                    // records concurrently with reading the control-channel `226` reply BEFORE
                    // dropping `data_stream`. On Windows Winsock, `closesocket()` with unread RX
                    // bytes sends an abortive TCP `RST`, causing `vsftpd`/OpenSSL to abort `STOR`
                    // with `426 Failure reading network stream`.
                    let drain_fut = async {
                        let mut sink = [0u8; 512];
                        while let Ok(Ok(n)) =
                            timeout(Duration::from_secs(2), data_stream.read(&mut sink)).await
                        {
                            if n == 0 {
                                break;
                            }
                        }
                    };
                    let (_, done_res) = tokio::join!(drain_fut, self.read_reply(sess));
                    drop(data_stream);

                    let done = done_res.map_err(MetaAttemptErr::BrokenSession)?;
                    if done.code != 226 && done.code != 250 {
                        return Err(MetaAttemptErr::BrokenSession(map_ftp_code(
                            done.code,
                            &done.text_lossy(),
                        )));
                    }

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
                .await;

                match res {
                    Ok(md) => return Ok(md),
                    Err(MetaAttemptErr::Fatal(e)) => return Err(e),
                    Err(MetaAttemptErr::BrokenSession(e)) => {
                        *guard = None;
                        if attempt == 1 {
                            return Err(e);
                        }
                    }
                }
            }
            Err(BackendError::Io(String::from("FTP STOR reconnect exhausted")))
        })
    }
}

// ─── Wire Helpers & Directory Parsers (`MLSD` / Unix `LIST` / Windows IIS `LIST` / `CP949`) ───

fn parse_3digits(b: &[u8]) -> u16 {
    ((b[0] - b'0') as u16) * 100 + ((b[1] - b'0') as u16) * 10 + ((b[2] - b'0') as u16)
}

async fn read_crlf_line(
    stream: &mut MaybeTlsStream,
    buf: &mut Vec<u8>,
) -> BackendResult<Vec<u8>> {
    let mut tmp = [0u8; 1024];
    loop {
        if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
            let line: Vec<u8> = buf.drain(..=pos).collect();
            return Ok(line);
        }
        if buf.len() > 64 * 1024 {
            return Err(BackendError::Io(String::from(
                "FTP control line exceeded 64 KiB safety limit",
            )));
        }
        let n = stream
            .read(&mut tmp)
            .await
            .map_err(|e| BackendError::Io(format!("FTP control read error: {e}")))?;
        if n == 0 {
            return Err(BackendError::Io(String::from("FTP server closed control connection")));
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}

/// Decodes raw FTP bytes as strict UTF-8 first, falling back losslessly to Korean `CP949 / EUC-KR`.
pub fn decode_ftp_bytes(raw: &[u8]) -> String {
    if let Ok(s) = std::str::from_utf8(raw) {
        return s.to_string();
    }
    let (cow, _, _) = encoding_rs::EUC_KR.decode(raw);
    cow.into_owned()
}

/// Parses `229 Entering Extended Passive Mode (|||21100|)` -> `Some(21100)`.
fn parse_epsv_port(reply: &str) -> Option<u16> {
    let l = reply.find('(')?;
    let r = reply[l..].find(')')? + l;
    let inner = &reply[l + 1..r];
    let delim = inner.chars().next()?;
    let parts: Vec<&str> = inner.split(delim).collect();
    if parts.len() >= 5 {
        parts[3].trim().parse::<u16>().ok().filter(|&p| p > 0)
    } else {
        None
    }
}

/// Parses `227 Entering Passive Mode (192,168,0,11,82,108)` -> `Some(21100)`.
fn parse_pasv_port(reply: &str) -> Option<u16> {
    let l = reply.find('(')?;
    let r = reply[l..].find(')')? + l;
    let nums: Vec<u16> = reply[l + 1..r]
        .split(',')
        .filter_map(|s| s.trim().parse::<u16>().ok())
        .collect();
    if nums.len() >= 6 && nums[4] <= 255 && nums[5] <= 255 {
        let port = (nums[4] << 8) | nums[5];
        if port > 0 { Some(port) } else { None }
    } else {
        None
    }
}

fn map_ftp_code(code: u16, msg: &str) -> BackendError {
    let lower = msg.to_ascii_lowercase();
    match code {
        421 => BackendError::Timeout,
        452 | 552 => BackendError::DiskFull,
        530 | 532 => BackendError::PermissionDenied,
        550 | 553 => {
            if lower.contains("permission") || lower.contains("denied") {
                BackendError::PermissionDenied
            } else if lower.contains("exist") && lower.contains("already") {
                BackendError::AlreadyExists
            } else if lower.contains("not empty") {
                BackendError::DirectoryNotEmpty
            } else {
                BackendError::NotFound
            }
        }
        521 => BackendError::AlreadyExists,
        _ => BackendError::Io(format!("FTP error {code}: {}", msg.trim())),
    }
}

fn parse_ftp_directory_payload(raw: &[u8], is_mlsd: bool) -> Vec<RemoteEntry> {
    let mut entries = Vec::new();
    for raw_line in raw.split(|&b| b == b'\n') {
        let trimmed_bytes = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        if trimmed_bytes.is_empty() {
            continue;
        }
        let line = decode_ftp_bytes(trimmed_bytes);
        let parsed = if is_mlsd {
            parse_mlsd_line(&line)
        } else {
            parse_list_line(&line)
        };
        if let Some((name, md)) = parsed {
            match check_remote_entry_name(&name) {
                EntryNameCheck::DotOrDotDot => continue,
                EntryNameCheck::Unsafe => continue,
                EntryNameCheck::Valid => entries.push(RemoteEntry { name, metadata: md }),
            }
        }
    }
    entries
}

/// Parses an RFC 3659 `MLSD` line: `type=file;size=4096;modify=20261225093000; 한글파일.txt`
fn parse_mlsd_line(line: &str) -> Option<(String, RemoteMetadata)> {
    let sep = line.find(' ')?;
    let facts_part = &line[..sep];
    let name = line[sep + 1..].to_string();
    if name.is_empty() {
        return None;
    }

    let mut kind = EntryKind::File;
    let mut size = 0u64;
    let mut mtime = now_filetime();

    for fact in facts_part.split(';').filter(|s| !s.is_empty()) {
        let Some((k, v)) = fact.split_once('=') else {
            continue;
        };
        if k.eq_ignore_ascii_case("type") {
            if v.eq_ignore_ascii_case("cdir") || v.eq_ignore_ascii_case("pdir") {
                return None;
            } else if v.eq_ignore_ascii_case("dir") {
                kind = EntryKind::Directory;
            }
        } else if k.eq_ignore_ascii_case("size") || k.eq_ignore_ascii_case("sizd") {
            if let Ok(sz) = v.parse::<u64>() {
                size = sz;
            }
        } else if k.eq_ignore_ascii_case("modify") {
            if let Some(ft) = parse_ftp_yyyymmddhhmmss(v) {
                mtime = ft;
            }
        }
    }
    if kind == EntryKind::Directory {
        size = 0;
    }

    Some((
        name,
        RemoteMetadata {
            kind,
            size,
            read_only: false,
            creation_time: mtime,
            last_access_time: mtime,
            last_write_time: mtime,
            etag: None,
        },
    ))
}

/// Parses both Unix (`drwxr-xr-x 2 1000 1000 4096 Dec 25 18:30 이름`) and
/// Windows IIS DOS (`12-25-26  06:30PM       <DIR>          이름`) `LIST` lines.
fn parse_list_line(line: &str) -> Option<(String, RemoteMetadata)> {
    let trimmed = line.trim_start();
    if trimmed.is_empty() || trimmed.starts_with("total ") {
        return None;
    }

    let now = now_filetime();

    // 1. Windows / IIS DOS style (`MM-DD-YY  HH:MMAM  <DIR>|size  filename`)
    let first_tok = trimmed.split_whitespace().next()?;
    if first_tok.len() >= 8
        && first_tok.as_bytes()[2] == b'-'
        && first_tok.as_bytes()[5] == b'-'
        && first_tok.as_bytes()[0].is_ascii_digit()
    {
        let mut cursor = trimmed;
        for _ in 0..2 {
            cursor = cursor.trim_start();
            let tok_len = cursor.find(char::is_whitespace)?;
            cursor = &cursor[tok_len..];
        }
        cursor = cursor.trim_start();
        if let Some(after_dir) = cursor.strip_prefix("<DIR>") {
            let name = after_dir.trim_start().to_string();
            return Some((
                name,
                RemoteMetadata {
                    kind: EntryKind::Directory,
                    size: 0,
                    read_only: false,
                    creation_time: now,
                    last_access_time: now,
                    last_write_time: now,
                    etag: None,
                },
            ));
        } else {
            let tok_len = cursor.find(char::is_whitespace)?;
            let sz = cursor[..tok_len].parse::<u64>().ok()?;
            let name = cursor[tok_len..].trim_start().to_string();
            return Some((
                name,
                RemoteMetadata {
                    kind: EntryKind::File,
                    size: sz,
                    read_only: false,
                    creation_time: now,
                    last_access_time: now,
                    last_write_time: now,
                    etag: None,
                },
            ));
        }
    }

    // 2. Unix `ls -l` style (`-rw-r--r-- 1 user group 12345 Dec 25 18:30 filename with spaces`)
    let mode_ch = trimmed.chars().next()?;
    let kind = match mode_ch {
        'd' => EntryKind::Directory,
        '-' | 'l' => EntryKind::File,
        _ => return None,
    };

    // Walk 8 whitespace-delimited metadata tokens: perms, links, owner, group, size, month, day, time/year
    let mut cursor = trimmed;
    let mut size = 0u64;
    for col in 0..8 {
        cursor = cursor.trim_start();
        let tok_end = cursor.find(char::is_whitespace)?;
        let tok = &cursor[..tok_end];
        if col == 4 {
            size = tok.parse::<u64>().unwrap_or(0);
        }
        cursor = &cursor[tok_end..];
    }
    // Skip single separating space (preserving leading spaces in exotic filenames if only 1 space)
    let mut name_slice = cursor.strip_prefix(' ').unwrap_or(cursor.trim_start());
    if mode_ch == 'l' {
        if let Some((link_name, _target)) = name_slice.split_once(" -> ") {
            name_slice = link_name;
        }
    }
    if kind == EntryKind::Directory {
        size = 0;
    }

    Some((
        name_slice.to_string(),
        RemoteMetadata {
            kind,
            size,
            read_only: false,
            creation_time: now,
            last_access_time: now,
            last_write_time: now,
            etag: None,
        },
    ))
}

/// Converts FTP `YYYYMMDDHHMMSS` UTC timestamp into Windows `FILETIME`.
fn parse_ftp_yyyymmddhhmmss(s: &str) -> Option<u64> {
    let digits = s.split('.').next()?;
    if digits.len() < 14 || !digits[..14].chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let year: i64 = digits[0..4].parse().ok()?;
    let month: u32 = digits[4..6].parse().ok()?;
    let day: u32 = digits[6..8].parse().ok()?;
    let hour: u64 = digits[8..10].parse().ok()?;
    let min: u64 = digits[10..12].parse().ok()?;
    let sec: u64 = digits[12..14].parse().ok()?;
    if !(1970..=2200).contains(&year)
        || !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || min > 59
        || sec > 60
    {
        return None;
    }

    let days = days_from_civil(year, month, day)?;
    let unix_secs = (days as u64)
        .saturating_mul(86_400)
        .saturating_add(hour * 3600 + min * 60 + sec);
    Some(system_time_to_filetime(UNIX_EPOCH + Duration::from_secs(unix_secs)))
}

fn days_from_civil(y: i64, m: u32, d: u32) -> Option<i64> {
    let y = y - i64::from(m <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u32;
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + (doe as i64) - 719_468;
    if days >= 0 { Some(days) } else { None }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_mlsd_unix_list_windows_iis_list_and_cp949_korean_filenames() {
        // 1. MLSD UTF-8
        let mlsd = b"type=cdir;modify=20261225090000; .\r\ntype=dir;modify=20261225090000; \xED\x95\x9C\xEA\xB8\x80\xED\x8F\xB4\xEB\x8D\x94\r\ntype=file;size=65536;modify=20261225093000; report final.pdf\r\n";
        let e1 = parse_ftp_directory_payload(mlsd, true);
        assert_eq!(e1.len(), 2);
        assert_eq!(e1[0].name, "한글폴더");
        assert!(e1[0].metadata.is_dir());
        assert_eq!(e1[1].name, "report final.pdf");
        assert_eq!(e1[1].metadata.size, 65536);

        // 2. Unix `ls -l` with CP949 (EUC-KR) Korean filename + malicious `../` filtered out
        let (cp949_name, _, _) = encoding_rs::EUC_KR.encode("회의록_최종(쀍).hwp");
        let mut unix_raw = b"-rw-r--r--   1 1000     1000       1048576 Dec 25 18:30 ".to_vec();
        unix_raw.extend_from_slice(&cp949_name);
        unix_raw.extend_from_slice(b"\r\ndrwxr-xr-x   2 1000     1000          4096 Dec 25 18:30 ..\r\n");
        let e2 = parse_ftp_directory_payload(&unix_raw, false);
        assert_eq!(e2.len(), 1);
        assert_eq!(e2[0].name, "회의록_최종(쀍).hwp");
        assert_eq!(e2[0].metadata.size, 1_048_576);

        // 3. Windows IIS FTP DOS style
        let dos_raw = b"12-25-26  06:30PM       <DIR>          Scans\r\n12-25-26  06:31PM               524288 invoice 01.png\r\n";
        let e3 = parse_ftp_directory_payload(dos_raw, false);
        assert_eq!(e3.len(), 2);
        assert_eq!(e3[0].name, "Scans");
        assert!(e3[0].metadata.is_dir());
        assert_eq!(e3[1].name, "invoice 01.png");
        assert_eq!(e3[1].metadata.size, 524_288);

        // 4. Passive port parsers
        assert_eq!(
            parse_epsv_port("229 Entering Extended Passive Mode (|||21105|)"),
            Some(21105)
        );
        assert_eq!(
            parse_pasv_port("227 Entering Passive Mode (192,168,0,11,82,113)."),
            Some((82 << 8) | 113)
        );
    }
}
