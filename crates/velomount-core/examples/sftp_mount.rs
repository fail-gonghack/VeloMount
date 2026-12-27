// Copyright 2026 VeloMount Contributors
// SPDX-License-Identifier: Apache-2.0

//! Hardened SFTP Windows drive mounter CLI and end-to-end encrypted SSH2/SFTP + WinFsp verification.
//!
//! Usage:
//!   cargo run -p velomount-core --example sftp_mount -- --self-test
//!   cargo run -p velomount-core --example sftp_mount -- \
//!       --host 192.168.1.10 --port 22 --user deploy \
//!       --key C:\Users\me\.ssh\id_ed25519 \
//!       --known-hosts C:\Users\me\.ssh\known_hosts \
//!       --root /srv/share --mount X:

#![forbid(unsafe_code)]

use std::collections::{HashMap, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, UNIX_EPOCH};

use russh::keys::{
    ssh_key::{self, LineEnding},
    HashAlg, PrivateKey, PublicKey,
};
use russh::server::{Auth, ChannelOpenHandle, Msg, Session, VerifiedPublicKey};
use russh::{Channel, ChannelId};
use russh_sftp::extensions;
use russh_sftp::protocol::{
    Attrs, Data, ExtendedReply, File as SftpFileEntry, FileAttributes, Handle as SftpHandlePkt,
    Name, OpenFlags, Packet, SftpHandle, SftpString, Status, StatusCode, Version,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex as AsyncMutex;

use velomount_core::{
    winfsp_dl::{FileSystemHost, MountOptions},
    BackendError, ChunkCache, ChunkCacheConfig, HostKeyPolicy, IoSemaphore, SecretString,
    SeqReadTracker, SftpAuth, SftpBackend, SftpConfig, StorageBackend, VeloVfs, VeloVfsConfig,
};

// ─── Embedded Multi-Channel Test SSH2 / SFTP v3 Server ───────────────────────

struct TestServerConfig {
    root_dir: PathBuf,
    expected_user: String,
    expected_password: String,
    authorized_pubkey: PublicKey,
}

struct EmbeddedSshConnection {
    cfg: Arc<TestServerConfig>,
    channels: Arc<AsyncMutex<HashMap<ChannelId, Channel<Msg>>>>,
}

impl russh::server::Handler for EmbeddedSshConnection {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        if user == self.cfg.expected_user && password == self.cfg.expected_password {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::Reject {
                proceed_with_methods: None,
                partial_success: false,
            })
        }
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        if user == self.cfg.expected_user
            && key.public_key.key_data() == self.cfg.authorized_pubkey.key_data()
        {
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
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.channels.lock().await.insert(channel.id(), channel);
        let _ = reply.accept().await;
        Ok(())
    }

    async fn channel_eof(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let _ = session.close(channel);
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        channel_id: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if name == "sftp" {
            if let Some(channel) = self.channels.lock().await.remove(&channel_id) {
                session.channel_success(channel_id)?;
                let sftp_handler = EmbeddedSftpHandler::new(self.cfg.root_dir.clone());
                tokio::spawn(async move {
                    russh_sftp::server::run(channel.into_stream(), sftp_handler).await;
                });
                return Ok(());
            }
        }
        session.channel_failure(channel_id)?;
        Ok(())
    }
}

enum ServerHandleState {
    File(File),
    Dir(Vec<SftpFileEntry>, bool),
}

struct EmbeddedSftpHandler {
    root: PathBuf,
    next_handle_id: AtomicU64,
    handles: HashMap<Vec<u8>, ServerHandleState>,
}

impl EmbeddedSftpHandler {
    fn new(root: PathBuf) -> Self {
        Self {
            root,
            next_handle_id: AtomicU64::new(1),
            handles: HashMap::new(),
        }
    }

    fn alloc_handle(&mut self, state: ServerHandleState) -> Vec<u8> {
        let id = self.next_handle_id.fetch_add(1, Ordering::Relaxed);
        let bytes = format!("h{id}").into_bytes();
        self.handles.insert(bytes.clone(), state);
        bytes
    }

    fn map_local(&self, sftp_path: &str) -> Result<PathBuf, StatusCode> {
        let mut out = self.root.clone();
        for seg in sftp_path.split('/').filter(|s| !s.is_empty()) {
            if seg == "." || seg == ".." {
                return Err(StatusCode::PermissionDenied);
            }
            out.push(seg);
        }
        Ok(out)
    }

    fn meta_to_attrs(md: &fs::Metadata) -> FileAttributes {
        let mut attrs = FileAttributes::empty();
        attrs.size = Some(if md.is_dir() { 0 } else { md.len() });
        // POSIX S_IFDIR (0o040755) vs S_IFREG (0o100644 / 0o100444)
        let mode: u32 = if md.is_dir() {
            0o040_755
        } else if md.permissions().readonly() {
            0o100_444
        } else {
            0o100_644
        };
        attrs.permissions = Some(mode);
        if let Ok(m) = md.modified() {
            if let Ok(d) = m.duration_since(UNIX_EPOCH) {
                attrs.mtime = Some(d.as_secs() as u32);
                attrs.atime = Some(d.as_secs() as u32);
            }
        }
        attrs
    }

    fn ok_status(id: u32) -> Status {
        Status {
            id,
            status_code: StatusCode::Ok,
            error_message: String::from("Ok"),
            language_tag: String::from("en-US"),
        }
    }

    fn fail_status(code: StatusCode) -> StatusCode {
        code
    }
}

impl russh_sftp::server::Handler for EmbeddedSftpHandler {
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
        ver.extensions
            .insert(extensions::LIMITS.to_string(), String::from("1"));
        ver.extensions
            .insert(extensions::STATVFS.to_string(), String::from("2"));
        Ok(ver)
    }

    async fn extended(
        &mut self,
        id: u32,
        request: String,
        req_data: Vec<u8>,
    ) -> Result<Packet, Self::Error> {
        if request == extensions::LIMITS {
            let mut data = Vec::with_capacity(32);
            data.extend_from_slice(&262_144u64.to_be_bytes());
            data.extend_from_slice(&261_120u64.to_be_bytes());
            data.extend_from_slice(&261_120u64.to_be_bytes());
            data.extend_from_slice(&512u64.to_be_bytes());
            return Ok(ExtendedReply { id, data }.into());
        }
        if request == extensions::STATVFS {
            if req_data.len() < 4 {
                return Err(StatusCode::BadMessage);
            }
            let plen =
                u32::from_be_bytes([req_data[0], req_data[1], req_data[2], req_data[3]]) as usize;
            if req_data.len() < 4 + plen {
                return Err(StatusCode::BadMessage);
            }
            let qpath = String::from_utf8_lossy(&req_data[4..4 + plen]);
            const GIB: u64 = 1024 * 1024 * 1024;
            const TIB: u64 = 1024 * GIB;
            const BLK: u64 = 4096;
            // Simulate Synology DS1815+ layout: 7.81 GiB OS root + 16 TiB Vol1 (/Media, /Backup) + 100 GiB Vol2 (/SmallVol)
            let (total, free, fsid) = if qpath == "/Media"
                || qpath.starts_with("/Media/")
                || qpath == "/Backup"
                || qpath.starts_with("/Backup/")
            {
                (16 * TIB, 8 * TIB, 200u64)
            } else if qpath == "/SmallVol" || qpath.starts_with("/SmallVol/") {
                (100 * GIB, 40 * GIB, 300u64)
            } else {
                (8_385_923_645u64, 6_335_076_762u64, 100u64)
            };
            let fields = [
                BLK,
                BLK,
                total / BLK,
                free / BLK,
                free / BLK,
                1_000_000,
                900_000,
                900_000,
                fsid,
                0,
                255,
            ];
            let mut payload = Vec::with_capacity(88);
            for f in fields {
                payload.extend_from_slice(&f.to_be_bytes());
            }
            return Ok(ExtendedReply { id, data: payload }.into());
        }
        Err(StatusCode::OpUnsupported)
    }

    async fn realpath(&mut self, id: u32, path: SftpString) -> Result<Name, Self::Error> {
        let s = path;
        let clean = if s.is_empty() { String::from("/") } else { s };
        Ok(Name {
            id,
            files: vec![SftpFileEntry::dummy(clean)],
        })
    }

    async fn stat(&mut self, id: u32, path: SftpString) -> Result<Attrs, Self::Error> {
        let s = path;
        let p = self.map_local(&s)?;
        let md = fs::metadata(&p).map_err(|_| StatusCode::NoSuchFile)?;
        Ok(Attrs {
            id,
            attrs: Self::meta_to_attrs(&md),
        })
    }

    async fn lstat(&mut self, id: u32, path: SftpString) -> Result<Attrs, Self::Error> {
        self.stat(id, path).await
    }

    async fn fstat(&mut self, id: u32, handle: SftpHandle) -> Result<Attrs, Self::Error> {
        match self.handles.get(handle.as_bytes()) {
            Some(ServerHandleState::File(f)) => {
                let md = f.metadata().map_err(|_| StatusCode::NoSuchFile)?;
                Ok(Attrs {
                    id,
                    attrs: Self::meta_to_attrs(&md),
                })
            }
            _ => Err(StatusCode::Failure),
        }
    }

    async fn opendir(&mut self, id: u32, path: SftpString) -> Result<SftpHandlePkt, Self::Error> {
        let s = path;
        let p = self.map_local(&s)?;
        let rd = fs::read_dir(&p).map_err(|_| StatusCode::NoSuchFile)?;

        let mut files = Vec::new();
        for item in rd.flatten() {
            if let (Ok(name), Ok(md)) = (item.file_name().into_string(), item.metadata()) {
                files.push(SftpFileEntry::new(name, Self::meta_to_attrs(&md)));
            }
        }

        // Security test hook: when reading `/rogue_dir`, deliberately inject malicious SFTP
        // traversal & Windows device entries over the wire to verify client-side sanitization!
        if s.ends_with("/rogue_dir") {
            let mut fake_file = FileAttributes::empty();
            fake_file.permissions = Some(0o100_644);
            fake_file.size = Some(13);
            files.push(SftpFileEntry::new("../escape.sh", fake_file.clone()));
            files.push(SftpFileEntry::new("CON.txt", fake_file.clone()));
            files.push(SftpFileEntry::new(
                "evil.exe:Zone.Identifier",
                fake_file,
            ));
        }

        let h = self.alloc_handle(ServerHandleState::Dir(files, false));
        Ok(SftpHandlePkt {
            id,
            handle: h.into(),
        })
    }

    async fn readdir(&mut self, id: u32, handle: SftpHandle) -> Result<Name, Self::Error> {
        match self.handles.get_mut(handle.as_bytes()) {
            Some(ServerHandleState::Dir(entries, sent)) => {
                if *sent {
                    Err(StatusCode::Eof)
                } else {
                    *sent = true;
                    Ok(Name {
                        id,
                        files: entries.clone(),
                    })
                }
            }
            _ => Err(StatusCode::Failure),
        }
    }

    async fn open(
        &mut self,
        id: u32,
        filename: SftpString,
        pflags: OpenFlags,
        _attrs: FileAttributes,
    ) -> Result<SftpHandlePkt, Self::Error> {
        let s = filename;
        let p = self.map_local(&s)?;

        if pflags.contains(OpenFlags::CREATE) && pflags.contains(OpenFlags::EXCLUDE) && p.exists() {
            return Err(Self::fail_status(StatusCode::Failure));
        }

        let mut opts = OpenOptions::new();
        let want_write = pflags.contains(OpenFlags::WRITE)
            || pflags.contains(OpenFlags::CREATE)
            || pflags.contains(OpenFlags::TRUNCATE);
        opts.read(true);
        if want_write {
            opts.write(true);
        }
        if pflags.contains(OpenFlags::CREATE) {
            opts.create(true);
        }
        if pflags.contains(OpenFlags::TRUNCATE) {
            opts.truncate(true);
        }

        let f = opts.open(&p).map_err(|_| StatusCode::NoSuchFile)?;
        let h = self.alloc_handle(ServerHandleState::File(f));
        Ok(SftpHandlePkt {
            id,
            handle: h.into(),
        })
    }

    async fn read(
        &mut self,
        id: u32,
        handle: SftpHandle,
        offset: u64,
        len: u32,
    ) -> Result<Data, Self::Error> {
        let Some(ServerHandleState::File(f)) = self.handles.get_mut(handle.as_bytes()) else {
            return Err(StatusCode::Failure);
        };
        let file_len = f.metadata().map(|m| m.len()).unwrap_or(0);
        if offset >= file_len {
            return Err(StatusCode::Eof);
        }
        f.seek(SeekFrom::Start(offset))
            .map_err(|_| StatusCode::Failure)?;
        let mut buf = vec![0u8; (len as usize).min(261_120)];
        let n = f.read(&mut buf).map_err(|_| StatusCode::Failure)?;
        if n == 0 {
            return Err(StatusCode::Eof);
        }
        buf.truncate(n);
        Ok(Data { id, data: buf })
    }

    async fn write(
        &mut self,
        id: u32,
        handle: SftpHandle,
        offset: u64,
        data: Vec<u8>,
    ) -> Result<Status, Self::Error> {
        let Some(ServerHandleState::File(f)) = self.handles.get_mut(handle.as_bytes()) else {
            return Err(StatusCode::Failure);
        };
        f.seek(SeekFrom::Start(offset))
            .map_err(|_| StatusCode::Failure)?;
        f.write_all(&data).map_err(|_| StatusCode::Failure)?;
        Ok(Self::ok_status(id))
    }

    async fn fsetstat(
        &mut self,
        id: u32,
        handle: SftpHandle,
        attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        let Some(ServerHandleState::File(f)) = self.handles.get_mut(handle.as_bytes()) else {
            return Err(StatusCode::Failure);
        };
        if let Some(new_sz) = attrs.size {
            f.set_len(new_sz).map_err(|_| StatusCode::Failure)?;
        }
        Ok(Self::ok_status(id))
    }

    async fn setstat(
        &mut self,
        id: u32,
        path: SftpString,
        attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        let s = path;
        let p = self.map_local(&s)?;
        if let Some(new_sz) = attrs.size {
            let f = OpenOptions::new()
                .write(true)
                .open(&p)
                .map_err(|_| StatusCode::NoSuchFile)?;
            f.set_len(new_sz).map_err(|_| StatusCode::Failure)?;
        }
        Ok(Self::ok_status(id))
    }

    async fn mkdir(
        &mut self,
        id: u32,
        path: SftpString,
        _attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        let s = path;
        let p = self.map_local(&s)?;
        fs::create_dir(&p).map_err(|_| StatusCode::Failure)?;
        Ok(Self::ok_status(id))
    }

    async fn remove(&mut self, id: u32, filename: SftpString) -> Result<Status, Self::Error> {
        let s = filename;
        let p = self.map_local(&s)?;
        fs::remove_file(&p).map_err(|_| StatusCode::NoSuchFile)?;
        Ok(Self::ok_status(id))
    }

    async fn rmdir(&mut self, id: u32, path: SftpString) -> Result<Status, Self::Error> {
        let s = path;
        let p = self.map_local(&s)?;
        fs::remove_dir(&p).map_err(|_| StatusCode::Failure)?;
        Ok(Self::ok_status(id))
    }

    async fn rename(
        &mut self,
        id: u32,
        oldpath: SftpString,
        newpath: SftpString,
    ) -> Result<Status, Self::Error> {
        let src_s = oldpath;
        let dst_s = newpath;
        let src = self.map_local(&src_s)?;
        let dst = self.map_local(&dst_s)?;
        if !src_s.eq_ignore_ascii_case(&dst_s) && dst.exists() {
            return Err(StatusCode::Failure);
        }
        fs::rename(&src, &dst).map_err(|_| StatusCode::Failure)?;
        Ok(Self::ok_status(id))
    }

    async fn close(&mut self, id: u32, handle: SftpHandle) -> Result<Status, Self::Error> {
        self.handles.remove(handle.as_bytes());
        Ok(Self::ok_status(id))
    }
}

fn spawn_embedded_sftp_server(
    rt: &tokio::runtime::Runtime,
    host_key: PrivateKey,
    test_cfg: Arc<TestServerConfig>,
) -> SocketAddr {
    rt.block_on(async move {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let local_addr = listener.local_addr().unwrap();

        let mut ssh_server_cfg = russh::server::Config::default();
        ssh_server_cfg.auth_rejection_time = Duration::from_millis(20);
        ssh_server_cfg.auth_rejection_time_initial = Some(Duration::from_millis(0));
        ssh_server_cfg.keys.push(host_key);
        let ssh_server_cfg = Arc::new(ssh_server_cfg);

        tokio::spawn(async move {
            while let Ok((socket, _peer)) = listener.accept().await {
                let cfg_clone = ssh_server_cfg.clone();
                let handler = EmbeddedSshConnection {
                    cfg: test_cfg.clone(),
                    channels: Arc::new(AsyncMutex::new(HashMap::new())),
                };
                tokio::spawn(async move {
                    let _ = russh::server::run_stream(cfg_clone, socket, handler).await;
                });
            }
        });

        local_addr
    })
}

fn generate_ed25519_key() -> PrivateKey {
    let mut seed = [0u8; 32];
    getrandom_fill(&mut seed);
    let signing = ssh_key::private::Ed25519Keypair::from_seed(&seed);
    PrivateKey::from(signing)
}

fn getrandom_fill(out: &mut [u8]) {
    static KEY_NONCE: AtomicU64 = AtomicU64::new(1);
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    let call_nonce = KEY_NONCE.fetch_add(1, Ordering::SeqCst);
    for (idx, chunk) in out.chunks_mut(8).enumerate() {
        let rs = RandomState::new();
        let mut h = rs.build_hasher();
        h.write_u64(call_nonce);
        h.write_usize(idx);
        h.write_u64(velomount_core::winfsp_dl::now_filetime());
        let bytes = h.finish().to_le_bytes();
        chunk.copy_from_slice(&bytes[..chunk.len()]);
    }
}

fn run_self_test() -> Result<(), Box<dyn std::error::Error>> {
    println!("=== VeloMount Phase 3A Hardened SFTP Live E2E Verification ===");
    let tmp = std::env::temp_dir().join(format!(
        "velomount_sftp_e2e_{}",
        velomount_core::winfsp_dl::now_filetime()
    ));
    let _ = fs::remove_dir_all(&tmp);
    let server_root = tmp.join("sftp_server_root");
    fs::create_dir_all(server_root.join("rogue_dir"))?;
    fs::create_dir_all(server_root.join("Media"))?;
    fs::create_dir_all(server_root.join("Backup"))?;
    fs::create_dir_all(server_root.join("SmallVol"))?;
    fs::write(
        server_root.join("rogue_dir").join("Safe_한글.txt"),
        b"Legitimate SFTP payload",
    )?;

    let large_len = 1024 * 1024; // 1 MiB stream test file
    let large_bytes: Vec<u8> = (0..large_len).map(|i| ((i * 17 + 9) % 251) as u8).collect();
    fs::write(server_root.join("Stream1M.bin"), &large_bytes)?;

    let server_host_key = generate_ed25519_key();
    let server_fp = server_host_key
        .public_key()
        .fingerprint(HashAlg::Sha256)
        .to_string();
    let attacker_host_key = generate_ed25519_key();
    let attacker_fp = attacker_host_key
        .public_key()
        .fingerprint(HashAlg::Sha256)
        .to_string();

    let client_auth_key = generate_ed25519_key();
    let client_pubkey = client_auth_key.public_key().clone();
    let client_pem = client_auth_key.to_openssh(LineEnding::LF)?.to_string();

    let server_rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;

    let test_cfg = Arc::new(TestServerConfig {
        root_dir: server_root.clone(),
        expected_user: String::from("velo_admin"),
        expected_password: String::from("StrongPass!2026"),
        authorized_pubkey: client_pubkey,
    });

    let addr = spawn_embedded_sftp_server(&server_rt, server_host_key, test_cfg.clone());
    println!(
        "[1/7] Started encrypted SSH2/SFTP test server at {} (host key {})",
        addr, server_fp
    );

    let res = (|| -> Result<(), Box<dyn std::error::Error>> {
        // 1. MITM Host-Key Pin Mismatch MUST be blocked before authentication!
        let mitm_cfg = SftpConfig::new(
            "127.0.0.1",
            addr.port(),
            "velo_admin",
            SftpAuth::Password(SecretString::new("StrongPass!2026")),
            HostKeyPolicy::PinSha256(attacker_fp),
        );
        assert_eq!(
            SftpBackend::connect(mitm_cfg).err(),
            Some(BackendError::PermissionDenied),
            "MITM host-key mismatch must be rejected"
        );
        println!("[2/7] Verified MITM host-key mismatch hard-blocked before auth");

        // 2. Wrong password MUST be rejected
        let bad_pw_cfg = SftpConfig::new(
            "127.0.0.1",
            addr.port(),
            "velo_admin",
            SftpAuth::Password(SecretString::new("WrongPassword")),
            HostKeyPolicy::PinSha256(server_fp.clone()),
        );
        assert_eq!(
            SftpBackend::connect(bad_pw_cfg).err(),
            Some(BackendError::PermissionDenied)
        );

        // 3. Ed25519 Public-Key Auth + TOFU known_hosts persistence + MITM key-change detection
        let kh_file = tmp.join("known_hosts");
        let tofu_cfg = SftpConfig::new(
            "127.0.0.1",
            addr.port(),
            "velo_admin",
            SftpAuth::PrivateKeyPem {
                pem: SecretString::new(client_pem.clone()),
                passphrase: None,
            },
            HostKeyPolicy::TrustOnFirstUse {
                path: kh_file.clone(),
            },
        );
        let sftp_backend = Arc::new(SftpBackend::connect(tofu_cfg)?);
        assert!(kh_file.is_file(), "TOFU must persist known_hosts file");

        // Verify StrictKnownHosts succeeds against the persisted known_hosts entry
        let strict_cfg = SftpConfig::new(
            "127.0.0.1",
            addr.port(),
            "velo_admin",
            SftpAuth::PrivateKeyPem {
                pem: SecretString::new(client_pem),
                passphrase: None,
            },
            HostKeyPolicy::StrictKnownHosts {
                path: kh_file.clone(),
            },
        );
        let _verified_strict = SftpBackend::connect(strict_cfg)?;
        println!("[3/7] Verified Ed25519 public-key auth & TOFU -> StrictKnownHosts pinning");

        // 4. Mount `VeloVfs<SftpBackend>` on a REAL Windows `WinFsp.Net` drive letter!
        let vfs_cfg = VeloVfsConfig {
            volume_label: String::from("VeloSFTP"),
            max_concurrent_reads: 4,
            chunk_cache: ChunkCacheConfig {
                chunk_size: 256 * 1024,
                max_cache_bytes: 512 * 1024, // 2-chunk strict ceiling for 1 MiB file
                read_ahead_chunks: 1,
                prefetch_workers: 2,
                read_permit_timeout: Duration::from_secs(15),
                ..ChunkCacheConfig::default()
            },
            ..VeloVfsConfig::default()
        };
        let vfs = VeloVfs::new(sftp_backend, vfs_cfg)?;
        let mut host = FileSystemHost::new(
            vfs,
            MountOptions::network("velomount", "sftp")
                .with_file_system_name("VeloSFTP")
                .with_file_info_timeout_ms(0),
        )?;
        let mp = host.mount(None)?;
        let mnt = PathBuf::from(format!("{mp}\\"));
        println!("[4/7] Mounted VeloVfs<SftpBackend> at {}", mnt.display());

        // Verify malicious server filenames (`../escape.sh`, `CON.txt`, `evil.exe:Zone.Identifier`)
        // were stripped over the wire and ONLY `Safe_한글.txt` is exposed!
        let rogue_entries: Vec<String> = fs::read_dir(mnt.join("rogue_dir"))?
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            rogue_entries,
            vec!["Safe_한글.txt"],
            "malicious SFTP filenames leaked into VFS: {rogue_entries:?}"
        );
        assert_eq!(
            fs::read_to_string(mnt.join("rogue_dir").join("Safe_한글.txt"))?,
            "Legitimate SFTP payload"
        );
        println!("[5/7] Verified malicious SFTP server filenames sanitized over the wire");

        // 5. Direct random-offset write, truncate, 1 MiB pooled read-ahead stream, rename, 2-phase delete!
        let proj_dir = mnt.join("SftpWork").join("한글폴더");
        fs::create_dir_all(&proj_dir)?;

        let bin_file = proj_dir.join("RandomIO.bin");
        {
            let mut f = File::create(&bin_file)?;
            let init_data = vec![b'A'; 8192];
            f.write_all(&init_data)?;
            f.seek(SeekFrom::Start(256))?;
            f.write_all(b"SFTP-OFFSET-PATCH")?;
            f.flush()?;
        }
        {
            let server_copy = fs::read(
                server_root
                    .join("SftpWork")
                    .join("한글폴더")
                    .join("RandomIO.bin"),
            )?;
            assert_eq!(server_copy.len(), 8192);
            assert_eq!(&server_copy[256..273], b"SFTP-OFFSET-PATCH");
        }
        {
            let f = OpenOptions::new().write(true).open(&bin_file)?;
            f.set_len(512)?;
        }
        assert_eq!(fs::metadata(&bin_file)?.len(), 512);

        // Stream 1 MiB file across 256 KiB chunks (<= 512 KiB RAM ceiling)
        let streamed = fs::read(mnt.join("Stream1M.bin"))?;
        assert_eq!(streamed, large_bytes);
        assert!(host.fs().chunk_cache().current_cached_bytes() <= 512 * 1024);

        // Rename & 2-phase delete over SFTP
        let moved_file = mnt.join("SftpWork").join("MovedRandomIO.bin");
        fs::rename(&bin_file, &moved_file)?;
        assert!(server_root
            .join("SftpWork")
            .join("MovedRandomIO.bin")
            .is_file());
        fs::remove_file(&moved_file)?;
        fs::remove_dir_all(mnt.join("SftpWork"))?;
        assert!(!server_root.join("SftpWork").exists());

        // 6. Verify Synology-style multi-volume WinFsp capacity + real Win32 ERROR_DISK_FULL (112) at 0 bytes!
        {
            const GIB: u64 = 1024 * 1024 * 1024;
            const TIB: u64 = 1024 * GIB;
            let report = host.fs().volume_space_report(false)?;
            assert_eq!(report.volumes.len(), 2, "expected 2 deduplicated NAS volumes");
            assert_eq!(report.summary.total_bytes, 16 * TIB + 100 * GIB);
            assert_eq!(report.summary.free_bytes, 8 * TIB + 40 * GIB);

            // Attempt 80 GiB set_len on `/SmallVol` (only 40 GiB free!) -> Win32 ERROR_DISK_FULL (112)
            let too_big_path = mnt.join("SmallVol").join("oversized_80g.bin");
            let f = File::create(&too_big_path)?;
            let err = f
                .set_len(80 * GIB)
                .expect_err("80 GiB set_len on 40 GiB-free volume must fail with ERROR_DISK_FULL");
            assert_eq!(
                err.raw_os_error(),
                Some(112),
                "expected Win32 ERROR_DISK_FULL (112), got {err:?}"
            );
            drop(f);
            let _ = fs::remove_file(&too_big_path);

            // Same drive allows writing into `/Media` (8 TiB free)
            let ok_media = mnt.join("Media").join("ok_vol1.txt");
            fs::write(&ok_media, b"vol1-write-ok")?;
            assert_eq!(fs::read_to_string(&ok_media)?, "vol1-write-ok");
            fs::remove_file(&ok_media)?;
        }
        println!(
            "[6/7] Verified multi-volume NAS capacity aggregation & real Win32 ERROR_DISK_FULL (112) 0-byte blocking!"
        );

        host.unmount();
        println!(
            "[7/7] Verified direct SFTP random I/O, set_len, 1 MiB chunk stream, rename, 2-phase delete, and unmount!"
        );
        Ok(())
    })();

    drop(server_rt);
    let _ = fs::remove_dir_all(&tmp);
    res?;
    println!("=== ALL PHASE 3A HARDENED SFTP TESTS PASSED! ===");
    Ok(())
}

/// Spawns a faithful FIFO TCP latency-emulating proxy (`one_way_delay` in each direction =
/// `2 * one_way_delay` RTT) without serializing pipelined packets, accurately modeling a WAN link.
fn spawn_wan_rtt_proxy(
    rt: &tokio::runtime::Runtime,
    upstream: SocketAddr,
    one_way_delay: Duration,
) -> SocketAddr {
    rt.block_on(async move {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        tokio::spawn(async move {
            while let Ok((client_stream, _)) = listener.accept().await {
                let _ = client_stream.set_nodelay(true);
                tokio::spawn(async move {
                    let Ok(server_stream) = TcpStream::connect(upstream).await else {
                        return;
                    };
                    let _ = server_stream.set_nodelay(true);
                    let (cr, cw) = client_stream.into_split();
                    let (sr, sw) = server_stream.into_split();

                    async fn delay_pipe<R, W>(mut r: R, mut w: W, delay: Duration)
                    where
                        R: tokio::io::AsyncRead + Unpin,
                        W: tokio::io::AsyncWrite + Unpin,
                    {
                        let mut queue: VecDeque<(tokio::time::Instant, Vec<u8>)> = VecDeque::new();
                        let mut buf = vec![0u8; 64 * 1024];
                        let mut eof = false;
                        loop {
                            if eof && queue.is_empty() {
                                break;
                            }
                            if let Some((due, _)) = queue.front() {
                                let due = *due;
                                tokio::select! {
                                    biased;
                                    _ = tokio::time::sleep_until(due) => {
                                        while let Some((t, _)) = queue.front() {
                                            if *t <= tokio::time::Instant::now() {
                                                let (_, chunk) = queue.pop_front().unwrap();
                                                if w.write_all(&chunk).await.is_err() {
                                                    return;
                                                }
                                            } else {
                                                break;
                                            }
                                        }
                                    }
                                    read_res = r.read(&mut buf), if !eof => {
                                        match read_res {
                                            Ok(0) | Err(_) => eof = true,
                                            Ok(n) => {
                                                queue.push_back((tokio::time::Instant::now() + delay, buf[..n].to_vec()));
                                            }
                                        }
                                    }
                                }
                            } else {
                                match r.read(&mut buf).await {
                                    Ok(0) | Err(_) => break,
                                    Ok(n) => {
                                        queue.push_back((
                                            tokio::time::Instant::now() + delay,
                                            buf[..n].to_vec(),
                                        ));
                                    }
                                }
                            }
                        }
                        let _ = w.shutdown().await;
                    }

                    tokio::join!(
                        delay_pipe(cr, sw, one_way_delay),
                        delay_pipe(sr, cw, one_way_delay),
                    );
                });
            }
        });

        addr
    })
}

fn percentile_ms(samples: &mut [f64], pct: f64) -> f64 {
    if samples.is_empty() {
        return 0.0;
    }
    samples.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let idx = (((samples.len() - 1) as f64) * pct).round() as usize;
    samples[idx.min(samples.len() - 1)]
}

/// Benchmarks any mounted directory (e.g., `X:\`) for sequential throughput and metadata latency.
fn run_mounted_dir_benchmark(target_dir: &Path, size_mib: usize) -> Result<(), Box<dyn std::error::Error>> {
    let total_bytes = size_mib * 1024 * 1024;
    println!("=== VeloMount Mounted-Drive Benchmark ({}, {} MiB) ===", target_dir.display(), size_mib);

    let bench_file = target_dir.join(format!("velomount_bench_{}.bin", velomount_core::winfsp_dl::now_filetime()));
    let block = vec![0x5Au8; 64 * 1024];

    // 1. Sequential Write (64 KiB Windows Explorer / CopyFile block size)
    let t_w = Instant::now();
    {
        let mut f = File::create(&bench_file)?;
        let mut written = 0usize;
        while written < total_bytes {
            let n = block.len().min(total_bytes - written);
            f.write_all(&block[..n])?;
            written += n;
        }
        f.flush()?;
    }
    let w_secs = t_w.elapsed().as_secs_f64();
    let w_mbps = (total_bytes as f64 / (1024.0 * 1024.0)) / w_secs.max(1e-6);
    println!("  [Seq Write 64K]   {:6.2} MiB/s  ({:.3}s)", w_mbps, w_secs);

    // 2. Sequential Read + Concurrent Metadata `stat` probe (Explorer anti-freeze test!)
    let stop_probe = Arc::new(AtomicBool::new(false));
    let probe_stop = stop_probe.clone();
    let probe_dir = target_dir.to_path_buf();
    let probe_jh = std::thread::spawn(move || {
        let mut latencies = Vec::new();
        while !probe_stop.load(Ordering::Relaxed) {
            let t0 = Instant::now();
            let _ = fs::metadata(&probe_dir);
            latencies.push(t0.elapsed().as_secs_f64() * 1000.0);
            std::thread::sleep(Duration::from_millis(20));
        }
        latencies
    });

    let t_r = Instant::now();
    {
        let mut f = File::open(&bench_file)?;
        let mut rbuf = vec![0u8; 64 * 1024];
        let mut read_total = 0usize;
        loop {
            let n = f.read(&mut rbuf)?;
            if n == 0 {
                break;
            }
            read_total += n;
        }
        assert_eq!(read_total, total_bytes, "benchmark read length mismatch");
    }
    let r_secs = t_r.elapsed().as_secs_f64();
    stop_probe.store(true, Ordering::Relaxed);
    let mut lats = probe_jh.join().unwrap_or_default();
    let r_mbps = (total_bytes as f64 / (1024.0 * 1024.0)) / r_secs.max(1e-6);
    println!("  [Seq Read  64K]   {:6.2} MiB/s  ({:.3}s)", r_mbps, r_secs);
    println!(
        "  [Meta During IO]  p50={:.2}ms  p99={:.2}ms  ({} samples)",
        percentile_ms(&mut lats, 0.50),
        percentile_ms(&mut lats, 0.99),
        lats.len()
    );

    let _ = fs::remove_file(&bench_file);
    Ok(())
}

/// Built-in reproducible SFTP algorithmic benchmark comparing:
/// - Loopback (0 ms RTT)
/// - Simulated WAN (30 ms RTT): Old stop-and-wait-like single-depth vs VeloMount Dual-Plane Pipelined
fn run_sftp_algorithm_benchmark(size_mib: usize) -> Result<(), Box<dyn std::error::Error>> {
    let total_bytes = size_mib * 1024 * 1024;
    println!("=== VeloMount Phase 4A SFTP Algorithm Benchmark ({size_mib} MiB payload) ===");

    let tmp = std::env::temp_dir().join(format!(
        "velomount_sftp_bench_{}",
        velomount_core::winfsp_dl::now_filetime()
    ));
    let _ = fs::remove_dir_all(&tmp);
    let server_root = tmp.join("srv");
    fs::create_dir_all(&server_root)?;

    let seed_payload: Vec<u8> = (0..total_bytes)
        .map(|i| ((i.wrapping_mul(31) + 7) % 251) as u8)
        .collect();
    fs::write(server_root.join("bench_read.bin"), &seed_payload)?;

    let host_key = generate_ed25519_key();
    let host_fp = host_key
        .public_key()
        .fingerprint(HashAlg::Sha256)
        .to_string();
    let client_key = generate_ed25519_key();

    let server_rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()?;

    let test_cfg = Arc::new(TestServerConfig {
        root_dir: server_root.clone(),
        expected_user: String::from("bench"),
        expected_password: String::from("benchpw"),
        authorized_pubkey: client_key.public_key().clone(),
    });
    let lan_addr = spawn_embedded_sftp_server(&server_rt, host_key, test_cfg);
    let wan_addr = spawn_wan_rtt_proxy(&server_rt, lan_addr, Duration::from_millis(15)); // 30ms RTT!

    let run_case = |label: &str,
                    port: u16,
                    read_depth: usize,
                    write_depth: usize,
                    data_conns: usize|
     -> Result<(), Box<dyn std::error::Error>> {
        println!("\n--- {label} ---");
        let cfg = SftpConfig::new(
            "127.0.0.1",
            port,
            "bench",
            SftpAuth::Password(SecretString::new("benchpw")),
            HostKeyPolicy::PinSha256(host_fp.clone()),
        )
        .with_data_connections(data_conns)
        .with_pipeline_depths(read_depth, write_depth);

        let backend = Arc::new(SftpBackend::connect(cfg)?);

        // 1. Sequential Pipelined Read in 4 MiB chunks + Concurrent Metadata `stat` probes!
        let stop_probe = Arc::new(AtomicBool::new(false));
        let ps = stop_probe.clone();
        let pb = backend.clone();
        let probe_jh = std::thread::spawn(move || {
            let mut lats = Vec::new();
            while !ps.load(Ordering::Relaxed) {
                let t0 = Instant::now();
                let _ = pb.stat("/bench_read.bin");
                lats.push(t0.elapsed().as_secs_f64() * 1000.0);
                std::thread::sleep(Duration::from_millis(25));
            }
            lats
        });

        let chunk_sz = 4 * 1024 * 1024;
        let mut rbuf = vec![0u8; chunk_sz];
        let t_r = Instant::now();
        let mut pos = 0u64;
        while (pos as usize) < total_bytes {
            let want = chunk_sz.min(total_bytes - pos as usize);
            let n = backend.read_at("/bench_read.bin", pos, &mut rbuf[..want])?;
            assert_eq!(n, want);
            pos += n as u64;
        }
        let r_secs = t_r.elapsed().as_secs_f64();
        stop_probe.store(true, Ordering::Relaxed);
        let mut r_lats = probe_jh.join().unwrap_or_default();

        // 2. ChunkCache + Dual-Plane Multi-TCP Read-Ahead Stream (64 KiB Windows Explorer IRPs!)
        let cache = ChunkCache::new(
            backend.clone(),
            Arc::new(IoSemaphore::new(8)),
            ChunkCacheConfig {
                chunk_size: 4 * 1024 * 1024,
                max_cache_bytes: 32 * 1024 * 1024,
                read_ahead_chunks: 2,
                prefetch_workers: 2,
                read_permit_timeout: Duration::from_secs(15),
                ..ChunkCacheConfig::default()
            },
        );
        let tracker = SeqReadTracker::new();
        let mut irp_buf = vec![0u8; 64 * 1024];
        let t_cc = Instant::now();
        let mut cc_pos = 0u64;
        while (cc_pos as usize) < total_bytes {
            let n = cache.read_at(
                1001,
                "/bench_read.bin",
                total_bytes as u64,
                cc_pos,
                &mut irp_buf,
                &tracker,
            )?;
            assert!(n > 0);
            cc_pos += n as u64;
        }
        let cc_secs = t_cc.elapsed().as_secs_f64();

        // 2b. Track B-1: True Cold Random Seeks (one 64 KiB seek per distinct 4 MiB chunk)
        let run_cold_random_seeks = |sub_chunk_size: usize| -> Result<(usize, f64, f64), Box<dyn std::error::Error>> {
            let seek_cache = ChunkCache::new(
                backend.clone(),
                Arc::new(IoSemaphore::new(8)),
                ChunkCacheConfig {
                    chunk_size: 4 * 1024 * 1024,
                    sub_chunk_size,
                    max_cache_bytes: 64 * 1024 * 1024,
                    read_ahead_chunks: 2,
                    prefetch_workers: 2,
                    read_permit_timeout: Duration::from_secs(15),
                    ..ChunkCacheConfig::default()
                },
            );
            let seek_tracker = SeqReadTracker::new();
            let stride = 4 * 1024 * 1024usize;
            let num_seeks = (total_bytes / stride).max(1);
            let mut sbuf = vec![0u8; 64 * 1024];
            let mut lats = Vec::with_capacity(num_seeks);
            let step = [5usize, 3, 7, 11, 13]
                .into_iter()
                .find(|&p| !num_seeks.is_multiple_of(p))
                .unwrap_or(1);
            let t_all = Instant::now();
            for i in 0..num_seeks {
                // Visit every 4 MiB chunk once in scrambled order (guaranteed 100% cold misses!)
                let slot = (i * step + 3) % num_seeks;
                let off = ((slot * stride) + 4096).min(total_bytes.saturating_sub(64 * 1024)) as u64;
                let t0 = Instant::now();
                let n = seek_cache.read_at(
                    2000 + sub_chunk_size as u64,
                    "/bench_read.bin",
                    total_bytes as u64,
                    off,
                    &mut sbuf,
                    &seek_tracker,
                )?;
                assert_eq!(n, sbuf.len());
                assert_eq!(&sbuf[..], &seed_payload[off as usize..off as usize + n]);
                lats.push(t0.elapsed().as_secs_f64() * 1000.0);
            }
            let total_s = t_all.elapsed().as_secs_f64();
            let p50 = percentile_ms(&mut lats, 0.50);
            Ok((num_seeks, total_s, p50))
        };
        let (n_seeks, seek_full_s, seek_full_p50) = run_cold_random_seeks(0)?; // disabled (4 MiB full chunk)
        let (_, seek_sub_s, seek_sub_p50) = run_cold_random_seeks(256 * 1024)?; // Track B-1 adaptive 256 KiB

        drop(cache);

        // 2c. Track B-2: 30 x 32 KiB Small File Create + Immediate Read-Back through VeloVfs
        let run_small_write_read = |max_wt: usize| -> Result<(f64, f64), Box<dyn std::error::Error>> {
            use velomount_core::winfsp_dl::{
                CleanupFlags, CreateRequest, FileSystem, FspPath, WriteMode, FILE_ATTRIBUTE_NORMAL,
                FILE_NON_DIRECTORY_FILE,
            };
            let vfs = VeloVfs::new(
                backend.clone(),
                VeloVfsConfig {
                    chunk_cache: ChunkCacheConfig {
                        max_write_through_bytes: max_wt,
                        ..ChunkCacheConfig::default()
                    },
                    ..VeloVfsConfig::default()
                },
            )?;
            let small_data = vec![0x3Cu8; 32 * 1024];
            let mut rbuf = vec![0u8; 32 * 1024];
            let count = 30usize;
            let mut names = Vec::with_capacity(count);
            let t_w = Instant::now();
            for i in 0..count {
                let rel = format!("\\wt_{max_wt}_{i:02}.bin");
                let wide: Vec<u16> = rel.encode_utf16().collect();
                let p = FspPath::from_u16_slice(&wide);
                let (ctx, _) = vfs
                    .create(
                        &p,
                        CreateRequest {
                            create_options: FILE_NON_DIRECTORY_FILE,
                            granted_access: 0,
                            file_attributes: FILE_ATTRIBUTE_NORMAL,
                            allocation_size: 0,
                            security_descriptor: None,
                        },
                    )
                    .map_err(|s| format!("vfs create failed: {s:?}"))?;
                vfs.write(
                    &ctx,
                    WriteMode {
                        offset: 0,
                        write_to_eof: false,
                        constrained_io: false,
                    },
                    &small_data,
                )
                .map_err(|s| format!("vfs write failed: {s:?}"))?;
                vfs.cleanup(&ctx, None, CleanupFlags::NONE);
                vfs.close(ctx);
                names.push(wide);
            }
            let w_s = t_w.elapsed().as_secs_f64();

            let t_r = Instant::now();
            for wide in &names {
                let p = FspPath::from_u16_slice(wide);
                let (ctx, _) = vfs
                    .open(&p, FILE_NON_DIRECTORY_FILE, 0)
                    .map_err(|s| format!("vfs open failed: {s:?}"))?;
                let n = vfs
                    .read(&ctx, 0, &mut rbuf)
                    .map_err(|s| format!("vfs read failed: {s:?}"))?;
                assert_eq!(n, small_data.len());
                assert_eq!(rbuf[0], 0x3C);
                vfs.cleanup(&ctx, None, CleanupFlags::NONE);
                vfs.close(ctx);
            }
            let r_s = t_r.elapsed().as_secs_f64();

            for wide in &names {
                let p = FspPath::from_u16_slice(wide);
                let (ctx, _) = vfs
                    .open(&p, FILE_NON_DIRECTORY_FILE, 0)
                    .map_err(|s| format!("vfs open for del failed: {s:?}"))?;
                vfs.cleanup(&ctx, Some(&p), CleanupFlags::DELETE);
                vfs.close(ctx);
            }
            Ok((w_s, r_s))
        };
        let (wt_off_w, wt_off_r) = run_small_write_read(0)?;
        let (wt_on_w, wt_on_r) = run_small_write_read(1024 * 1024)?;

        // 3. Sequential Write in 64 KiB Windows-IRP-sized slices + flush/close
        let fname = format!("/bench_write_{read_depth}_{write_depth}.bin");
        let _ = backend.remove_file(&fname);
        let t_w = Instant::now();
        backend.create_file(&fname)?;
        for (i, slice) in seed_payload.chunks(64 * 1024).enumerate() {
            backend.write_at(&fname, (i * 64 * 1024) as u64, slice)?;
        }
        backend.close_file(&fname)?;
        let w_secs = t_w.elapsed().as_secs_f64();

        // Integrity verification
        let written_on_srv = fs::read(server_root.join(fname.trim_start_matches('/')))?;
        assert_eq!(written_on_srv.len(), total_bytes);
        assert_eq!(written_on_srv[0], seed_payload[0]);
        assert_eq!(written_on_srv[total_bytes - 1], seed_payload[total_bytes - 1]);

        let mib = total_bytes as f64 / (1024.0 * 1024.0);
        println!(
            "  Seq Read  (4M raw)   : {:7.2} MiB/s ({:.3}s)",
            mib / r_secs.max(1e-6),
            r_secs
        );
        println!(
            "  Seq Read  (VFS+RA)   : {:7.2} MiB/s ({:.3}s)",
            mib / cc_secs.max(1e-6),
            cc_secs
        );
        println!(
            "  Seq Write (64K IRPs) : {:7.2} MiB/s ({:.3}s)",
            mib / w_secs.max(1e-6),
            w_secs
        );
        println!(
            "  Cold Rand Seek {:2}x64K: 4M={:.3}s (p50 {:.1}ms) -> Adaptive256K={:.3}s (p50 {:.1}ms, {:.2}x)",
            n_seeks,
            seek_full_s,
            seek_full_p50,
            seek_sub_s,
            seek_sub_p50,
            seek_full_s / seek_sub_s.max(1e-6)
        );
        println!(
            "  Small 30x32K W -> R  : WT_OFF write={:.3}s read={:.3}s -> WT_ON write={:.3}s read={:.4}s ({:.1}x)",
            wt_off_w,
            wt_off_r,
            wt_on_w,
            wt_on_r,
            wt_off_r / wt_on_r.max(1e-6)
        );
        println!(
            "  Meta stat DURING IO  : p50={:.2}ms  p99={:.2}ms  (TCP conns={})",
            percentile_ms(&mut r_lats, 0.50),
            percentile_ms(&mut r_lats, 0.99),
            backend.tcp_connect_count()
        );
        let _ = backend.remove_file(&fname);
        Ok(())
    };

    let res = (|| -> Result<(), Box<dyn std::error::Error>> {
        run_case("LAN (0ms RTT)  — VeloMount Dual-Plane Pipelined (depth=64, data_conns=3)", lan_addr.port(), 64, 64, 3)?;
        run_case("WAN (30ms RTT) — Stop-and-Wait Baseline (depth=1, data_conns=1)", wan_addr.port(), 1, 1, 1)?;
        run_case("WAN (30ms RTT) — VeloMount Dual-Plane Pipelined (depth=64, data_conns=3)", wan_addr.port(), 64, 64, 3)?;
        Ok(())
    })();

    drop(server_rt);
    let _ = fs::remove_dir_all(&tmp);
    res
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args.iter().any(|a| a == "--self-test") {
        return run_self_test();
    }
    if args.iter().any(|a| a == "--bench") {
        let size_mib = args
            .windows(2)
            .find(|w| w[0] == "--size-mib")
            .and_then(|w| w[1].parse::<usize>().ok())
            .unwrap_or(16);
        if let Some(dir) = args
            .windows(2)
            .find(|w| w[0] == "--bench-dir")
            .map(|w| PathBuf::from(&w[1]))
        {
            return run_mounted_dir_benchmark(&dir, size_mib);
        }
        return run_sftp_algorithm_benchmark(size_mib);
    }

    let mut host = String::new();
    let mut port: u16 = 22;
    let mut user = String::new();
    let mut password: Option<String> = None;
    let mut key_path: Option<PathBuf> = None;
    let mut pin: Option<String> = None;
    let mut known_hosts: Option<PathBuf> = None;
    let mut tofu_hosts: Option<PathBuf> = None;
    let mut remote_root = String::from("/");
    let mut mount_point: Option<String> = None;
    let mut low_spec = false;

    let mut it = args.into_iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--host" => host = it.next().unwrap_or_default(),
            "--port" => port = it.next().unwrap_or_else(|| "22".into()).parse()?,
            "--user" => user = it.next().unwrap_or_default(),
            "--password" => password = it.next(),
            "--key" => key_path = it.next().map(PathBuf::from),
            "--pin" => pin = it.next(),
            "--known-hosts" => known_hosts = it.next().map(PathBuf::from),
            "--tofu" => tofu_hosts = it.next().map(PathBuf::from),
            "--root" => remote_root = it.next().unwrap_or_else(|| "/".into()),
            "--mount" => mount_point = it.next(),
            "--low-spec" => low_spec = true,
            other => {
                eprintln!("Unknown argument: {other}");
                std::process::exit(2);
            }
        }
    }

    if host.is_empty() || user.is_empty() {
        eprintln!("Required: --host <host> --user <user> (--key <path> | --password <pw>) (--pin SHA256:... | --known-hosts <path> | --tofu <path>)");
        std::process::exit(2);
    }

    let auth = if let Some(kp) = key_path {
        SftpAuth::PrivateKeyFile {
            key_path: kp,
            passphrase: password.map(SecretString::new),
        }
    } else if let Some(pw) = password {
        SftpAuth::Password(SecretString::new(pw))
    } else {
        eprintln!("Either --key <path> or --password <pw> must be provided.");
        std::process::exit(2);
    };

    let policy = if let Some(fp) = pin {
        HostKeyPolicy::PinSha256(fp)
    } else if let Some(kh) = known_hosts {
        HostKeyPolicy::StrictKnownHosts { path: kh }
    } else if let Some(th) = tofu_hosts {
        HostKeyPolicy::TrustOnFirstUse { path: th }
    } else {
        eprintln!("Host key verification policy is mandatory: provide --pin, --known-hosts, or --tofu.");
        std::process::exit(2);
    };

    let cfg = SftpConfig::new(&host, port, &user, auth, policy)
        .with_remote_root(remote_root)
        .with_low_spec_server(low_spec);
    let backend = Arc::new(SftpBackend::connect(cfg)?);
    let vfs = VeloVfs::new(backend, VeloVfsConfig::default())?;
    let mut fs_host = FileSystemHost::new(
        vfs,
        MountOptions::network("velomount", &host).with_file_system_name("VeloSFTP"),
    )?;
    let actual_mp = fs_host.mount(mount_point.as_deref())?;

    println!("Mounted SFTP {user}@{host}:{port} at {actual_mp}\\");
    println!("Press ENTER to unmount...");
    let mut line = String::new();
    let _ = io::stdin().read_line(&mut line);

    fs_host.unmount();
    println!("Unmounted {actual_mp}\\ cleanly.");
    Ok(())
}
